package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	enforceMu     sync.Mutex
	lastApplySig  string
	lastApplyAt   time.Time
	lastApplyErrs []string
	binTc         string
	binNft        string
	binSh         string
)

func initBins() {
	binTc, _ = exec.LookPath("tc")
	if binTc == "" {
		for _, p := range []string{"/usr/sbin/tc", "/sbin/tc", "/usr/bin/tc"} {
			if fileExists(p) {
				binTc = p
				break
			}
		}
	}
	binNft, _ = exec.LookPath("nft")
	if binNft == "" {
		for _, p := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"} {
			if fileExists(p) {
				binNft = p
				break
			}
		}
	}
	binSh, _ = exec.LookPath("sh")
	if binSh == "" {
		binSh = "/bin/sh"
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func resolveTool(name string) string {
	if strings.Contains(name, "/") {
		if _, err := os.Stat(name); err == nil {
			return name
		}
		return name
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return name
}

func runCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, resolveTool(name), args...)
	var buf bytes.Buffer
	c.Stdout = &buf
	c.Stderr = &buf
	err := c.Run()
	out := strings.TrimSpace(buf.String())
	if ctx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("timeout")
	}
	return out, err
}

func detectIface() string {
	if out, err := runCmd(5*time.Second, "ip", "-o", "route", "show", "default"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			for i := 0; i+1 < len(f); i++ {
				if f[i] == "dev" {
					if st, err := os.Stat(filepath.Join("/sys/class/net", f[i+1])); err == nil && st.IsDir() {
						return f[i+1]
					}
				}
			}
		}
	}
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	lines := strings.Split(string(b), "\n")
	for _, ln := range lines[1:] {
		fs := strings.Fields(ln)
		if len(fs) < 4 {
			continue
		}
		if fs[1] == "00000000" {
			return fs[0]
		}
	}
	return ""
}

func cgroupV2Enabled() bool {
	return fileExists("/sys/fs/cgroup/cgroup.controllers")
}

// markFor 为普通账号/程序规则分配 fw mark；从 200 起步，避开迅雷专用限速保留的 100（0x64）。
func markFor(idx int) int { return 200 + idx }

// buildNftScript creates the full nftables script for effective rules + 迅雷专用双向限速。
func buildNftScript(effs []EffRule, xuid int, xActive, xUp, xDown bool) string {
	var sb strings.Builder
	sb.WriteString("table inet trafficguard\n")
	sb.WriteString("delete table inet trafficguard\n")
	sb.WriteString("table inet trafficguard {\n")
	sb.WriteString("  chain out {\n")
	sb.WriteString("    type filter hook output priority mangle; policy accept;\n")
	for _, e := range effs {
		switch e.Rule.Type {
		case "user":
			targets := []string{e.Rule.Target}
			if ruleIncludesProxy(e.Rule) {
				px := strconv.Itoa(proxyUID())
				if px != e.Rule.Target {
					targets = append(targets, px)
				}
			}
			for _, t := range targets {
				if e.Blocked {
					sb.WriteString(fmt.Sprintf("    meta skuid %s drop\n", t))
				} else {
					sb.WriteString(fmt.Sprintf("    meta skuid %s meta mark set 0x%x\n", t, markFor(e.Index)))
				}
			}
		case "app":
			// 飞牛应用/系统服务专用账号（如迅雷 xunlei-app uid 959）：按 socket 属主 uid 直接限速/断网，
			// 不依赖进程名与 cgroup，对已建立连接、子进程、引擎进程全部立即生效。
			if e.Blocked {
				sb.WriteString(fmt.Sprintf("    meta skuid %s drop\n", e.Rule.Target))
			} else {
				sb.WriteString(fmt.Sprintf("    meta skuid %s meta mark set 0x%x\n", e.Rule.Target, markFor(e.Index)))
			}
		case "program":
			cg := "tg_" + e.Rule.ID
			if e.Blocked {
				sb.WriteString(fmt.Sprintf("    socket cgroupv2 level 1 \"%s\" drop\n", cg))
			} else {
				sb.WriteString(fmt.Sprintf("    socket cgroupv2 level 1 \"%s\" meta mark set 0x%x\n", cg, markFor(e.Index)))
			}
			// 兜底：若该程序全部进程都属于同一个非 root 系统/应用账号（例如迅雷 uid 959），
			// 再加一条按 skuid 的规则，覆盖 cgroup 打标漏掉的引擎子进程、旧连接。
			if pu := programFallbackUID(e.Rule.Target); pu > 0 {
				ps := strconv.Itoa(pu)
				if e.Blocked {
					sb.WriteString(fmt.Sprintf("    meta skuid %s drop\n", ps))
				} else {
					sb.WriteString(fmt.Sprintf("    meta skuid %s meta mark set 0x%x\n", ps, markFor(e.Index)))
				}
			}
		}
	}
	// 迅雷专用双向限速规则放最后并用 accept 终止后续规则，确保迅雷由专用通道统一限速。
	if xActive && xuid > 0 {
		parts := []string{"meta", "skuid", strconv.Itoa(xuid)}
		if xDown {
			parts = append(parts, "ct", "mark", "set", xlMarkHex)
		}
		if xUp {
			parts = append(parts, "meta", "mark", "set", xlMarkHex)
		}
		parts = append(parts, "accept")
		sb.WriteString("    " + strings.Join(parts, " ") + "\n")
	}
	sb.WriteString("  }\n}\n")
	return sb.String()
}

// filterEffsForXunlei 当迅雷专用限速生效时，屏蔽与迅雷 uid 冲突的旧规则，避免两套规则互相覆盖。
func filterEffsForXunlei(effs []EffRule, xuid int, xActive bool) []EffRule {
	if !xActive || xuid <= 0 {
		return effs
	}
	out := make([]EffRule, 0, len(effs))
	for _, e := range effs {
		if e.Rule.Type == "app" {
			if t, err := strconv.Atoi(e.Rule.Target); err == nil && t == xuid {
				continue
			}
		}
		if e.Rule.Type == "program" && programFallbackUID(e.Rule.Target) == xuid {
			continue
		}
		out = append(out, e)
	}
	for i := range out {
		out[i].Index = i
	}
	return out
}

func setupRootHTB(iface string) error {
	args := []string{"qdisc", "replace", "dev", iface, "root", "handle", "1:", "htb", "default", "9999", "r2q", "10"}
	if out, err := runCmd(8*time.Second, "tc", args...); err != nil {
		// 某些内核状态下 replace 报 EOPNOTSUPP，退化为 delete + add
		_, _ = runCmd(8*time.Second, "tc", "qdisc", "del", "dev", iface, "root")
		addArgs := []string{"qdisc", "add", "dev", iface, "root", "handle", "1:", "htb", "default", "9999", "r2q", "10"}
		if out2, err2 := runCmd(8*time.Second, "tc", addArgs...); err2 != nil {
			return fmt.Errorf("tc qdisc 失败: %v %s / %v %s", err, out, err2, out2)
		}
	}
	for _, cls := range []string{"1:1", "1:9999"} {
		if out, err := runCmd(8*time.Second, "tc", "class", "replace", "dev", iface, "parent", "1:", "classid", cls, "htb", "rate", "1Gbit", "ceil", "1Gbit"); err != nil {
			return fmt.Errorf("tc class %s 失败: %v %s", cls, err, out)
		}
	}
	return nil
}

func addUploadClassAndFilter(iface string, classid, handle, rate, burst string, pref int) error {
	args := []string{"class", "replace", "dev", iface, "parent", "1:1", "classid", classid, "htb", "rate", rate, "ceil", rate}
	if burst != "" {
		args = append(args, "burst", burst, "cburst", burst)
	}
	if out, err := runCmd(8*time.Second, "tc", args...); err != nil {
		return fmt.Errorf("tc class %s 失败: %v %s", classid, err, out)
	}
	flowid := classid
	for i, proto := range []string{"ip", "ipv6"} {
		p := pref + i
		fargs := []string{"filter", "add", "dev", iface, "parent", "1:", "protocol", proto, "pref", strconv.Itoa(p), "handle", handle, "fw", "flowid", flowid}
		if out, err := runCmd(8*time.Second, "tc", fargs...); err != nil {
			return fmt.Errorf("tc filter(%s) 失败: %v %s", proto, err, out)
		}
	}
	return nil
}

func applyEnforcement(effs []EffRule, iface string) {
	enforceMu.Lock()
	defer enforceMu.Unlock()

	var errs []string
	addErr := func(msg string) { errs = append(errs, msg) }

	xcfg := xunleiCfgSnapshot()
	xuid := detectXunleiUID()
	xUpK := mbpsToKbit(xcfg.UploadMbps)
	xDownK := mbpsToKbit(xcfg.DownloadMbps)
	xWanted := xunleiExpectedActive(xcfg)
	if xWanted {
		if iface == "" {
			addErr("未检测到默认路由网卡，迅雷限速无法生效")
		}
		if xuid <= 0 {
			addErr("未检测到迅雷应用账号（xunlei-app），请确认迅雷应用已安装")
		}
	}
	xActive := xWanted && iface != "" && xuid > 0
	filtered := filterEffsForXunlei(effs, xuid, xActive)

	// ---------- nftables ----------
	if binNft == "" {
		if len(filtered) > 0 || xActive {
			addErr("未找到 nft 命令，限速启用失败（仅统计）")
		}
	} else {
		script := buildNftScript(filtered, xuid, xActive, xUpK > 0, xDownK > 0)
		if len(filtered) == 0 && !xActive {
			// 没有生效规则时只删除表，不保留空壳
			script = "table inet trafficguard\ndelete table inet trafficguard\n"
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		c := exec.CommandContext(ctx, binNft, "-f", "-")
		c.Stdin = strings.NewReader(script)
		var buf bytes.Buffer
		c.Stdout = &buf
		c.Stderr = &buf
		err := c.Run()
		cancel()
		if err != nil {
			addErr("nft 执行失败: " + err.Error() + " :: " + strings.TrimSpace(buf.String()))
			if binSh != "" {
				_, _ = runCmd(8*time.Second, binSh, "-c", "nft flush table inet trafficguard 2>/dev/null; nft delete table inet trafficguard 2>/dev/null")
			}
		}
	}

	// ---------- tc ----------
	if binTc == "" {
		if len(filtered) > 0 || xActive {
			addErr("未找到 tc 命令，上传限速启用失败（仅统计）")
		}
	} else if iface == "" {
		if len(filtered) > 0 || xActive {
			addErr("未找到默认路由网卡，无法限速")
		}
	} else if len(filtered) == 0 && !xActive {
		_, _ = runCmd(8*time.Second, binTc, "qdisc", "del", "dev", iface, "root")
		cleanupXunleiDownload(iface)
	} else {
		rootOK := true
		if err := setupRootHTB(iface); err != nil {
			addErr(err.Error())
			rootOK = false
		}
		if rootOK {
			// 迅雷上传专用通道 class 1:100 + fw mark 0x64
			if xActive && xUpK > 0 {
				rate := fmt.Sprintf("%dkbit", xUpK)
				burst := burstForXunlei(xUpK)
				if err := addUploadClassAndFilter(iface, "1:100", xlMarkHex, rate, burst, 10); err != nil {
					addErr("迅雷上传限速: " + err.Error())
				}
			}
			// 普通账号 / 应用账号 / 程序规则
			for _, e := range filtered {
				if e.RateKbps <= 0 {
					continue
				}
				mark := markFor(e.Index)
				classid := fmt.Sprintf("1:%d", mark)
				rate := fmt.Sprintf("%dkbit", e.RateKbps)
				handle := fmt.Sprintf("0x%x", mark)
				if err := addUploadClassAndFilter(iface, classid, handle, rate, "64k", 20+e.Index*2); err != nil {
					addErr(fmt.Sprintf("规则「%s」: %v", e.Rule.Name, err))
				}
			}
		}
		// 迅雷下载专用通道：conntrack mark + ifb 入站整形
		if xActive && xDownK > 0 {
			cleanupXunleiDownload(iface)
			if err := applyXunleiDownload(iface, xDownK); err != nil {
				addErr("迅雷下载限速: " + err.Error())
				cleanupXunleiDownload(iface)
			}
		} else {
			cleanupXunleiDownload(iface)
		}
	}

	lastApplyAt = time.Now()
	lastApplyErrs = errs
	resetXunleiSpeedSample()
}

// ---------- cgroup sync for program rules ----------

func procMatchesTarget(pid int, target string) bool {
	t := lower(target)
	if t == "" {
		return false
	}
	base := "/proc/" + strconv.Itoa(pid)
	c, err := os.ReadFile(base + "/comm")
	if err == nil {
		comm := lower(strings.TrimSpace(string(c)))
		if comm == t {
			return true
		}
	}
	if exe, err := os.Readlink(base + "/exe"); err == nil {
		e := lower(strings.TrimSuffix(exe, " (deleted)"))
		if filepath.Base(e) == t || strings.Contains(e, t) {
			return true
		}
	}
	if cmd, err := os.ReadFile(base + "/cmdline"); err == nil {
		cs := lower(strings.ReplaceAll(string(cmd), "\x00", " "))
		if strings.Contains(cs, t) {
			return true
		}
	}
	return false
}

// programFallbackUID 找出某个程序规则目标进程所属的专属系统/应用账号 uid。
// 仅当所有匹配进程都属于同一个 uid 且 0<uid<1000（非 root、非普通登录用户）时返回该 uid，否则返回 -1。
func programFallbackUID(target string) int {
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return -1
	}
	found := -1
	for _, pe := range procs {
		pid, err := strconv.Atoi(pe.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		if !procMatchesTarget(pid, target) {
			continue
		}
		pi, ok := readPidInfo(pid)
		if !ok {
			continue
		}
		if !isAppUID(pi.uid) {
			// 该程序有进程跑在 root 或普通用户名下，不能用 skuid 兜底，避免误伤同账号其他程序
			return -1
		}
		if found == -1 {
			found = pi.uid
		} else if found != pi.uid {
			return -1
		}
	}
	if found <= 0 {
		return -1
	}
	return found
}

func syncProgramCgroups(effs []EffRule) []string {
	var errs []string
	if !cgroupV2Enabled() {
		return []string{"系统未启用 cgroup v2，程序级限速不可用（账号级不受影响）"}
	}
	want := map[string]string{} // dir name -> target
	for _, e := range effs {
		if e.Rule.Type == "program" {
			want["tg_"+e.Rule.ID] = e.Rule.Target
		}
	}
	// create dirs & move matching pids
	procs, _ := os.ReadDir("/proc")
	for dir, target := range want {
		cg := filepath.Join("/sys/fs/cgroup", dir)
		if err := os.MkdirAll(cg, 0755); err != nil {
			errs = append(errs, "创建 cgroup 失败 "+cg+": "+err.Error())
			continue
		}
		for _, pe := range procs {
			pid, err := strconv.Atoi(pe.Name())
			if err != nil {
				continue
			}
			if !procMatchesTarget(pid, target) {
				continue
			}
			// skip if already in this cgroup
			if cur, err := os.ReadFile(filepath.Join(cg, "cgroup.procs")); err == nil {
				found := false
				for _, ln := range strings.Split(string(cur), "\n") {
					if strings.TrimSpace(ln) == strconv.Itoa(pid) {
						found = true
						break
					}
				}
				if found {
					continue
				}
			}
			if err := os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0644); err != nil {
				errs = append(errs, "移动进程 "+strconv.Itoa(pid)+" 到 "+dir+" 失败: "+err.Error())
			}
		}
	}
	// cleanup cgroups not wanted
	if ents, err := os.ReadDir("/sys/fs/cgroup"); err == nil {
		for _, de := range ents {
			name := de.Name()
			if !strings.HasPrefix(name, "tg_") || !de.IsDir() {
				continue
			}
			if _, keep := want[name]; keep {
				continue
			}
			cg := filepath.Join("/sys/fs/cgroup", name)
			if cur, err := os.ReadFile(filepath.Join(cg, "cgroup.procs")); err == nil {
				for _, ln := range strings.Split(string(cur), "\n") {
					ln = strings.TrimSpace(ln)
					if ln != "" {
						_ = os.WriteFile("/sys/fs/cgroup/cgroup.procs", []byte(ln), 0644)
					}
				}
			}
			_ = os.Remove(cg)
		}
	}
	return errs
}

// cleanupAll removes tc qdisc, nft table, ifb/ingress redirect and cgroups
func cleanupAll() {
	iface := detectIface()
	cleanupXunleiDownload(iface)
	if binTc != "" && iface != "" {
		_, _ = runCmd(8*time.Second, binTc, "qdisc", "del", "dev", iface, "root")
	}
	if binNft != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		c := exec.CommandContext(ctx, binNft, "-f", "-")
		c.Stdin = strings.NewReader("table inet trafficguard\ndelete table inet trafficguard\n")
		_ = c.Run()
		cancel()
	}
	resetXunleiSpeedSample()
	if ents, err := os.ReadDir("/sys/fs/cgroup"); err == nil {
		for _, de := range ents {
			name := de.Name()
			if strings.HasPrefix(name, "tg_") && de.IsDir() {
				cg := filepath.Join("/sys/fs/cgroup", name)
				if cur, err := os.ReadFile(filepath.Join(cg, "cgroup.procs")); err == nil {
					for _, ln := range strings.Split(string(cur), "\n") {
						ln = strings.TrimSpace(ln)
						if ln != "" {
							_ = os.WriteFile("/sys/fs/cgroup/cgroup.procs", []byte(ln), 0644)
						}
					}
				}
				_ = os.Remove(cg)
			}
		}
	}
}

func rulesSignature(effs []EffRule) string {
	var sb strings.Builder
	xc := xunleiCfgSnapshot()
	sb.WriteString(fmt.Sprintf("xl:%v:%.2f:%.2f:%d:%s;", xc.Enabled, xc.UploadMbps, xc.DownloadMbps, detectXunleiUID(), ifaceName))
	for _, e := range effs {
		sb.WriteString(fmt.Sprintf("%s:%s:%d:%v:%d:%v:%s;", e.Rule.ID, e.Rule.Type, e.RateKbps, e.Blocked, e.Index, ruleIncludesProxy(e.Rule), e.Rule.Target))
	}
	return sb.String()
}

// ---------- diagnostics ----------

func buildDiag() string {
	var sb strings.Builder
	w := func(format string, a ...interface{}) { sb.WriteString(fmt.Sprintf(format, a...)); sb.WriteString("\n") }
	w("== TrafficGuard %s diag ==", appVersion)
	w("time: %s", time.Now().Format(time.RFC3339))
	w("uid: %d  varDir: %s", os.Getuid(), varDir)
	iface := detectIface()
	w("default iface: %q", iface)
	w("cgroup v2: %v", cgroupV2Enabled())
	w("bin tc: %q  bin nft: %q", binTc, binNft)
	if binTc != "" {
		if o, e := runCmd(5*time.Second, binTc, "-V"); e == nil {
			w("tc version: %s", o)
		}
	}
	if binNft != "" {
		if o, e := runCmd(5*time.Second, binNft, "--version"); e == nil {
			w("nft version: %s", o)
		} else if o2, e2 := runCmd(5*time.Second, binNft, "-v"); e2 == nil {
			w("nft version: %s", o2)
		}
	}
	w("lastApplyAt: %s  lastApplyErrs: %v", lastApplyAt.Format(time.RFC3339), lastApplyErrs)
	w("lastApplySig: %s", lastApplySig)

	w("\n-- /proc/net/route")
	if b, err := os.ReadFile("/proc/net/route"); err == nil {
		w("%s", strings.TrimSpace(string(b)))
	}
	w("\n-- /proc/mounts (cgroup)")
	if b, err := os.ReadFile("/proc/mounts"); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			if strings.Contains(ln, "cgroup") {
				w("%s", ln)
			}
		}
	}
	w("\n-- /proc/modules (net related)")
	if b, err := os.ReadFile("/proc/modules"); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			l := strings.ToLower(ln)
			if strings.Contains(l, "htb") || strings.Contains(l, "sch_") || strings.Contains(l, "cls_") || strings.Contains(l, "nft") || strings.Contains(l, "nf_tables") || strings.Contains(l, "nfnetlink") || strings.Contains(l, "ifb") || strings.Contains(l, "xt_") {
				fs := strings.Fields(ln)
				if len(fs) > 0 {
					w("  %s", fs[0])
				}
			}
		}
	}
	if binTc != "" && iface != "" {
		if o, e := runCmd(5*time.Second, binTc, "qdisc", "show", "dev", iface); e == nil {
			w("\n-- tc qdisc show %s\n%s", iface, o)
		}
		if o, e := runCmd(5*time.Second, binTc, "class", "show", "dev", iface); e == nil {
			w("\n-- tc class show %s\n%s", iface, o)
		}
		if o, e := runCmd(5*time.Second, binTc, "filter", "show", "dev", iface, "ingress"); e == nil {
			w("\n-- tc ingress filters %s\n%s", iface, o)
		}
	}
	if o, e := runCmd(5*time.Second, "ip", "link", "show", "dev", xlIfbName); e == nil {
		w("\n-- ifb %s\n%s", xlIfbName, o)
		if co, ce := runCmd(5*time.Second, "tc", "class", "show", "dev", xlIfbName); ce == nil {
			w("-- tc class show %s\n%s", xlIfbName, co)
		}
	}
	{
		xc := xunleiCfgSnapshot()
		w("\n-- xunlei limiter config: enabled=%v upload=%.2fMbps download=%.2fMbps uid=%d", xc.Enabled, xc.UploadMbps, xc.DownloadMbps, detectXunleiUID())
	}
	if binNft != "" {
		if o, e := runCmd(5*time.Second, binNft, "list", "table", "inet", "trafficguard"); e == nil {
			w("\n-- nft trafficguard\n%s", o)
		}
	}
	if o, e := runCmd(5*time.Second, "sh", "-c", "ls /sys/fs/cgroup | head -40"); e == nil {
		w("\n-- ls /sys/fs/cgroup\n%s", o)
	}
	if o, e := runCmd(5*time.Second, "sh", "-c", "cat /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null; echo; cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null"); e == nil {
		w("\n-- cgroup controllers\n%s", o)
	}
	w("\n-- users (uid>=1000 or 0)")
	usersMu.RLock()
	for _, u := range users {
		w("  uid=%d name=%s home=%s", u.UID, u.Name, u.Home)
	}
	usersMu.RUnlock()
	w("\n-- processes (pid uid comm exe)")
	if o, e := runCmd(6*time.Second, "sh", "-c", "for p in /proc/[0-9]*; do c=$(cat $p/comm 2>/dev/null) || continue; u=$(awk '/^Uid:/{print $2}' $p/status 2>/dev/null); e=$(readlink $p/exe 2>/dev/null); printf '%s %s %s %s\\n' ${p#/proc/} \"$u\" \"$c\" \"$e\"; done | sort -k2,2n -k3,3 | head -80"); e == nil {
		w("%s", o)
	}
	if o, e := runCmd(6*time.Second, "sh", "-c", "netstat -ntlp 2>/dev/null | head -15 || ss -ntlp 2>/dev/null | head -15 || true"); e == nil && o != "" {
		w("\n-- listen ports\n%s", o)
	}
	// kernel / os
	if o, e := runCmd(5*time.Second, "sh", "-c", "uname -a; cat /etc/os-release 2>/dev/null | head -3"); e == nil {
		w("\n-- system\n%s", o)
	}
	return sb.String()
}

func sortStrings(a []string) { sort.Strings(a) }
