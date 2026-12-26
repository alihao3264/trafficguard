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

func runCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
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

func markFor(idx int) int { return 100 + idx }

// buildNftScript creates the full nftables script for effective rules
func buildNftScript(effs []EffRule) string {
	var sb strings.Builder
	sb.WriteString("table inet trafficguard\n")
	sb.WriteString("delete table inet trafficguard\n")
	sb.WriteString("table inet trafficguard {\n")
	sb.WriteString("  chain out {\n")
	sb.WriteString("    type filter hook output priority -150; policy accept;\n")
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
	sb.WriteString("  }\n}\n")
	return sb.String()
}

func applyEnforcement(effs []EffRule, iface string) {
	enforceMu.Lock()
	defer enforceMu.Unlock()

	var errs []string
	addErr := func(msg string) { errs = append(errs, msg) }

	// ---------- nftables ----------
	if binNft == "" {
		if len(effs) > 0 {
			addErr("未找到 nft 命令，限速启用失败（仅统计）")
		}
	} else {
		script := buildNftScript(effs)
		if len(effs) == 0 {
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
			// try legacy command fallback
			if binSh != "" {
				_, _ = runCmd(8*time.Second, binSh, "-c", "nft flush table inet trafficguard 2>/dev/null; nft delete table inet trafficguard 2>/dev/null")
			}
		}
	}

	// ---------- tc ----------
	if binTc == "" {
		if len(effs) > 0 {
			addErr("未找到 tc 命令，上传限速启用失败（仅统计）")
		}
	} else if iface == "" {
		if len(effs) > 0 {
			addErr("未找到默认路由网卡，无法限速")
		}
	} else {
		if len(effs) == 0 {
			_, _ = runCmd(8*time.Second, binTc, "qdisc", "del", "dev", iface, "root")
		} else {
			steps := [][]string{
				{"qdisc", "replace", "dev", iface, "root", "handle", "1:", "htb", "default", "9999", "r2q", "10"},
				{"class", "replace", "dev", iface, "parent", "1:", "classid", "1:1", "htb", "rate", "1000mbit", "ceil", "1000mbit"},
				{"class", "replace", "dev", iface, "parent", "1:1", "classid", "1:9999", "htb", "rate", "1000mbit", "ceil", "1000mbit"},
			}
			fail := false
			for _, a := range steps {
				if out, err := runCmd(8*time.Second, binTc, a...); err != nil {
					if a[1] == "replace" && strings.Contains(a[0], "qdisc") {
						// 某些内核状态（默认 mq 被重建后）replace 会报 EOPNOTSUPP，退化为 delete + add
						_, _ = runCmd(8*time.Second, binTc, "qdisc", "del", "dev", iface, "root")
						addArgs := []string{"qdisc", "add", "dev", iface, "root", "handle", "1:", "htb", "default", "9999", "r2q", "10"}
						if out2, err2 := runCmd(8*time.Second, binTc, addArgs...); err2 == nil {
							continue
						} else {
							addErr("tc qdisc add 失败: " + err2.Error() + " " + out2)
						}
					}
					addErr("tc " + strings.Join(a, " ") + " 失败: " + err.Error() + " " + out)
					fail = true
					break
				}
			}
			if !fail {
				for _, e := range effs {
					if e.RateKbps <= 0 {
						continue
					}
					cls := strconv.Itoa(markFor(e.Index))
					rate := strconv.Itoa(e.RateKbps) + "kbit"
					a := []string{"class", "replace", "dev", iface, "parent", "1:1", "classid", "1:" + cls, "htb", "rate", rate, "ceil", rate, "burst", "64k", "cburst", "64k"}
					if out, err := runCmd(8*time.Second, binTc, a...); err != nil {
						addErr("tc class 失败: " + err.Error() + " " + out)
						continue
					}
					handle := strconv.Itoa(markFor(e.Index))
					for _, pf := range [][2]string{{"ip", "10"}, {"ipv6", "11"}} {
						proto, prio := pf[0], pf[1]
						a := []string{"filter", "add", "dev", iface, "parent", "1:", "protocol", proto, "prio", prio, "handle", handle, "fw", "flowid", "1:" + cls}
						if out, err := runCmd(8*time.Second, binTc, a...); err != nil {
							a2 := []string{"filter", "add", "dev", iface, "parent", "1:", "protocol", proto, "prio", prio, "handle", fmt.Sprintf("0x%x", markFor(e.Index)), "fw", "flowid", "1:" + cls}
							if out2, err2 := runCmd(8*time.Second, binTc, a2...); err2 != nil {
								addErr("tc filter(" + proto + ") 失败: " + err.Error() + " " + out + " / " + err2.Error() + " " + out2)
							}
						}
					}
				}
			}
		}
	}

	lastApplyAt = time.Now()
	lastApplyErrs = errs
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

// cleanupAll removes tc qdisc, nft table and cgroups
func cleanupAll() {
	iface := detectIface()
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
