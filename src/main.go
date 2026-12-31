package main

import (
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const appVersion = "1.4.1"
const gatewayPrefix = "/app/trafficguard"

//go:embed web/index.html
var indexHTML []byte

var (
	varDir     string
	ifaceName  string
	startAt    = time.Now()
	listenAddr string
	sockPath   string
)

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	showVersion := flag.Bool("version", false, "print version")
	showDiag := flag.Bool("diag", false, "print diagnostics and exit")
	showCleanup := flag.Bool("cleanup", false, "remove tc/nft/cgroup state and exit")
	flagVar := flag.String("var", "", "data dir")
	flagData := flag.String("data", "", "data dir (alias)")
	flagAddr := flag.String("addr", "127.0.0.1", "listen address")
	flagPort := flag.Int("port", 39091, "listen port")
	flagSock := flag.String("socket", "", "unix socket path for fnOS gateway")
	flag.StringVar(&ifaceName, "iface", "", "capture interface")
	flag.Parse()

	if *showVersion {
		fmt.Println("trafficguard " + appVersion)
		return
	}
	varDir = *flagVar
	if varDir == "" {
		varDir = *flagData
	}
	if varDir == "" {
		varDir = os.Getenv("TRIM_PKGVAR")
	}
	if varDir == "" {
		varDir = "./data"
	}
	_ = os.MkdirAll(varDir, 0755)
	listenAddr = fmt.Sprintf("%s:%d", *flagAddr, *flagPort)
	sockPath = *flagSock

	initBins()
	usersMu.Lock()
	users = loadUsers()
	usersMu.Unlock()
	if ifaceName == "" {
		ifaceName = detectIface()
	}
	refreshLocalIPs(ifaceName)

	if *showCleanup {
		cleanupAll()
		fmt.Println("trafficguard cleanup done")
		return
	}

	if *showDiag {
		fmt.Println(buildDiag())
		return
	}

	loadConfig()
	loadUsage()

	// raw socket capture
	fd, err := openRawSocket(ifaceName)
	if err != nil {
		var sb strings.Builder
		sb.WriteString("AF_PACKET 抓包失败: " + err.Error() + " (iface=" + ifaceName + ")\n")
		sb.WriteString("请确认以 root 运行且内核支持 AF_PACKET。\n")
		_ = os.WriteFile(filepath.Join(varDir, "startup_error.log"), []byte(sb.String()), 0644)
		fmt.Fprintln(os.Stderr, sb.String())
		os.Exit(1)
	}
	go captureLoop(fd)

	stop := make(chan struct{})
	go socketScanLoop(stop)
	go usagePersistLoop()

	// aggregate loop 1s
	go func() {
		t := time.NewTicker(time.Second)
		for range t.C {
			aggOnce(time.Now())
		}
	}()

	// enforce loop 3s
	go func() {
		lastOn := time.Time{}
		for {
			now := time.Now()
			effs := evaluateRules(now)
			cgErrs := syncProgramCgroups(effs)
			enforceMu.Lock()
			sig := rulesSignature(effs)
			changed := sig != lastApplySig
			enforceMu.Unlock()
			xcfg := xunleiCfgSnapshot()
			needHealth := xunleiExpectedActive(xcfg) && detectXunleiUID() > 0 &&
				!xunleiHealthyFor(xcfg, inspectXunleiKernel(ifaceName), ifaceName)
			if changed || needHealth || now.Sub(lastOn) > 30*time.Second {
				applyEffsNow(effs, cgErrs)
				lastOn = now
			}
			time.Sleep(3 * time.Second)
		}
	}()

	// periodic user / ip refresh
	go func() {
		for {
			time.Sleep(60 * time.Second)
			u := loadUsers()
			usersMu.Lock()
			users = u
			usersMu.Unlock()
			refreshLocalIPs(ifaceName)
		}
	}()

	// 本地探活端口：只暴露 /api/health（供 cmd/main 探活），不提供任何数据/管理接口
	healthMux := http.NewServeMux()
	healthMux.HandleFunc("/api/health", handleHealth)
	healthMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	healthSrv := &http.Server{Addr: listenAddr, Handler: healthMux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := healthSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintln(os.Stderr, "http listen error:", err)
		}
	}()

	// 统一网关 socket：所有页面与数据接口只从 app.sock 提供，并要求网关透传的管理员身份
	mux := newMux()
	if sockPath == "" {
		fmt.Fprintln(os.Stderr, "missing -socket path, refuse to start")
		os.Exit(1)
	}
	_ = os.Remove(sockPath)
	ul, err := net.Listen("unix", sockPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "unix listen error:", err)
		os.Exit(1)
	}
	_ = os.Chmod(sockPath, 0666) // 网关转发进程需要连接；访问控制由 requireAdmin 校验网关 Header 完成
	us := &http.Server{Handler: requireAdmin(stripGatewayPrefix(mux)), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := us.Serve(ul); err != nil && err != http.ErrServerClosed {
			fmt.Fprintln(os.Stderr, "unix serve error:", err)
		}
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh
	cleanupAll()
	saveUsage()
	os.Exit(0)
}

// applyEffsNow 先应用限速，再合并 cgroup 同步错误并记录签名。
func applyEffsNow(effs []EffRule, cgErrs []string) {
	sig := rulesSignature(effs)
	applyEnforcement(effs, ifaceName)
	enforceMu.Lock()
	lastApplySig = sig
	if len(cgErrs) > 0 {
		seen := map[string]bool{}
		for _, e := range lastApplyErrs {
			seen[e] = true
		}
		for _, e := range cgErrs {
			if !seen[e] {
				lastApplyErrs = append(lastApplyErrs, e)
			}
		}
	}
	enforceMu.Unlock()
}

// applyAllNow 立即重算规则并应用（配置变更后用于即时生效）。
func applyAllNow() {
	effs := evaluateRules(time.Now())
	cgErrs := syncProgramCgroups(effs)
	applyEffsNow(effs, cgErrs)
}

// requireAdmin 只信任飞牛统一网关透传的身份 Header（X-Trim-Userid / X-Trim-Isadmin / X-Trim-Username）。
// 本应用涉及全机流量数据与网络限速，属于管理员级功能：非管理员一律拒绝。
func requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("X-Trim-Isadmin") != "true" {
			if r.URL.Path == "/" || r.URL.Path == "/index.html" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`<!DOCTYPE html><html lang="zh-CN"><meta charset="utf-8"><title>无权限 · 流量卫士</title><body style="background:#f3f6fb;color:#182230;font:14px/1.7 -apple-system,'Microsoft YaHei',sans-serif;padding:48px"><h2>需要管理员权限</h2><p>流量卫士可以查看整台设备的网络流量并调整限速规则，仅对飞牛管理员开放。</p><p>请使用管理员账号登录飞牛后，从「应用中心 → 流量卫士」进入。</p></body></html>`))
				return
			}
			writeJSON(w, 403, map[string]interface{}{"ok": false, "error": "仅飞牛管理员可使用该功能"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", handleIndex)
	mux.HandleFunc("/api/health", handleHealth)
	mux.HandleFunc("/api/meta", handleMeta)
	mux.HandleFunc("/api/realtime", handleRealtime)
	mux.HandleFunc("/api/usage", handleUsage)
	mux.HandleFunc("/api/rules", handleRules)
	mux.HandleFunc("/api/proxy_owner", handleProxyOwner)
	mux.HandleFunc("/api/xunlei/status", handleXunleiStatus)
	mux.HandleFunc("/api/xunlei/config", handleXunleiConfig)
	mux.HandleFunc("/api/xunlei/disable", handleXunleiDisable)
	mux.HandleFunc("/api/xunlei/reapply", handleXunleiReapply)
	mux.HandleFunc("/api/diag", handleDiag)
	mux.HandleFunc("/api/cleanup", handleCleanup)
	return mux
}

func stripGatewayPrefix(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == gatewayPrefix || strings.HasPrefix(p, gatewayPrefix+"/") {
			np := strings.TrimPrefix(p, gatewayPrefix)
			if np == "" {
				np = "/"
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = np
			next.ServeHTTP(w, r2)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	base := ""
	if strings.HasPrefix(r.RequestURI, gatewayPrefix) {
		base = gatewayPrefix
	} else if ra := r.RemoteAddr; ra == "" || ra == "@" || strings.HasPrefix(ra, "@") {
		// 来自 app.sock（飞牛应用网关）的请求：页面统一带上网关前缀
		base = gatewayPrefix
	}
	html := strings.Replace(string(indexHTML), "window.__TG_BASE='';", "window.__TG_BASE='"+base+"';", 1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write([]byte(html))
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]interface{}{
		"ok":       true,
		"version":  appVersion,
		"uptime_s": int(time.Since(startAt).Seconds()),
		"iface":    ifaceName,
		"pid":      os.Getpid(),
	})
}

type userRow struct {
	UID       int    `json:"uid"`
	Name      string `json:"name"`
	Label     string `json:"label,omitempty"`
	Role      string `json:"role,omitempty"`
	Up        uint64 `json:"up"`
	Down      uint64 `json:"down"`
	ProxyUp   uint64 `json:"proxy_up,omitempty"`   // 其中来自网页反代通道的上传
	ProxyDown uint64 `json:"proxy_down,omitempty"` // 其中来自网页反代通道的下载
}

func handleUsage(w http.ResponseWriter, r *http.Request) {
	rangeKey := r.URL.Query().Get("range")
	now := time.Now()
	y, m, d := now.Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, now.Location())
	var from, to time.Time
	to = now.Add(time.Hour)
	switch rangeKey {
	case "yesterday":
		from = today.AddDate(0, 0, -1)
		to = today
	case "7d", "week":
		from = today.AddDate(0, 0, -6)
	case "30d":
		from = today.AddDate(0, 0, -29)
	case "month":
		from = time.Date(y, m, 1, 0, 0, 0, 0, now.Location())
	default:
		rangeKey = "today"
		from = today
	}
	// clamp to data retention
	if now.Sub(from) > 44*24*time.Hour {
		from = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).AddDate(0, 0, -44)
	}
	sums := usageSum(from, to)

	usersOut := []userRow{}
	progsOut := []userRow{}
	servicesOut := []userRow{}
	var totUp, totDown uint64
	var proxyUp, proxyDown uint64
	owner := proxyOwnerUID()
	px := proxyUID()
	for subj, v := range sums {
		if strings.HasPrefix(subj, "u:") {
			uid, _ := strconv.Atoi(strings.TrimPrefix(subj, "u:"))
			if uid == px {
				proxyUp, proxyDown = v[0], v[1]
				if owner == 0 {
					// 多账号环境无法区分反代属于哪个账号，单列为网页服务通道
					servicesOut = append(servicesOut, userRow{UID: uid, Name: channelLabel(uid), Role: acctName(uid), Up: v[0], Down: v[1]})
				}
				continue
			}
			if uid >= 1000 && uid < 65534 {
				usersOut = append(usersOut, userRow{UID: uid, Name: acctName(uid), Role: acctRole(uid), Up: v[0], Down: v[1]})
			} else {
				// 系统账号（root、应用账号等）单列为“系统服务通道”，不再混作个人账号
				servicesOut = append(servicesOut, userRow{UID: uid, Name: channelLabel(uid), Role: acctName(uid), Up: v[0], Down: v[1]})
			}
		} else if strings.HasPrefix(subj, "p:") {
			key := strings.TrimPrefix(subj, "p:")
			progsOut = append(progsOut, userRow{Name: key, Label: progLabel(key), Up: v[0], Down: v[1]})
			totUp += v[0]
			totDown += v[1]
		}
	}
	// 单账号环境：手机 App / 网页经 Nginx 反向代理的流量计入该账号
	if owner > 0 && proxyUp+proxyDown > 0 {
		merged := false
		for i := range usersOut {
			if usersOut[i].UID == owner {
				usersOut[i].Up += proxyUp
				usersOut[i].Down += proxyDown
				usersOut[i].ProxyUp = proxyUp
				usersOut[i].ProxyDown = proxyDown
				merged = true
				break
			}
		}
		if !merged {
			usersOut = append(usersOut, userRow{
				UID: owner, Name: acctName(owner), Role: acctRole(owner),
				Up: proxyUp, Down: proxyDown, ProxyUp: proxyUp, ProxyDown: proxyDown,
			})
		}
	}
	sort.Slice(usersOut, func(i, j int) bool {
		return usersOut[i].Up+usersOut[i].Down > usersOut[j].Up+usersOut[j].Down
	})
	sort.Slice(servicesOut, func(i, j int) bool {
		return servicesOut[i].Up+servicesOut[i].Down > servicesOut[j].Up+servicesOut[j].Down
	})
	sort.Slice(progsOut, func(i, j int) bool {
		return progsOut[i].Up+progsOut[i].Down > progsOut[j].Up+progsOut[j].Down
	})
	ownerName := ""
	if owner > 0 {
		ownerName = acctName(owner)
	}
	writeJSON(w, 200, map[string]interface{}{
		"range": rangeKey,
		"from":  from.Format(time.RFC3339),
		"to":    to.Format(time.RFC3339),
		"total": map[string]uint64{"up": totUp, "down": totDown},
		"proxy": map[string]interface{}{
			"uid": px, "up": proxyUp, "down": proxyDown,
			"owner_uid": owner, "owner_name": ownerName,
		},
		"users":    usersOut,
		"services": servicesOut,
		"programs": progsOut,
	})
}

func handleRealtime(w http.ResponseWriter, r *http.Request) {
	rtMu.Lock()
	usersOut := []map[string]interface{}{}
	servicesOut := []map[string]interface{}{}
	owner := proxyOwnerUID()
	px := proxyUID()
	for uid, s := range rtUsers {
		if s.Up+s.Down < 1 {
			continue
		}
		if uid == px && owner > 0 {
			continue // 合并到所属账号
		}
		if uid >= 1000 && uid < 65534 {
			usersOut = append(usersOut, map[string]interface{}{
				"uid": uid, "name": acctName(uid), "role": acctRole(uid), "up": s.Up, "down": s.Down,
			})
		} else {
			servicesOut = append(servicesOut, map[string]interface{}{
				"uid": uid, "name": channelLabel(uid), "role": acctName(uid), "up": s.Up, "down": s.Down,
			})
		}
	}
	// 单账号环境：把网页反代通道的实时速率并入该账号
	if owner > 0 {
		if ps, ok := rtUsers[px]; ok && ps.Up+ps.Down >= 1 {
			var row map[string]interface{}
			for _, m := range usersOut {
				if m["uid"].(int) == owner {
					row = m
					break
				}
			}
			if row == nil {
				row = map[string]interface{}{
					"uid": owner, "name": acctName(owner), "role": acctRole(owner), "up": float64(0), "down": float64(0),
				}
				usersOut = append(usersOut, row)
			}
			row["up"] = row["up"].(float64) + ps.Up
			row["down"] = row["down"].(float64) + ps.Down
			row["proxy_up"] = ps.Up
			row["proxy_down"] = ps.Down
		}
	}
	progsOut := []map[string]interface{}{}
	for p, s := range rtProgs {
		if s.Up+s.Down < 1 {
			continue
		}
		progsOut = append(progsOut, map[string]interface{}{
			"name": p, "label": progLabel(p), "up": s.Up, "down": s.Down,
		})
	}
	tot := map[string]float64{"up": lastTotU, "down": lastTotD}
	rtMu.Unlock()
	sort.Slice(usersOut, func(i, j int) bool {
		return usersOut[i]["up"].(float64)+usersOut[i]["down"].(float64) > usersOut[j]["up"].(float64)+usersOut[j]["down"].(float64)
	})
	sort.Slice(servicesOut, func(i, j int) bool {
		return servicesOut[i]["up"].(float64)+servicesOut[i]["down"].(float64) > servicesOut[j]["up"].(float64)+servicesOut[j]["down"].(float64)
	})
	sort.Slice(progsOut, func(i, j int) bool {
		return progsOut[i]["up"].(float64)+progsOut[i]["down"].(float64) > progsOut[j]["up"].(float64)+progsOut[j]["down"].(float64)
	})
	enforceMu.Lock()
	errs := append([]string{}, lastApplyErrs...)
	at := lastApplyAt.Format(time.RFC3339)
	enforceMu.Unlock()
	writeJSON(w, 200, map[string]interface{}{
		"total":    tot,
		"users":    usersOut,
		"services": servicesOut,
		"programs": progsOut,
		"enforce":  map[string]interface{}{"at": at, "errors": errs},
	})
}

func hostIPs() []string {
	var out []string
	localMu.RLock()
	for k := range localV4 {
		if k[0] == 127 {
			continue
		}
		out = append(out, fmt.Sprintf("%d.%d.%d.%d", k[0], k[1], k[2], k[3]))
	}
	localMu.RUnlock()
	sort.Strings(out)
	return out
}

func handleMeta(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	sumsMonth := usageSum(monthStart(now), now.Add(time.Hour))
	sums24 := usageSum(now.Add(-24*time.Hour), now.Add(time.Hour))

	usersMu.RLock()
	us := append([]UserInfo{}, users...)
	usersMu.RUnlock()
	usersOut := []map[string]interface{}{}
	for _, u := range us {
		if u.UID < 1000 {
			// root / 系统账号不作为“个人账号”出现在账号规则里，其流量在“系统服务通道”中单独展示
			continue
		}
		v := sumsMonth["u:"+strconv.Itoa(u.UID)]
		usersOut = append(usersOut, map[string]interface{}{
			"uid": u.UID, "name": acctName(u.UID), "role": acctRole(u.UID), "up": v[0], "down": v[1], "online": false,
		})
	}
	// 标记“近期有流量”（活跃）
	rtMu.Lock()
	activeUID := map[int]bool{}
	for uid, s := range rtUsers {
		if s.Up+s.Down > 1024 {
			activeUID[uid] = true
		}
	}
	activeProg := map[string]bool{}
	for p, s := range rtProgs {
		if s.Up+s.Down > 1024 {
			activeProg[p] = true
		}
	}
	rtMu.Unlock()
	for _, u := range usersOut {
		u["online"] = activeUID[u["uid"].(int)]
	}

	// 程序清单：正在运行的进程（/proc）∪ 近 24 小时有用量的程序。
	// 为了下拉框不被系统守护进程淹没，无流量且无友好名的系统进程不列入（仍可在实时/用量页看到）。
	// 「未识别」是容器/短连接的兜底桶，无法按进程限速，不列入可选目标。
	progs := []map[string]interface{}{}
	idx := map[string]map[string]interface{}{}
	for _, p := range listLiveProcs() {
		if p.Key == "未识别" {
			continue
		}
		if progLabel(p.Key) == "" && p.UID < 1000 && !p.InCgroup && !activeProg[p.Key] {
			continue
		}
		item := map[string]interface{}{
			"name": p.Key, "key": p.Key, "label": p.Label, "up": uint64(0), "down": uint64(0),
			"active": activeProg[p.Key], "running": true, "pids": p.Pids, "uname": p.UName, "in_cgroup": p.InCgroup,
		}
		idx[p.Key] = item
		progs = append(progs, item)
	}
	for subj, v := range sums24 {
		if !strings.HasPrefix(subj, "p:") {
			continue
		}
		key := strings.TrimPrefix(subj, "p:")
		if key == "未识别" {
			continue
		}
		if it, ok := idx[key]; ok {
			it["up"] = v[0]
			it["down"] = v[1]
			continue
		}
		if v[0]+v[1] == 0 {
			continue
		}
		item := map[string]interface{}{
			"name": key, "key": key, "label": progLabel(key), "up": v[0], "down": v[1],
			"active": activeProg[key], "running": false, "pids": 0, "uname": "", "in_cgroup": false,
		}
		idx[key] = item
		progs = append(progs, item)
	}
	totalOf := func(m map[string]interface{}) uint64 {
		return m["up"].(uint64) + m["down"].(uint64)
	}
	trafficOf := func(m map[string]interface{}) bool {
		return totalOf(m) > 0 || m["active"].(bool)
	}
	sort.Slice(progs, func(i, j int) bool {
		ti, tj := trafficOf(progs[i]), trafficOf(progs[j])
		if ti != tj {
			return ti // 有流量的排最前
		}
		if ti && tj {
			if totalOf(progs[i]) != totalOf(progs[j]) {
				return totalOf(progs[i]) > totalOf(progs[j])
			}
		}
		li, lj := progs[i]["label"].(string), progs[j]["label"].(string)
		if (li != "") != (lj != "") {
			return li != "" // 有中文名的应用排前面
		}
		if progs[i]["pids"].(int) != progs[j]["pids"].(int) {
			return progs[i]["pids"].(int) > progs[j]["pids"].(int)
		}
		return progs[i]["key"].(string) < progs[j]["key"].(string)
	})
	if len(progs) > 80 {
		progs = progs[:80]
	}

	effs := evaluateRules(now)
	effByID := map[string]EffRule{}
	for _, e := range effs {
		effByID[e.Rule.ID] = e
	}
	rulesOut := []map[string]interface{}{}
	cfgMu.RLock()
	for _, r := range cfg.Rules {
		m := map[string]interface{}{
			"id": r.ID, "type": r.Type, "target": r.Target, "name": r.Name,
			"up_kbps": r.UpKbps, "quota_gb": r.QuotaGB, "over_action": r.OverAction,
			"over_kbps": r.OverKbps, "enabled": r.Enabled, "include_proxy": ruleIncludesProxy(r),
			"used_bytes":   subjectMonthlyFrom(sumsMonth, r),
			"used_proxy":   subjectMonthlyProxyPart(sumsMonth, r),
			"is_human_uid": r.Type == "user" && isHumanUID(r.Target),
		}
		if e, ok := effByID[r.ID]; ok {
			m["over"] = e.Over
			m["effective_rate"] = e.RateKbps
			m["effective_blocked"] = e.Blocked
		} else {
			m["over"] = false
			m["effective_rate"] = 0
			m["effective_blocked"] = false
		}
		rulesOut = append(rulesOut, m)
	}
	cfgMu.RUnlock()

	enforceMu.Lock()
	errs := append([]string{}, lastApplyErrs...)
	at := lastApplyAt.Format(time.RFC3339)
	enforceMu.Unlock()

	// 应用账号 / 系统服务通道（非 root 的系统账号：迅雷 uid 959、www-data 712 等），
	// 供「应用账号」规则下拉选择；按 skuid 直接限速/限额，不受进程名变化影响。
	appsOut := []map[string]interface{}{}
	for subj, v := range sumsMonth {
		if !strings.HasPrefix(subj, "u:") {
			continue
		}
		uid, err := strconv.Atoi(strings.TrimPrefix(subj, "u:"))
		if err != nil || !isAppUID(uid) {
			continue
		}
		appsOut = append(appsOut, map[string]interface{}{
			"uid": uid, "name": channelLabel(uid), "role": acctName(uid), "up": v[0], "down": v[1],
		})
	}
	sort.Slice(appsOut, func(i, j int) bool {
		return appsOut[i]["up"].(uint64)+appsOut[i]["down"].(uint64) > appsOut[j]["up"].(uint64)+appsOut[j]["down"].(uint64)
	})

	host, _ := os.Hostname()
	writeJSON(w, 200, map[string]interface{}{
		"version": appVersion,
		"host":    host,
		"iface":   ifaceName,
		"ips":     hostIPs(),
		"caps": map[string]interface{}{
			"tc":        binTc != "",
			"nft":       binNft != "",
			"cgroup_v2": cgroupV2Enabled(),
			"root":      os.Getuid() == 0,
		},
		"users":            usersOut,
		"apps":             appsOut,
		"rules":            rulesOut,
		"programs":         progs,
		"proxy_uid":        proxyUID(),
		"proxy_label":      channelLabel(proxyUID()),
		"proxy_owner_uid":  proxyOwnerUID(),
		"proxy_owner_name": proxyOwnerName(),
		"enforce":          map[string]interface{}{"at": at, "errors": errs},
	})
}

func proxyOwnerName() string {
	if uid := proxyOwnerUID(); uid > 0 {
		return acctName(uid)
	}
	return ""
}

// handleProxyOwner 设置网页/手机 App 反代流量的归属账号（0=自动归主账号）。
func handleProxyOwner(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]interface{}{"ok": false, "error": "POST only"})
		return
	}
	var req struct {
		UID int `json:"uid"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "参数格式错误"})
		return
	}
	if req.UID != 0 {
		ok := false
		usersMu.RLock()
		for _, u := range users {
			if u.UID == req.UID && u.UID >= 1000 && u.UID < 65534 && !strings.Contains(strings.ToLower(u.Name), "guest") {
				ok = true
				break
			}
		}
		usersMu.RUnlock()
		if !ok {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "只能选择普通登录账号"})
			return
		}
	}
	cfgMu.Lock()
	cfg.ProxyOwnerUID = req.UID
	err := saveConfigLocked()
	cfgMu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]interface{}{"ok": false, "error": "保存配置失败: " + err.Error()})
		return
	}
	proxyOwnerOverride.Store(int64(req.UID))
	writeJSON(w, 200, map[string]interface{}{"ok": true, "proxy_owner_uid": proxyOwnerUID(), "proxy_owner_name": proxyOwnerName()})
}

type ruleReq struct {
	ID           string  `json:"id"`
	Type         string  `json:"type"`
	Target       string  `json:"target"`
	Name         string  `json:"name"`
	UpKbps       int     `json:"up_kbps"`
	QuotaGB      float64 `json:"quota_gb"`
	OverAction   string  `json:"over_action"`
	OverKbps     int     `json:"over_kbps"`
	Enabled      *bool   `json:"enabled"`
	IncludeProxy bool    `json:"include_proxy"`
	Action       string  `json:"action"` // "delete" or "" / "save"
}

// isHumanUID 是否为普通登录用户（uid>=1000）；root 与各类系统/应用账号不算
func isHumanUID(s string) bool {
	uid, err := strconv.Atoi(strings.TrimSpace(s))
	return err == nil && uid >= 1000 && uid < 65534
}

// isAppUIDStr 是否为飞牛应用/系统服务专用账号（非 root 的系统账号，如 xunlei-app=959、www-data=712）
func isAppUIDStr(s string) bool {
	uid, err := strconv.Atoi(strings.TrimSpace(s))
	return err == nil && isAppUID(uid)
}

func appendWarn(old, add string) string {
	if old == "" {
		return add
	}
	return old + " " + add
}

func handleRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]interface{}{"ok": false, "error": "POST only"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "read body"})
		return
	}
	var req ruleReq
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "bad json: " + err.Error()})
		return
	}

	cfgMu.Lock()
	if req.Action == "delete" || req.Action == "toggle_off" || req.Action == "toggle_on" {
		found := false
		for i := range cfg.Rules {
			if cfg.Rules[i].ID == req.ID {
				found = true
				if req.Action == "delete" {
					cfg.Rules = append(cfg.Rules[:i], cfg.Rules[i+1:]...)
				} else {
					cfg.Rules[i].Enabled = req.Action == "toggle_on"
				}
				break
			}
		}
		if !found {
			cfgMu.Unlock()
			writeJSON(w, 404, map[string]interface{}{"ok": false, "error": "rule not found"})
			return
		}
		err := saveConfigLocked()
		cfgMu.Unlock()
		if err != nil {
			writeJSON(w, 500, map[string]interface{}{"ok": false, "error": "save failed: " + err.Error()})
			return
		}
		writeJSON(w, 200, map[string]interface{}{"ok": true})
		return
	}

	// save/update
	req.Type = lower(req.Type)
	req.Target = strings.TrimSpace(req.Target)
	if req.Type != "user" && req.Type != "program" && req.Type != "app" {
		cfgMu.Unlock()
		writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "类型必须为 user、program 或 app"})
		return
	}
	if req.Target == "" {
		cfgMu.Unlock()
		writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "目标不能为空"})
		return
	}
	warn := ""
	if req.Type == "user" {
		if _, err := strconv.Atoi(req.Target); err != nil {
			cfgMu.Unlock()
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "账号目标必须为 uid 数字"})
			return
		}
		if !isHumanUID(req.Target) {
			cfgMu.Unlock()
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "账号规则仅支持普通登录用户（uid≥1000）；迅雷等应用账号请选「应用账号 / 系统服务通道」，网页反代流量可在普通账号规则上勾选「包含网页反代流量」"})
			return
		}
	} else if req.Type == "app" {
		if _, err := strconv.Atoi(req.Target); err != nil {
			cfgMu.Unlock()
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "应用账号目标必须为 uid 数字"})
			return
		}
		if !isAppUIDStr(req.Target) {
			cfgMu.Unlock()
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "应用账号规则仅支持非 root 的系统/应用专用账号（uid 1-999）"})
			return
		}
		req.IncludeProxy = false
	} else {
		// 程序规则：把关键字（如 xunlei）对齐到与流量统计完全一致的进程名
		exact, cands := resolveProgTarget(req.Target)
		if len(cands) > 1 {
			warn = "关键字「" + req.Target + "」匹配到多个程序：" + strings.Join(cands, "、") + "，请从列表里选择确切程序名，否则额度统计可能对不上。"
		}
		req.Target = exact
		req.IncludeProxy = false
	}
	if req.UpKbps < 0 || req.UpKbps > 10*1024*1024 {
		cfgMu.Unlock()
		writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "限速值不合法（kbps，0 表示不限）"})
		return
	}
	if req.QuotaGB < 0 || req.QuotaGB > 1e6 {
		cfgMu.Unlock()
		writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "月额度不合法（GB，0 表示不限）"})
		return
	}
	if req.OverAction != "block" && req.OverAction != "throttle" {
		req.OverAction = "throttle"
	}
	if req.OverKbps <= 0 {
		req.OverKbps = 128
	}
	if req.Type == "user" {
		if uid, err := strconv.Atoi(req.Target); err == nil {
			req.Name = userName(uid)
		}
	} else if req.Type == "app" {
		if uid, err := strconv.Atoi(req.Target); err == nil {
			req.Name = channelLabel(uid)
		}
	} else {
		if l := progLabel(req.Target); l != "" {
			req.Name = l
		} else {
			req.Name = req.Target
		}
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	rule := Rule{
		ID: req.ID, Type: req.Type, Target: req.Target, Name: req.Name,
		UpKbps: req.UpKbps, QuotaGB: req.QuotaGB, OverAction: req.OverAction,
		OverKbps: req.OverKbps, Enabled: enabled, IncludeProxy: req.IncludeProxy,
	}
	if rule.Type == "user" && rule.IncludeProxy && rule.ID == "" {
		// 如果已有“包含网页反代”的账号规则，提醒避免重复叠加额度
		for _, old := range cfg.Rules {
			if old.Type == "user" && old.IncludeProxy && old.Target != rule.Target {
				warn = appendWarn(warn, "网页反代通道（Nginx）正被账号「"+old.Name+"」的规则计入，新建规则再次勾选会把同一份反代流量重复计入多个账号额度。")
				break
			}
		}
	}
	if rule.ID == "" {
		rule.ID = newID()
		cfg.Rules = append(cfg.Rules, rule)
	} else {
		found := false
		for i := range cfg.Rules {
			if cfg.Rules[i].ID == rule.ID {
				cfg.Rules[i] = rule
				found = true
				break
			}
		}
		if !found {
			cfg.Rules = append(cfg.Rules, rule)
		}
	}
	err = saveConfigLocked()
	cfgMu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]interface{}{"ok": false, "error": "save failed: " + err.Error()})
		return
	}
	// trigger immediate enforcement
	go func() {
		time.Sleep(100 * time.Millisecond)
		applyAllNow()
	}()
	resp := map[string]interface{}{"ok": true, "rule": rule}
	if warn != "" {
		resp["warn"] = warn
	}
	writeJSON(w, 200, resp)
}

func handleDiag(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(buildDiag()))
}

func handleCleanup(w http.ResponseWriter, r *http.Request) {
	cleanupAll()
	enforceMu.Lock()
	lastApplySig = ""
	lastApplyErrs = nil
	enforceMu.Unlock()
	writeJSON(w, 200, map[string]interface{}{"ok": true})
}
