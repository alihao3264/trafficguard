package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 迅雷专用双向限速：与旧版流量统计/规则共用同一张 nft 表与 root HTB，
// 通过保留 mark 0x64 与独立 class 1:100（上传）/ ifb class 1:200（下载）实现。
const (
	xlMarkHex = "0x64"
	xlIfbName = "ifbxl0"
	xlMaxMbps = 10000.0
	xlMinMbps = 0.1
)

// XLConfig 是迅雷双向限速的用户配置（与其他规则一起保存在 config.json）。
type XLConfig struct {
	Enabled      bool    `json:"enabled"`
	UploadMbps   float64 `json:"upload_mbps"`
	DownloadMbps float64 `json:"download_mbps"`
}

type XLDetected struct {
	Iface string `json:"iface"`
	UID   int    `json:"uid"`
	User  string `json:"user"`
}

type XLKernel struct {
	NftTable        bool `json:"nft_table"`
	RootHtb         bool `json:"root_htb"`
	UploadClass     bool `json:"upload_class"`
	DownloadIfb     bool `json:"download_ifb"`
	DownloadClass   bool `json:"download_class"`
	IngressRedirect bool `json:"ingress_redirect"`
}

type XLStatus struct {
	OK             bool       `json:"ok"`
	Version        string     `json:"version"`
	UptimeS        int64      `json:"uptime_s"`
	Config         XLConfig   `json:"config"`
	Detected       XLDetected `json:"detected"`
	Kernel         XLKernel   `json:"kernel"`
	Healthy        bool       `json:"healthy"`
	Active         bool       `json:"active"`
	UploadBps      float64    `json:"upload_bps"`
	DownloadBps    float64    `json:"download_bps"`
	UploadTotal    uint64     `json:"upload_total_bytes"`
	DownloadTotal  uint64     `json:"download_total_bytes"`
	LastApplyAt    string     `json:"last_apply_at,omitempty"`
	LastApplyError string     `json:"last_apply_error,omitempty"`
}

func normalizeXLConfig(c XLConfig) (XLConfig, error) {
	if math.IsNaN(c.UploadMbps) || math.IsInf(c.UploadMbps, 0) ||
		math.IsNaN(c.DownloadMbps) || math.IsInf(c.DownloadMbps, 0) {
		return c, errors.New("限速值格式不正确")
	}
	if c.UploadMbps < 0 || c.DownloadMbps < 0 {
		return c, errors.New("限速值不能为负数，0 表示不限速")
	}
	if c.UploadMbps > xlMaxMbps || c.DownloadMbps > xlMaxMbps {
		return c, fmt.Errorf("限速值不能超过 %.0f Mbps", xlMaxMbps)
	}
	c.UploadMbps = math.Round(c.UploadMbps*100) / 100
	c.DownloadMbps = math.Round(c.DownloadMbps*100) / 100
	if c.UploadMbps > 0 && c.UploadMbps < xlMinMbps {
		return c, fmt.Errorf("上传限速不能小于 %.1f Mbps（填 0 表示不限速）", xlMinMbps)
	}
	if c.DownloadMbps > 0 && c.DownloadMbps < xlMinMbps {
		return c, fmt.Errorf("下载限速不能小于 %.1f Mbps（填 0 表示不限速）", xlMinMbps)
	}
	if c.Enabled && c.UploadMbps == 0 && c.DownloadMbps == 0 {
		return c, errors.New("启用限速时，上传和下载不能同时为 0（0 表示不限速）")
	}
	return c, nil
}

func mbpsToKbit(mbps float64) int {
	if mbps <= 0 {
		return 0
	}
	return int(math.Round(mbps * 1000))
}

func burstForXunlei(kbit int) string {
	b := kbit * 8
	if b < 16000 {
		b = 16000
	}
	if b > 512000 {
		b = 512000
	}
	return fmt.Sprintf("%dk", b/1000)
}

func xunleiCfgSnapshot() XLConfig {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return XLConfig{
		Enabled:      cfg.XunleiEnabled,
		UploadMbps:   cfg.XunleiUploadMbps,
		DownloadMbps: cfg.XunleiDownloadMbps,
	}
}

func xunleiExpectedActive(c XLConfig) bool {
	return c.Enabled && (mbpsToKbit(c.UploadMbps) > 0 || mbpsToKbit(c.DownloadMbps) > 0)
}

// detectXunleiUID 识别迅雷应用账号 xunlei-app 的 uid。
func detectXunleiUID() int {
	if out, err := runCmd(5*time.Second, "id", "-u", "xunlei-app"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(out)); err == nil && n > 0 {
			return n
		}
	}
	if n := lookupUID("xunlei-app", 0); n > 0 {
		return n
	}
	// fallback: 找迅雷进程的 uid
	if ents, err := os.ReadDir("/proc"); err == nil {
		for _, e := range ents {
			pid, err := strconv.Atoi(e.Name())
			if err != nil {
				continue
			}
			pi, ok := readPidInfo(pid)
			if !ok {
				continue
			}
			if strings.HasPrefix(strings.ToLower(pi.comm), "xunlei") || strings.Contains(strings.ToLower(pi.exe), "xunlei") {
				if pi.uid > 0 && pi.uid < 1000 {
					return pi.uid
				}
			}
		}
	}
	return 0
}

func inspectXunleiKernel(iface string) XLKernel {
	var k XLKernel
	if out, err := runCmd(5*time.Second, "nft", "list", "table", "inet", "trafficguard"); err == nil &&
		strings.Contains(out, "table inet trafficguard") {
		k.NftTable = true
	}
	if iface != "" {
		if q, err := runCmd(5*time.Second, "tc", "qdisc", "show", "dev", iface); err == nil &&
			strings.Contains(q, "qdisc htb 1: root") {
			k.RootHtb = true
		}
		if c, err := runCmd(5*time.Second, "tc", "class", "show", "dev", iface); err == nil &&
			strings.Contains(c, "class htb 1:100") {
			k.UploadClass = true
		}
		if f, err := runCmd(5*time.Second, "tc", "filter", "show", "dev", iface, "ingress"); err == nil &&
			strings.Contains(f, xlIfbName) {
			k.IngressRedirect = true
		}
	}
	if _, err := runCmd(5*time.Second, "ip", "link", "show", "dev", xlIfbName); err == nil {
		k.DownloadIfb = true
		if c, err := runCmd(5*time.Second, "tc", "class", "show", "dev", xlIfbName); err == nil &&
			strings.Contains(c, "class htb 1:200") {
			k.DownloadClass = true
		}
	}
	return k
}

func xunleiHealthyFor(c XLConfig, k XLKernel, iface string) bool {
	if !xunleiExpectedActive(c) {
		return true
	}
	if iface == "" || !k.NftTable {
		return false
	}
	if mbpsToKbit(c.UploadMbps) > 0 && (!k.RootHtb || !k.UploadClass) {
		return false
	}
	if mbpsToKbit(c.DownloadMbps) > 0 && (!k.DownloadIfb || !k.DownloadClass || !k.IngressRedirect) {
		return false
	}
	return true
}

var (
	xlSpeedMu    sync.Mutex
	xlPrevUp     uint64
	xlPrevDown   uint64
	xlPrevSample time.Time
	xlUpBps      float64
	xlDownBps    float64
)

var xlSentRe = regexp.MustCompile(`Sent\s+(\d+)\s+bytes`)

func parseTcSent(out, classid string) uint64 {
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if strings.Contains(line, "class htb "+classid) {
			for j := i; j < len(lines) && j < i+12; j++ {
				if m := xlSentRe.FindStringSubmatch(lines[j]); m != nil {
					n, _ := strconv.ParseUint(m[1], 10, 64)
					return n
				}
			}
		}
	}
	return 0
}

func resetXunleiSpeedSample() {
	xlSpeedMu.Lock()
	xlPrevUp, xlPrevDown = 0, 0
	xlPrevSample = time.Time{}
	xlUpBps, xlDownBps = 0, 0
	xlSpeedMu.Unlock()
}

func xunleiStatus() XLStatus {
	c := xunleiCfgSnapshot()
	iface := detectIface()
	uid := detectXunleiUID()
	k := inspectXunleiKernel(iface)
	st := XLStatus{
		OK:      true,
		Version: appVersion,
		UptimeS: int64(time.Since(startAt).Seconds()),
		Config:  c,
		Detected: XLDetected{
			Iface: iface,
			UID:   uid,
			User:  "xunlei-app",
		},
		Kernel:  k,
		Healthy: xunleiHealthyFor(c, k, iface),
		Active:  xunleiExpectedActive(c) && xunleiHealthyFor(c, k, iface),
	}
	enforceMu.Lock()
	if !lastApplyAt.IsZero() {
		st.LastApplyAt = lastApplyAt.Format(time.RFC3339)
	}
	if !st.Healthy && len(lastApplyErrs) > 0 {
		st.LastApplyError = lastApplyErrs[0]
	}
	enforceMu.Unlock()

	if k.UploadClass {
		if out, err := runCmd(5*time.Second, "tc", "-s", "class", "show", "dev", iface); err == nil {
			st.UploadTotal = parseTcSent(out, "1:100")
		}
	}
	if k.DownloadClass {
		if out, err := runCmd(5*time.Second, "tc", "-s", "class", "show", "dev", xlIfbName); err == nil {
			st.DownloadTotal = parseTcSent(out, "1:200")
		}
	}

	now := time.Now()
	xlSpeedMu.Lock()
	if xlPrevSample.IsZero() {
		xlPrevSample = now
		xlPrevUp = st.UploadTotal
		xlPrevDown = st.DownloadTotal
	} else if dt := now.Sub(xlPrevSample).Seconds(); dt >= 0.2 {
		if st.UploadTotal >= xlPrevUp {
			xlUpBps = float64(st.UploadTotal-xlPrevUp) / dt
		} else {
			xlUpBps = 0
		}
		if st.DownloadTotal >= xlPrevDown {
			xlDownBps = float64(st.DownloadTotal-xlPrevDown) / dt
		} else {
			xlDownBps = 0
		}
		xlPrevUp = st.UploadTotal
		xlPrevDown = st.DownloadTotal
		xlPrevSample = now
	}
	if !k.UploadClass {
		xlUpBps = 0
	}
	if !k.DownloadClass {
		xlDownBps = 0
	}
	st.UploadBps = xlUpBps
	st.DownloadBps = xlDownBps
	xlSpeedMu.Unlock()
	return st
}

// cleanupXunleiDownload 撤掉本应用创建的入站重定向与 ifb 设备（可重复执行）。
func cleanupXunleiDownload(iface string) {
	ifaces := map[string]bool{}
	if iface != "" {
		ifaces[iface] = true
	}
	if ents, err := os.ReadDir("/sys/class/net"); err == nil {
		for _, e := range ents {
			if e.Name() != "lo" && e.Name() != xlIfbName {
				ifaces[e.Name()] = true
			}
		}
	}
	for dev := range ifaces {
		out, err := runCmd(5*time.Second, "tc", "filter", "show", "dev", dev, "ingress")
		if err == nil && strings.Contains(out, xlIfbName) {
			for _, pref := range []string{"49140", "49141"} {
				_, _ = runCmd(5*time.Second, "tc", "filter", "del", "dev", dev, "ingress", "pref", pref)
			}
		}
	}
	if _, err := runCmd(5*time.Second, "ip", "link", "show", "dev", xlIfbName); err == nil {
		_, _ = runCmd(5*time.Second, "ip", "link", "del", xlIfbName)
	}
}

// applyXunleiDownload 配置迅雷下载方向的 conntrack 标记 + ifb 入站整形。
func applyXunleiDownload(iface string, downKbit int) error {
	for _, m := range []string{"ifb", "act_ct", "act_connmark", "sch_htb", "sch_clsact", "cls_u32", "cls_fw"} {
		_, _ = runCmd(5*time.Second, "modprobe", m)
	}
	if _, err := runCmd(5*time.Second, "ip", "link", "add", xlIfbName, "type", "ifb"); err != nil {
		return errors.New("创建下载整形网卡失败: " + err.Error())
	}
	mtu := "1500"
	if b, err := os.ReadFile(filepath.Join("/sys/class/net", iface, "mtu")); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			mtu = s
		}
	}
	if _, err := runCmd(5*time.Second, "ip", "link", "set", "dev", xlIfbName, "mtu", mtu); err != nil {
		return err
	}
	if _, err := runCmd(5*time.Second, "ip", "link", "set", "dev", xlIfbName, "txqueuelen", "1000"); err != nil {
		return err
	}
	if _, err := runCmd(5*time.Second, "ip", "link", "set", "dev", xlIfbName, "up"); err != nil {
		return err
	}
	if _, err := runCmd(5*time.Second, "tc", "qdisc", "replace", "dev", xlIfbName, "root", "handle", "1:", "htb", "default", "9999", "r2q", "10"); err != nil {
		return err
	}
	if _, err := runCmd(5*time.Second, "tc", "class", "replace", "dev", xlIfbName, "parent", "1:", "classid", "1:1", "htb", "rate", "1Gbit", "ceil", "1Gbit"); err != nil {
		return err
	}
	if _, err := runCmd(5*time.Second, "tc", "class", "replace", "dev", xlIfbName, "parent", "1:1", "classid", "1:9999", "htb", "rate", "1Gbit", "ceil", "1Gbit"); err != nil {
		return err
	}
	rate := fmt.Sprintf("%dkbit", downKbit)
	burst := burstForXunlei(downKbit)
	if _, err := runCmd(5*time.Second, "tc", "class", "replace", "dev", xlIfbName, "parent", "1:1", "classid", "1:200", "htb", "rate", rate, "ceil", rate, "burst", burst, "cburst", burst); err != nil {
		return err
	}
	if _, err := runCmd(5*time.Second, "tc", "qdisc", "add", "dev", xlIfbName, "clsact"); err != nil &&
		!strings.Contains(strings.ToLower(err.Error()), "file exists") {
		return err
	}
	// 在 ifb egress 上查 conntrack，把 ct mark 拷贝到 skb mark，再交给 root htb 分类。
	if _, err := runCmd(5*time.Second, "tc", "filter", "add", "dev", xlIfbName, "egress", "protocol", "all", "pref", "1", "u32", "match", "u32", "0", "0", "action", "ct", "pipe", "action", "connmark", "continue"); err != nil {
		return err
	}
	if _, err := runCmd(5*time.Second, "tc", "filter", "add", "dev", xlIfbName, "parent", "1:", "protocol", "ip", "pref", "10", "handle", xlMarkHex, "fw", "flowid", "1:200"); err != nil {
		return err
	}
	if _, err := runCmd(5*time.Second, "tc", "filter", "add", "dev", xlIfbName, "parent", "1:", "protocol", "ipv6", "pref", "11", "handle", xlMarkHex, "fw", "flowid", "1:200"); err != nil {
		return err
	}

	// 确保主网卡有 clsact/ingress 挂载点。
	q, _ := runCmd(5*time.Second, "tc", "qdisc", "show", "dev", iface)
	if !strings.Contains(q, "clsact") && !strings.Contains(q, "qdisc ingress") {
		if _, err := runCmd(5*time.Second, "tc", "qdisc", "add", "dev", iface, "clsact"); err != nil {
			return err
		}
	}
	// 最后一步才把入站流量重定向到 ifb，避免半配置状态下断网。
	if _, err := runCmd(5*time.Second, "tc", "filter", "add", "dev", iface, "ingress", "protocol", "ip", "pref", "49140", "u32", "match", "u32", "0", "0", "action", "mirred", "egress", "redirect", "dev", xlIfbName); err != nil {
		return err
	}
	if _, err := runCmd(5*time.Second, "tc", "filter", "add", "dev", iface, "ingress", "protocol", "ipv6", "pref", "49141", "u32", "match", "u32", "0", "0", "action", "mirred", "egress", "redirect", "dev", xlIfbName); err != nil {
		return err
	}
	return nil
}

// ---------- API ----------

func writeXunleiResult(w http.ResponseWriter, errMsg string) {
	st := xunleiStatus()
	if errMsg == "" && st.LastApplyError != "" {
		errMsg = st.LastApplyError
	}
	if errMsg != "" {
		writeJSON(w, 200, map[string]interface{}{"ok": false, "error": errMsg, "status": st})
		return
	}
	writeJSON(w, 200, map[string]interface{}{"ok": true, "status": st})
}

func handleXunleiStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	writeJSON(w, 200, xunleiStatus())
}

func handleXunleiConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	defer r.Body.Close()
	var req XLConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "请求格式不正确"})
		return
	}
	norm, err := normalizeXLConfig(req)
	if err != nil {
		writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	cfgMu.Lock()
	cfg.XunleiEnabled = norm.Enabled
	cfg.XunleiUploadMbps = norm.UploadMbps
	cfg.XunleiDownloadMbps = norm.DownloadMbps
	err = saveConfigLocked()
	cfgMu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]interface{}{"ok": false, "error": "保存配置失败: " + err.Error()})
		return
	}
	applyAllNow()
	writeXunleiResult(w, "")
}

func handleXunleiDisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	cfgMu.Lock()
	cfg.XunleiEnabled = false
	err := saveConfigLocked()
	cfgMu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]interface{}{"ok": false, "error": "保存配置失败: " + err.Error()})
		return
	}
	applyAllNow()
	writeXunleiResult(w, "")
}

func handleXunleiReapply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	applyAllNow()
	writeXunleiResult(w, "")
}
