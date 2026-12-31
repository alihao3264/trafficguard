package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- config / rules ----------

type Rule struct {
	ID           string  `json:"id"`
	Type         string  `json:"type"` // "user" | "program"
	Target       string  `json:"target"`
	Name         string  `json:"name"`
	UpKbps       int     `json:"up_kbps"`
	QuotaGB      float64 `json:"quota_gb"`
	OverAction   string  `json:"over_action"` // "throttle" | "block"
	OverKbps     int     `json:"over_kbps"`
	Enabled      bool    `json:"enabled"`
	IncludeProxy bool    `json:"include_proxy"` // 账号规则：同时计入并限制网页反代通道（Nginx）的流量
}

type Config struct {
	Rules              []Rule  `json:"rules"`
	ProxyOwnerUID      int     `json:"proxy_owner_uid,omitempty"` // 网页反代流量归属账号（0=自动归主账号）
	XunleiEnabled      bool    `json:"xunlei_enabled"`
	XunleiUploadMbps   float64 `json:"xunlei_upload_mbps"`
	XunleiDownloadMbps float64 `json:"xunlei_download_mbps"`
}

var (
	cfgMu sync.RWMutex
	cfg   = Config{}
)

func configPath() string { return filepath.Join(varDir, "config.json") }

func loadConfig() {
	c := Config{XunleiEnabled: true, XunleiUploadMbps: 8, XunleiDownloadMbps: 0}
	b, err := os.ReadFile(configPath())
	if err == nil {
		var raw map[string]json.RawMessage
		_ = json.Unmarshal(b, &raw)
		var loaded Config
		if json.Unmarshal(b, &loaded) == nil {
			c = loaded
			// 从旧版升级（配置里还没有迅雷双向限速字段）时补齐默认值：启用，上传 8 Mbps，下载不限速
			if raw != nil {
				if _, ok := raw["xunlei_upload_mbps"]; !ok {
					c.XunleiEnabled = true
					c.XunleiUploadMbps = 8
					c.XunleiDownloadMbps = 0
				}
			}
		}
	}
	cfgMu.Lock()
	cfg = c
	cfgMu.Unlock()
	proxyOwnerOverride.Store(int64(c.ProxyOwnerUID))
}

// saveConfigLocked 持久化配置。调用方必须已持有 cfgMu 写锁（本函数内部不得再加锁，
// 否则 RWMutex 不可重入会自锁）。
func saveConfigLocked() error {
	b, _ := json.MarshalIndent(cfg, "", "  ")
	tmp := configPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, configPath())
}

func newID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "r" + hex.EncodeToString(b[:])
}

// ---------- usage store ----------

type bucket struct {
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
}

var (
	usageMu    sync.Mutex
	usage      = map[string]map[string]*bucket{} // hour key (local) -> subject -> bucket
	usageDirty bool
)

func usagePath() string { return filepath.Join(varDir, "usage.json") }

func loadUsage() {
	b, err := os.ReadFile(usagePath())
	if err != nil {
		return
	}
	var u map[string]map[string]*bucket
	if json.Unmarshal(b, &u) == nil && u != nil {
		// prune older than 45 days
		cutoff := time.Now().AddDate(0, 0, -45)
		for hk := range u {
			t, err := time.ParseInLocation("2006010215", hk, time.Local)
			if err != nil || t.Before(cutoff) {
				delete(u, hk)
			}
		}
		usage = u
	}
}

func saveUsage() {
	usageMu.Lock()
	if !usageDirty {
		usageMu.Unlock()
		return
	}
	b, _ := json.Marshal(usage)
	usageDirty = false
	usageMu.Unlock()
	tmp := usagePath() + ".tmp"
	if os.WriteFile(tmp, b, 0644) == nil {
		_ = os.Rename(tmp, usagePath())
	}
}

func usagePersistLoop() {
	for {
		time.Sleep(60 * time.Second)
		saveUsage()
	}
}

func addBucket(sub map[string]*bucket, key string, up, down uint64) {
	b := sub[key]
	if b == nil {
		b = &bucket{}
		sub[key] = b
	}
	b.Up += up
	b.Down += down
}

// usageSum sums usage for hour buckets whose hour-start falls in [from, to)
func usageSum(from, to time.Time) map[string][2]uint64 {
	out := map[string][2]uint64{}
	usageMu.Lock()
	defer usageMu.Unlock()
	for hk, subs := range usage {
		t, err := time.ParseInLocation("2006010215", hk, time.Local)
		if err != nil {
			continue
		}
		if t.Before(from) || !t.Before(to) {
			continue
		}
		for subj, b := range subs {
			cur := out[subj]
			cur[0] += b.Up
			cur[1] += b.Down
			out[subj] = cur
		}
	}
	return out
}

// ---------- realtime ----------

type rtSample struct {
	Up   float64   `json:"up"`
	Down float64   `json:"down"`
	Last time.Time `json:"-"`
}

var (
	rtMu     sync.Mutex
	rtUsers  = map[int]*rtSample{}
	rtProgs  = map[string]*rtSample{}
	lastTotU float64
	lastTotD float64
)

func aggOnce(now time.Time) {
	type delta struct {
		uid  int
		prog string
		up   uint64
		dn   uint64
	}
	var ds []delta
	flowsMu.Lock()
	for k, f := range flows {
		du := f.up - f.lastUp
		dd := f.down - f.lastDown
		f.lastUp = f.up
		f.lastDown = f.down
		if du == 0 && dd == 0 {
			if now.Sub(f.lastSeen) > 120*time.Second {
				delete(flows, k)
			}
			continue
		}
		if !f.hasOwner {
			ownersMu.RLock()
			o, ok := owners[k]
			ownersMu.RUnlock()
			if ok {
				f.owner = o
				f.hasOwner = true
			}
		} else if f.owner.PID == 0 && f.owner.UID >= 0 {
			// 之前用 sock_diag 兜底只拿到 uid，若后续 /proc 拿到进程信息则升级
			ownersMu.RLock()
			o, ok := owners[k]
			ownersMu.RUnlock()
			if ok && o.PID > 0 {
				f.owner = o
			}
		}
		uid := -1
		prog := "未识别"
		if f.hasOwner {
			uid = f.owner.UID
			if f.owner.PID > 0 || f.owner.Exe != "" || f.owner.Comm != "" {
				prog = f.owner.ProgKey()
			} else {
				prog = progFromAppUID(uid)
			}
		}
		ds = append(ds, delta{uid: uid, prog: prog, up: du, dn: dd})
	}
	flowsMu.Unlock()

	hour := now.Format("2006010215")
	uUp := map[int]uint64{}
	uDn := map[int]uint64{}
	pUp := map[string]uint64{}
	pDn := map[string]uint64{}
	var totU, totD uint64
	for _, d := range ds {
		totU += d.up
		totD += d.dn
		if d.uid >= 0 {
			uUp[d.uid] += d.up
			uDn[d.uid] += d.dn
		}
		pUp[d.prog] += d.up
		pDn[d.prog] += d.dn
	}

	usageMu.Lock()
	ub := usage[hour]
	if ub == nil {
		ub = map[string]*bucket{}
		usage[hour] = ub
	}
	if len(ds) > 0 {
		usageDirty = true
	}
	for uid, v := range uUp {
		addBucket(ub, "u:"+strconv.Itoa(uid), v, uDn[uid])
	}
	for uid, v := range uDn {
		if _, ok := uUp[uid]; !ok {
			addBucket(ub, "u:"+strconv.Itoa(uid), 0, v)
		}
	}
	for p, v := range pUp {
		addBucket(ub, "p:"+p, v, pDn[p])
	}
	for p, v := range pDn {
		if _, ok := pUp[p]; !ok {
			addBucket(ub, "p:"+p, 0, v)
		}
	}
	usageMu.Unlock()

	rtMu.Lock()
	for k, s := range rtUsers {
		s.Up *= 0.55
		s.Down *= 0.55
		if now.Sub(s.Last) > 10*time.Minute && s.Up < 64 && s.Down < 64 {
			delete(rtUsers, k)
		}
	}
	for uid, v := range uUp {
		s := rtUsers[uid]
		if s == nil {
			s = &rtSample{}
			rtUsers[uid] = s
		}
		s.Up += float64(v) * 0.6
		s.Last = now
	}
	for uid, v := range uDn {
		s := rtUsers[uid]
		if s == nil {
			s = &rtSample{}
			rtUsers[uid] = s
		}
		s.Down += float64(v) * 0.6
		s.Last = now
	}
	for k, s := range rtProgs {
		s.Up *= 0.55
		s.Down *= 0.55
		if now.Sub(s.Last) > 10*time.Minute && s.Up < 64 && s.Down < 64 {
			delete(rtProgs, k)
		}
	}
	for p, v := range pUp {
		s := rtProgs[p]
		if s == nil {
			s = &rtSample{}
			rtProgs[p] = s
		}
		s.Up += float64(v) * 0.6
		s.Last = now
	}
	for p, v := range pDn {
		s := rtProgs[p]
		if s == nil {
			s = &rtSample{}
			rtProgs[p] = s
		}
		s.Down += float64(v) * 0.6
		s.Last = now
	}
	lastTotU = lastTotU*0.55 + float64(totU)*0.6
	lastTotD = lastTotD*0.55 + float64(totD)*0.6
	rtMu.Unlock()
}

// ---------- rule evaluation ----------

type EffRule struct {
	Rule      Rule   `json:"rule"`
	Index     int    `json:"index"`
	RateKbps  int    `json:"rate_kbps"`
	Blocked   bool   `json:"blocked"`
	Over      bool   `json:"over"`
	UsedBytes uint64 `json:"used_bytes"`
}

func monthStart(now time.Time) time.Time {
	return time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
}

// ruleIncludesProxy 账号规则是否计入/限制网页反代通道流量：
// 显式勾选，或该账号是单账号环境下自动归属的账号（与用量统计口径一致）。
func ruleIncludesProxy(r Rule) bool {
	if r.Type != "user" {
		return false
	}
	if r.IncludeProxy {
		return true
	}
	po := proxyOwnerUID()
	return po > 0 && r.Target == strconv.Itoa(po)
}

// subjectMonthlyFrom 统计规则对象当月（自然月）上传字节数。
// 账号规则包含网页反代时，把 Nginx 反代通道（www-data）的上传也计入该账号额度。
func subjectMonthlyFrom(sums map[string][2]uint64, r Rule) uint64 {
	if r.Type == "program" {
		return sums["p:"+r.Target][0]
	}
	used := sums["u:"+r.Target][0]
	if ruleIncludesProxy(r) {
		used += sums["u:"+strconv.Itoa(proxyUID())][0]
	}
	return used
}

// subjectMonthlyProxyPart 返回账号规则里来自网页反代通道的那部分上传量（用于界面展示）
func subjectMonthlyProxyPart(sums map[string][2]uint64, r Rule) uint64 {
	if !ruleIncludesProxy(r) {
		return 0
	}
	return sums["u:"+strconv.Itoa(proxyUID())][0]
}

func evaluateRules(now time.Time) []EffRule {
	cfgMu.RLock()
	rules := append([]Rule{}, cfg.Rules...)
	cfgMu.RUnlock()
	sums := usageSum(monthStart(now), now.Add(time.Hour))
	var out []EffRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		used := subjectMonthlyFrom(sums, r)
		over := false
		if r.QuotaGB > 0 {
			quotaBytes := uint64(r.QuotaGB * 1024 * 1024 * 1024)
			if used >= quotaBytes {
				over = true
			}
		}
		e := EffRule{Rule: r, Over: over, UsedBytes: used}
		if over {
			if r.OverAction == "block" {
				e.Blocked = true
			} else {
				k := r.OverKbps
				if k <= 0 {
					k = 128
				}
				e.RateKbps = k
			}
		} else {
			e.RateKbps = r.UpKbps
		}
		if e.RateKbps <= 0 && !e.Blocked {
			continue
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Rule.ID < out[j].Rule.ID })
	for i := range out {
		out[i].Index = i
	}
	return out
}

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
