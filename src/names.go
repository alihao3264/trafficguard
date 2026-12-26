package main

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var proxyUIDCache atomic.Value

// ---------- 友好名称 ----------

type nameRule struct {
	kw    string
	label string
}

// 按进程可执行文件名（小写包含匹配，自上而下优先）映射到中文友好名
var progNameRules = []nameRule{
	{"未识别", "未识别流量"},
	{"trafficguard", "流量卫士（本应用）"},
	{"xunlei", "迅雷"},
	{"qbittorrent", "qBittorrent"},
	{"aria2", "Aria2 下载器"},
	{"transmission", "Transmission"},
	{"alist", "AList 网盘"},
	{"cloudflared", "Cloudflare 隧道"},
	{"mihomo", "Mihomo 代理"},
	{"clash", "Clash for fnOS"},
	{"v2ray", "V2Ray 代理"},
	{"sing-box", "sing-box 代理"},
	{"nginx", "网页反代通道（Nginx）"},
	{"caddy", "Caddy 网页服务"},
	{"apache", "Apache 网页服务"},
	{"httpd", "网页服务"},
	{"smbd", "Samba 文件共享"},
	{"samba", "Samba 文件共享"},
	{"nmbd", "Samba 局域网发现"},
	{"sftp-server", "SFTP 文件传输"},
	{"sshd", "SSH 远程登录"},
	{"fnos-quark", "飞牛夸克下载器"},
	{"fnos-remote-desktop", "远程桌面 RDP"},
	{"fygo", "Chrome 浏览器"},
	{"chromium", "Chrome 浏览器"},
	{"chrome", "Chrome 浏览器"},
	{"tomato", "番茄小说下载器"},
	{"trim-media", "飞牛影视"},
	{"trim-music", "飞牛音乐"},
	{"trim-photos", "飞牛相册"},
	{"trim-preview", "文件预览"},
	{"trim-sharelink", "分享链接"},
	{"trim-snapshots", "文件快照"},
	{"trim-tty", "远程终端"},
	{"trim.sync", "飞牛同步"},
	{"sync_server", "飞牛同步"},
	{"trim.security", "安全中心"},
	{"trim_app_center", "应用中心"},
	{"trim-connect", "飞牛 Connect 远程访问"},
	{"trim_open_gateway", "应用网关"},
	{"trim_http_cgi", "网页管理后台"},
	{"trim_file_monitor", "文件变更监控"},
	{"trim_license", "系统授权服务"},
	{"trim_sac", "访问权限服务"},
	{"trim_tfa", "二次验证服务"},
	{"trim-", "飞牛系统服务"},
	{"trim_", "飞牛系统服务"},
	{"trim", "飞牛系统服务"},
	{"wol-manager", "网络唤醒管理"},
	{"docs", "Office 文档服务"},
	{"docservice", "Office 文档服务"},
	{"mediasrv", "飞牛影视服务"},
	{"imagesrv", "飞牛相册服务"},
	{"finder_service", "文件搜索服务"},
	{"filestor_service", "文件存储服务"},
	{"backup_service", "备份服务"},
	{"updatemgr", "系统更新服务"},
	{"accountsrv", "账号服务"},
	{"usersrv", "用户服务"},
	{"uploadsrv", "上传服务"},
	{"dlcenter", "下载中心"},
	{"multiple-downloads", "批量下载服务"},
	{"auto_thumbnailer", "缩略图生成"},
	{"converter", "媒体转码服务"},
	{"resmon_service", "资源监控服务"},
	{"security_service", "安全服务"},
	{"share_service", "文件共享服务"},
	{"upnp_service", "UPnP 端口映射"},
	{"network_service", "网络服务"},
	{"extdev_service", "外设服务"},
	{"sysdiag", "系统诊断服务"},
	{"sysinfo_service", "系统信息服务"},
	{"sysrestore_service", "系统恢复服务"},
	{"eventlogger_service", "事件日志服务"},
	{"cloud_storage_dav", "云盘挂载服务"},
	{"dsmgr", "存储管理服务"},
	{"ipblocker", "IP 封禁服务"},
	{"file-version", "文件版本服务"},
	{"MDCx", "影视刮削服务"},
	{"dockerd", "Docker 服务"},
	{"containerd", "Docker 容器运行时"},
	{"docker-proxy", "Docker 端口转发"},
	{"syncthing", "Syncthing 同步"},
	{"cupsd", "打印服务"},
	{"wsdd", "Windows 网络发现"},
	{"avahi", "局域网服务发现"},
	{"rclone", "Rclone 云盘同步"},
	{"python", "Python 程序"},
	{"node", "Node.js 程序"},
	{"java", "Java 程序"},
}

// progLabel 返回进程的友好显示名；没有匹配时返回空串（由调用方回退为原始名）
func progLabel(key string) string {
	k := lower(key)
	if k == "" {
		return ""
	}
	for _, r := range progNameRules {
		if strings.Contains(k, r.kw) {
			return r.label
		}
	}
	return ""
}

// lookupUID 按 /etc/passwd 用户名查 uid，查不到返回 fallback
func lookupUID(name string, fallback int) int {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return fallback
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Split(sc.Text(), ":")
		if len(fs) >= 3 && fs[0] == name {
			if uid, err := strconv.Atoi(fs[2]); err == nil {
				return uid
			}
		}
	}
	return fallback
}

// proxyUID 飞牛网页服务（Nginx）worker 的运行账号 www-data 的 uid。
// 手机 App / 网页访问经 Nginx 反向代理的流量，在 socket 层都属于这个 uid。
func proxyUID() int {
	if v, ok := proxyUIDCache.Load().(int); ok && v > 0 {
		return v
	}
	u := lookupUID("www-data", 712)
	proxyUIDCache.Store(u)
	return u
}

// progFromAppUID 只知道 socket 属主 uid、拿不到进程信息时的程序键兜底。
// 例如 uid 959 -> xunlei-app（显示为“迅雷”），uid 712 -> nginx（网页反代通道）。
func progFromAppUID(uid int) string {
	if uid == proxyUID() {
		return "nginx"
	}
	if uid <= 0 {
		return "未识别"
	}
	n := acctName(uid)
	if n == "" || strings.HasPrefix(n, "uid ") {
		return "未识别"
	}
	return n
}

// isAppUID 是否为飞牛应用/系统服务专用账号（非 root、非普通登录用户）
func isAppUID(uid int) bool {
	return uid > 0 && uid < 1000
}

// proxyOwnerOverride 是用户在界面指定的反代归属账号（0 表示自动选择主账号）。
// 单独用 atomic 保存，避免在持有 cfgMu 的代码路径里再次读 cfg 造成锁递归。
var proxyOwnerOverride atomic.Int64

// proxyOwnerUID 返回“网页反代流量”归属的账号 uid。
// 手机 App / 网页访问 NAS 经 Nginx 反代的连接在系统层只属于 www-data（uid 712），
// 内核按 socket 所有者记账，拿不到具体登录账号；因此把反代流量归属到用户指定的账号，
// 未指定时默认归属主账号（uid 最小、非访客的普通登录账号，飞牛上首个创建的账号即管理员）。
// 账号规则与额度统计同样按这个归属计算。没有任何普通账号时返回 0。
func proxyOwnerUID() int {
	usersMu.RLock()
	defer usersMu.RUnlock()
	isOrdinary := func(u UserInfo) bool {
		return u.UID >= 1000 && u.UID < 65534 && !strings.Contains(strings.ToLower(u.Name), "guest")
	}
	if want := int(proxyOwnerOverride.Load()); want > 0 {
		for _, u := range users {
			if u.UID == want && isOrdinary(u) {
				return want
			}
		}
	}
	owner := 0
	for _, u := range users {
		if isOrdinary(u) {
			if owner == 0 || u.UID < owner {
				owner = u.UID
			}
		}
	}
	return owner
}

// channelLabel 系统服务账号作为“通道”展示时的名称（不再当作个人账号）
func channelLabel(uid int) string {
	switch uid {
	case 0:
		return "系统服务（root / 内核守护进程）"
	case proxyUID():
		return "网页服务通道（Nginx 反向代理）"
	}
	// 常见应用专用账号：优先用账号对应的程序友好名
	n := acctName(uid)
	if l := progLabel(n); l != "" {
		return l + "（应用账号）"
	}
	if strings.HasPrefix(n, "uid ") {
		return "系统账号 " + n
	}
	return n + "（系统账号）"
}

// acctRole 账号角色：root/系统账号/普通用户
func acctRole(uid int) string {
	switch {
	case uid == 0:
		return "系统管理员"
	case uid < 1000:
		return "系统账号"
	default:
		return "用户"
	}
}

// acctName 账号的简短名称：去掉 "www-data (712)" 这类重复后缀，未命名 uid 显示为 "uid 61623"
func acctName(uid int) string {
	n := userName(uid)
	if strings.HasPrefix(n, "uid-") {
		return "uid " + strconv.Itoa(uid)
	}
	if i := strings.LastIndex(n, " ("); i > 0 && strings.HasSuffix(n, ")") {
		n = n[:i]
	}
	return n
}

// acctDisplay 账号的完整显示名，例如 "alihao（用户，uid 1000）"
func acctDisplay(uid int) string {
	n := acctName(uid)
	if strings.HasPrefix(n, "uid ") {
		return n + "（" + acctRole(uid) + "）"
	}
	return n + "（" + acctRole(uid) + "，uid " + strconv.Itoa(uid) + "）"
}

// ---------- 实时进程清单 ----------

type procItem struct {
	Key      string `json:"key"`       // 与统计一致的程序键（exe 文件名）
	Label    string `json:"label"`     // 友好名
	Pids     int    `json:"pids"`      // 进程数
	UID      int    `json:"uid"`       // 代表 uid
	UName    string `json:"uname"`     // 账号显示名
	InCgroup bool   `json:"in_cgroup"` // 已被某条程序规则纳入 cgroup
}

// listLiveProcs 扫描 /proc，按程序键聚合当前正在运行的进程（有可执行文件的用户态进程）。
func listLiveProcs() []procItem {
	byKey := map[string]*procItem{}
	uidCount := map[string]map[int]int{}
	d, err := os.Open("/proc")
	if err != nil {
		return nil
	}
	names, _ := d.Readdirnames(-1)
	d.Close()

	// 已被规则接管的 cgroup 里包含的 pid
	inCgPids := map[int]bool{}
	if ents, err := os.ReadDir("/sys/fs/cgroup"); err == nil {
		for _, de := range ents {
			if !de.IsDir() || !strings.HasPrefix(de.Name(), "tg_") {
				continue
			}
			if b, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", de.Name(), "cgroup.procs")); err == nil {
				for _, ln := range strings.Fields(string(b)) {
					if pid, err := strconv.Atoi(ln); err == nil {
						inCgPids[pid] = true
					}
				}
			}
		}
	}

	selfPid := os.Getpid()
	for _, name := range names {
		pid, err := strconv.Atoi(name)
		if err != nil || pid == selfPid {
			continue
		}
		base := "/proc/" + name
		exe, err := os.Readlink(base + "/exe")
		if err != nil {
			continue // 内核线程或无权读取
		}
		exe = strings.TrimSuffix(exe, " (deleted)")
		key := filepath.Base(exe)
		if key == "" || key == "." || key == "/" {
			continue
		}
		uid := -1
		if f, err := os.Open(base + "/status"); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				ln := sc.Text()
				if strings.HasPrefix(ln, "Uid:") {
					fs := strings.Fields(ln)
					if len(fs) >= 2 {
						uid, _ = strconv.Atoi(fs[1])
					}
					break
				}
			}
			f.Close()
		}
		it := byKey[key]
		if it == nil {
			it = &procItem{Key: key, Label: progLabel(key), UID: uid}
			byKey[key] = it
			uidCount[key] = map[int]int{}
		}
		it.Pids++
		if uid >= 0 {
			uidCount[key][uid]++
		}
		if inCgPids[pid] {
			it.InCgroup = true
		}
	}
	out := make([]procItem, 0, len(byKey))
	for k, it := range byKey {
		// 以进程数最多的 uid 作为代表
		best, bestN := it.UID, -1
		for uid, n := range uidCount[k] {
			if n > bestN {
				best, bestN = uid, n
			}
		}
		it.UID = best
		if best >= 0 {
			it.UName = acctDisplay(best)
		}
		out = append(out, *it)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Pids != out[j].Pids {
			return out[i].Pids > out[j].Pids
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// resolveProgTarget 在保存程序规则时，把用户输入的关键字（如 "xunlei"）解析为
// 与统计键完全一致的运行中程序名；匹配到多个时返回全部候选。
func resolveProgTarget(t string) (exact string, candidates []string) {
	tl := lower(t)
	if tl == "" {
		return t, nil
	}
	var keys []string
	seen := map[string]bool{}
	add := func(k string) {
		if k != "" && !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	for _, p := range listLiveProcs() {
		kl := lower(p.Key)
		if p.Key == t {
			return p.Key, nil
		}
		if kl == tl || strings.Contains(kl, tl) {
			add(p.Key)
		}
	}
	// 也参考近 24 小时用量里的程序名（进程可能已退出）
	now := time.Now()
	for subj := range usageSum(now.Add(-24*time.Hour), now.Add(time.Hour)) {
		if strings.HasPrefix(subj, "p:") {
			k := strings.TrimPrefix(subj, "p:")
			kl := lower(k)
			if k == t {
				return k, nil
			}
			if kl == tl || strings.Contains(kl, tl) {
				add(k)
			}
		}
	}
	if len(keys) == 1 {
		return keys[0], nil
	}
	sort.Strings(keys)
	return t, keys
}
