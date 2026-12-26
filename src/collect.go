package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ---------- flow key & state ----------

type flowKey struct {
	Proto uint8
	Fam   uint8
	LPort uint16
	RPort uint16
	LAddr [16]byte
	RAddr [16]byte
}

type Owner struct {
	UID  int
	PID  int
	Comm string
	Exe  string
}

func (o Owner) ProgKey() string {
	if o.Exe != "" {
		b := filepath.Base(o.Exe)
		b = strings.TrimSuffix(b, " (deleted)")
		if b != "" && b != "." && b != "/" {
			return b
		}
	}
	if o.Comm != "" {
		return o.Comm
	}
	return "unknown"
}

type flowStat struct {
	up       uint64
	down     uint64
	lastUp   uint64
	lastDown uint64
	owner    Owner
	hasOwner bool
	lastSeen time.Time
}

var (
	flowsMu sync.Mutex
	flows   = map[flowKey]*flowStat{}

	ownersMu sync.RWMutex
	owners   = map[flowKey]Owner{}
)

// ---------- local ip set ----------

var (
	localMu sync.RWMutex
	localV4 = map[[4]byte]bool{}
	localV6 = map[[16]byte]bool{}
)

func refreshLocalIPs(ifaceName string) {
	v4 := map[[4]byte]bool{}
	v6 := map[[16]byte]bool{}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
				continue
			}
			if ifaceName != "" && ifc.Name != ifaceName {
				continue
			}
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				ipn, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				if ip4 := ipn.IP.To4(); ip4 != nil {
					var k [4]byte
					copy(k[:], ip4)
					v4[k] = true
				} else if ipn.IP.To16() != nil {
					var k [16]byte
					copy(k[:], ipn.IP.To16())
					v6[k] = true
				}
			}
		}
	}
	// always treat loopback as local too
	v4[[4]byte{127, 0, 0, 1}] = true
	v6[[16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}] = true

	localMu.Lock()
	localV4 = v4
	localV6 = v6
	localMu.Unlock()
}

// ---------- packet parsing ----------

func parsePacket(buf []byte) (flowKey, bool, int, bool) {
	var zero flowKey
	if len(buf) < 14 {
		return zero, false, 0, false
	}
	ethType := binary.BigEndian.Uint16(buf[12:14])
	off := 14
	for ethType == 0x8100 || ethType == 0x88a8 || ethType == 0x9100 {
		if len(buf) < off+4 {
			return zero, false, 0, false
		}
		ethType = binary.BigEndian.Uint16(buf[off+2 : off+4])
		off += 4
	}

	var (
		proto    uint8
		fam      uint8
		src, dst []byte
		l4off    int
		ipLen    int
	)

	switch ethType {
	case 0x0800:
		if len(buf) < off+20 {
			return zero, false, 0, false
		}
		ihl := int(buf[off]&0x0f) * 4
		if ihl < 20 || len(buf) < off+ihl {
			return zero, false, 0, false
		}
		proto = buf[off+9]
		l4off = off + ihl
		ipLen = int(binary.BigEndian.Uint16(buf[off+2 : off+4]))
		src = buf[off+12 : off+16]
		dst = buf[off+16 : off+20]
		fam = 4
	case 0x86dd:
		if len(buf) < off+40 {
			return zero, false, 0, false
		}
		plen := int(binary.BigEndian.Uint16(buf[off+4 : off+6]))
		next := buf[off+6]
		src = buf[off+8 : off+24]
		dst = buf[off+24 : off+40]
		fam = 6
		ipLen = 40 + plen
		p := off + 40
		for {
			switch next {
			case 6, 17:
				proto = next
			case 0, 43, 60:
				if len(buf) < p+2 {
					return zero, false, 0, false
				}
				next = buf[p]
				p += (int(buf[p+1]) + 1) * 8
				continue
			case 44:
				if len(buf) < p+8 {
					return zero, false, 0, false
				}
				next = buf[p]
				p += 8
				continue
			default:
				return zero, false, 0, false
			}
			break
		}
		if proto != 6 && proto != 17 {
			return zero, false, 0, false
		}
		l4off = p
	default:
		return zero, false, 0, false
	}

	if proto != 6 && proto != 17 {
		return zero, false, 0, false
	}
	if len(buf) < l4off+4 {
		return zero, false, 0, false
	}
	if ipLen <= 0 {
		ipLen = len(buf) - off
	}
	sport := binary.BigEndian.Uint16(buf[l4off : l4off+2])
	dport := binary.BigEndian.Uint16(buf[l4off+2 : l4off+4])

	localMu.RLock()
	var up bool
	var key flowKey
	ok := false
	if fam == 4 {
		var s4, d4 [4]byte
		copy(s4[:], src)
		copy(d4[:], dst)
		if localV4[s4] {
			up = true
			key = flowKey{Proto: proto, Fam: 4, LPort: sport, RPort: dport}
			copy(key.LAddr[:4], s4[:])
			copy(key.RAddr[:4], d4[:])
			ok = true
		} else if localV4[d4] {
			up = false
			key = flowKey{Proto: proto, Fam: 4, LPort: dport, RPort: sport}
			copy(key.LAddr[:4], d4[:])
			copy(key.RAddr[:4], s4[:])
			ok = true
		}
	} else {
		var s6, d6 [16]byte
		copy(s6[:], src)
		copy(d6[:], dst)
		if localV6[s6] {
			up = true
			key = flowKey{Proto: proto, Fam: 6, LPort: sport, RPort: dport, LAddr: s6, RAddr: d6}
			ok = true
		} else if localV6[d6] {
			up = false
			key = flowKey{Proto: proto, Fam: 6, LPort: dport, RPort: sport, LAddr: d6, RAddr: s6}
			ok = true
		}
	}
	localMu.RUnlock()
	if !ok {
		return zero, false, 0, false
	}
	return key, up, ipLen, true
}

func captureLoop(fd int) {
	buf := make([]byte, 65536)
	for {
		n, err := syscall.Read(fd, buf)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			time.Sleep(200 * time.Millisecond)
			continue
		}
		if n <= 0 {
			continue
		}
		key, up, ln, ok := parsePacket(buf[:n])
		if !ok {
			continue
		}
		now := time.Now()
		flowsMu.Lock()
		f, exists := flows[key]
		if !exists {
			f = &flowStat{}
			flows[key] = f
		}
		if up {
			f.up += uint64(ln)
		} else {
			f.down += uint64(ln)
		}
		f.lastSeen = now
		flowsMu.Unlock()
	}
}

// ---------- /proc socket table -> owner ----------

func parseProcAddr(s string) (fam uint8, addr [16]byte, port uint16, ok bool) {
	i := strings.IndexByte(s, ':')
	if i <= 0 {
		return 0, addr, 0, false
	}
	ipHex := s[:i]
	portHex := s[i+1:]
	p64, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return 0, addr, 0, false
	}
	port = uint16(p64)
	switch len(ipHex) {
	case 8:
		fam = 4
		b := make([]byte, 4)
		for w := 0; w < 4; w++ {
			v, err := strconv.ParseUint(ipHex[w*2:w*2+2], 16, 8)
			if err != nil {
				return 0, addr, 0, false
			}
			b[3-w] = byte(v)
		}
		copy(addr[:4], b)
		return fam, addr, port, true
	case 32:
		fam = 6
		for w := 0; w < 4; w++ {
			word := ipHex[w*8 : w*8+8]
			for k := 0; k < 4; k++ {
				v, err := strconv.ParseUint(word[(3-k)*2:(3-k)*2+2], 16, 8)
				if err != nil {
					return 0, addr, 0, false
				}
				addr[w*4+k] = byte(v)
			}
		}
		return fam, addr, port, true
	}
	return 0, addr, 0, false
}

type pidInfo struct {
	uid  int
	comm string
	exe  string
}

func readPidInfo(pid int) (pidInfo, bool) {
	var pi pidInfo
	base := fmt.Sprintf("/proc/%d", pid)
	c, err := os.ReadFile(base + "/comm")
	if err != nil {
		return pi, false
	}
	pi.comm = strings.TrimSpace(string(c))
	if exe, err := os.Readlink(base + "/exe"); err == nil {
		pi.exe = exe
	}
	f, err := os.Open(base + "/status")
	if err != nil {
		return pi, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Uid:") {
			fs := strings.Fields(line)
			if len(fs) >= 2 {
				pi.uid, _ = strconv.Atoi(fs[1])
			}
			break
		}
	}
	return pi, true
}

// diagDump 通过 NETLINK_SOCK_DIAG 直接查询内核 socket 表，返回 五元组 -> socket 属主 uid。
// 不依赖 /proc/<pid>/fd 扫描，用于兜底 /proc 匹配失败的连接（进程刚启动/迁移 cgroup/扫描竞态等）。
func diagDump(fam, proto int) map[flowKey]int {
	res := map[flowKey]int{}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 4 /* NETLINK_SOCK_DIAG */)
	if err != nil {
		return res
	}
	defer syscall.Close(fd)
	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Bind(fd, sa); err != nil {
		return res
	}
	// nlmsghdr(16) + inet_diag_req_v2(56)
	req := make([]byte, 72)
	binary.LittleEndian.PutUint32(req[0:4], 72)
	binary.LittleEndian.PutUint16(req[4:6], 20)    // SOCK_DIAG_BY_FAMILY
	binary.LittleEndian.PutUint16(req[6:8], 0x301) // NLM_F_REQUEST|NLM_F_DUMP
	binary.LittleEndian.PutUint32(req[8:12], uint32(proto+100))
	req[16] = byte(fam)
	req[17] = byte(proto)
	req[18] = 0
	req[19] = 0
	binary.LittleEndian.PutUint32(req[20:24], 0xFFFFFFFF) // 全部状态
	if err := syscall.Sendto(fd, req, 0, sa); err != nil {
		return res
	}
	tv := syscall.NsecToTimeval((800 * time.Millisecond).Nanoseconds())
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	buf := make([]byte, 64*1024)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil || n <= 0 {
			break
		}
		off := 0
		done := false
		for off+16 <= n {
			nlLen := int(binary.LittleEndian.Uint32(buf[off : off+4]))
			nlType := binary.LittleEndian.Uint16(buf[off+4 : off+6])
			if nlLen < 16 || off+nlLen > n {
				break
			}
			if nlType == 2 || nlType == 3 { // NLMSG_ERROR / NLMSG_DONE
				done = true
				break
			}
			if nlType == 20 && nlLen >= 16+72 {
				b := buf[off+16 : off+16+72]
				sport := binary.BigEndian.Uint16(b[4:6])
				dport := binary.BigEndian.Uint16(b[6:8])
				uid := int(binary.LittleEndian.Uint32(b[64:68]))
				if sport == 0 || dport == 0 {
					off += (nlLen + 3) &^ 3
					continue
				}
				var k flowKey
				if fam == 2 {
					k = flowKey{Proto: uint8(proto), Fam: 4, LPort: sport, RPort: dport}
					copy(k.LAddr[:4], b[8:12])
					copy(k.RAddr[:4], b[24:28])
				} else {
					k = flowKey{Proto: uint8(proto), Fam: 6, LPort: sport, RPort: dport}
					copy(k.LAddr[:], b[8:24])
					copy(k.RAddr[:], b[24:40])
				}
				res[k] = uid
			}
			aligned := (nlLen + 3) &^ 3
			if aligned <= 0 {
				break
			}
			off += aligned
		}
		if done {
			break
		}
	}
	return res
}

func diagAll() map[flowKey]int {
	out := map[flowKey]int{}
	for _, proto := range []int{6, 17} {
		for _, fam := range []int{2, 10} {
			for k, uid := range diagDump(fam, proto) {
				out[k] = uid
			}
		}
	}
	return out
}

func scanSockets() map[flowKey]Owner {
	result := map[flowKey]Owner{}
	// 1) collect inode for each flow
	type entry struct {
		key   flowKey
		inode uint64
	}
	var entries []entry
	needed := map[uint64]struct{}{}
	files := []string{"/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"}
	for _, fn := range files {
		f, err := os.Open(fn)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 10 {
				continue
			}
			fam, laddr, lport, ok1 := parseProcAddr(fields[1])
			rfam, raddr, rport, ok2 := parseProcAddr(fields[2])
			if !ok1 || !ok2 || fam != rfam {
				continue
			}
			// skip listeners / unconnected sockets (remote is zero)
			zero := true
			for _, b := range raddr {
				if b != 0 {
					zero = false
					break
				}
			}
			if zero || rport == 0 {
				continue
			}
			inode, err := strconv.ParseUint(fields[9], 10, 64)
			if err != nil || inode == 0 {
				continue
			}
			var proto uint8 = 6
			if strings.HasSuffix(fn, "udp") {
				proto = 17
			}
			k := flowKey{Proto: proto, Fam: fam, LPort: lport, RPort: rport, LAddr: laddr, RAddr: raddr}
			entries = append(entries, entry{key: k, inode: inode})
			needed[inode] = struct{}{}
		}
		f.Close()
	}
	if len(entries) == 0 {
		return result
	}
	// 2) map inode -> pid by scanning /proc/*/fd
	inodePid := map[uint64]int{}
	d, err := os.Open("/proc")
	if err == nil {
		names, _ := d.Readdirnames(-1)
		d.Close()
		for _, name := range names {
			pid, err := strconv.Atoi(name)
			if err != nil {
				continue
			}
			fdDir := "/proc/" + name + "/fd"
			fds, err := os.ReadDir(fdDir)
			if err != nil {
				continue
			}
			for _, fd := range fds {
				link, err := os.Readlink(fdDir + "/" + fd.Name())
				if err != nil || !strings.HasPrefix(link, "socket:[") {
					continue
				}
				numStr := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
				ino, err := strconv.ParseUint(numStr, 10, 64)
				if err != nil {
					continue
				}
				if _, want := needed[ino]; want {
					if _, has := inodePid[ino]; !has {
						inodePid[ino] = pid
					}
				}
			}
		}
	}
	// 3) pid info
	pidInfos := map[int]pidInfo{}
	for _, pid := range inodePid {
		if _, ok := pidInfos[pid]; !ok {
			if pi, ok := readPidInfo(pid); ok {
				pidInfos[pid] = pi
			}
		}
	}
	// 查询结果
	var diag map[flowKey]int
	for _, e := range entries {
		pid, ok := inodePid[e.inode]
		if ok {
			if pi, ok := pidInfos[pid]; ok {
				result[e.key] = Owner{UID: pi.uid, PID: pid, Comm: pi.comm, Exe: pi.exe}
				continue
			}
		}
		// /proc 匹配不到（进程刚起/在别的 pid 命名空间/扫描竞态等）时用 sock_diag 兜底拿 uid
		if diag == nil {
			diag = diagAll()
		}
		if uid, ok := diag[e.key]; ok && uid > 0 && uid < 65535 {
			result[e.key] = Owner{UID: uid}
		}
	}
	return result
}

func socketScanLoop(stop chan struct{}) {
	for {
		m := scanSockets()
		ownersMu.Lock()
		owners = m
		ownersMu.Unlock()
		select {
		case <-stop:
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// ---------- users ----------

type UserInfo struct {
	UID  int    `json:"uid"`
	Name string `json:"name"`
	Home string `json:"home"`
}

var (
	usersMu  sync.RWMutex
	users    []UserInfo
	allNames = map[int]string{}
)

func loadUsers() []UserInfo {
	var out []UserInfo
	names := map[int]string{}
	f, err := os.Open("/etc/passwd")
	if err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			fs := strings.Split(line, ":")
			if len(fs) < 7 {
				continue
			}
			uid, err := strconv.Atoi(fs[2])
			if err != nil {
				continue
			}
			name := fs[0]
			if _, exists := names[uid]; !exists {
				names[uid] = name
			}
			if uid == 0 || (uid >= 1000 && uid < 65534) {
				if name == "nobody" || strings.HasPrefix(name, "systemd-") || name == "messagebus" {
					continue
				}
				if uid != 0 && uid < 1000 {
					continue
				}
				out = append(out, UserInfo{UID: uid, Name: name, Home: fs[5]})
			}
		}
		f.Close()
	}
	allNamesMu.Lock()
	allNames = names
	allNamesMu.Unlock()
	if len(out) == 0 {
		out = append(out, UserInfo{UID: 0, Name: "root"})
	}
	return out
}

var allNamesMu sync.RWMutex

func userName(uid int) string {
	usersMu.RLock()
	for _, u := range users {
		if u.UID == uid {
			usersMu.RUnlock()
			return u.Name
		}
	}
	usersMu.RUnlock()
	allNamesMu.RLock()
	if n, ok := allNames[uid]; ok && n != "" {
		allNamesMu.RUnlock()
		return n + " (" + strconv.Itoa(uid) + ")"
	}
	allNamesMu.RUnlock()
	if uid == 0 {
		return "root"
	}
	return "uid-" + strconv.Itoa(uid)
}
