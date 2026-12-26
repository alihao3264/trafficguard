package main

import (
	"net"
	"syscall"
	"time"
)

func htons(x uint16) uint16 { return x<<8 | x>>8 }

// openRawSocket opens an AF_PACKET raw socket bound to iface (or all ifaces when empty).
func openRawSocket(iface string) (int, error) {
	proto := htons(syscall.ETH_P_ALL)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(proto))
	if err != nil {
		return -1, err
	}
	if iface != "" {
		if ifi, err := net.InterfaceByName(iface); err == nil {
			sa := &syscall.SockaddrLinklayer{Protocol: proto, Ifindex: ifi.Index}
			if err := syscall.Bind(fd, sa); err != nil {
				_ = syscall.Close(fd)
				return -1, err
			}
		}
	}
	tv := syscall.NsecToTimeval((200 * time.Millisecond).Nanoseconds())
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8<<20)
	return fd, nil
}
