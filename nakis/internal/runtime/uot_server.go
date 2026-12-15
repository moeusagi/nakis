package runtime

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/n-yarvex/nakis/internal/nmux"
	"github.com/n-yarvex/nakis/internal/protocol"
)

const (
	uotStreamCost = 160 << 10
	uotBudget     = 64 << 20
)

func (l *Lair) handleUoT(ctx context.Context, st *nmux.Stream) {
	if l.uotMem.Add(uotStreamCost) > uotBudget {
		l.uotMem.Add(-uotStreamCost)
		_ = st.Abort()
		return
	}
	defer l.uotMem.Add(-uotStreamCost)
	if !l.cfg.UDP {
		_ = st.Abort()
		return
	}
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		_ = st.Abort()
		return
	}
	defer pc.Close()
	var mu sync.Mutex
	sent := map[netip.AddrPort]struct{}{}
	note := func(ap netip.AddrPort) {
		mu.Lock()
		if len(sent) >= udpDestCap {
			for k := range sent {
				delete(sent, k)
				break
			}
		}
		sent[ap] = struct{}{}
		mu.Unlock()
	}
	allowed := func(ap netip.AddrPort) bool {
		mu.Lock()
		_, ok := sent[ap]
		mu.Unlock()
		return ok
	}
	var wmu sync.Mutex
	writeRec := func(host string, port uint16, data []byte) error {
		rec, err := protocol.EncodeUDPRecord(host, port, data)
		if err != nil {
			return nil
		}
		wmu.Lock()
		_, err = st.Write(rec)
		wmu.Unlock()
		return err
	}
	replyDone := make(chan struct{})
	go func() {
		defer close(replyDone)
		buf := make([]byte, 0xffff)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			ua, ok := from.(*net.UDPAddr)
			if !ok {
				continue
			}
			ap := ua.AddrPort()
			ip := ap.Addr().WithZone("").Unmap()
			ap = netip.AddrPortFrom(ip, ap.Port())
			if !allowed(ap) {
				continue
			}
			if err := writeRec(ip.String(), ap.Port(), buf[:n]); err != nil {
				_ = st.Abort()
				return
			}
		}
	}()
	defer func() {
		_ = st.Abort()
		_ = pc.Close()
		<-replyDone
	}()
	br := bufio.NewReaderSize(st, 32<<10)
	buf := make([]byte, 0x10000)
	var rmu sync.Mutex
	resolved := map[string]netip.Addr{}
	for {
		_ = st.SetReadDeadline(time.Now().Add(l.cfg.UDPIdleTimeout.D()))
		host, port, data, err := protocol.ReadUDPRecord(br, buf)
		if err != nil {
			return
		}
		if port == 0 {
			continue
		}
		ip, ok := l.udpAddr(ctx, host, rmu.Lock, rmu.Unlock, resolved)
		if !ok {
			continue
		}
		if !l.cfg.AllowPrivate && blockedAddr(ip) {
			continue
		}
		note(netip.AddrPortFrom(ip, port))
		if _, err := pc.WriteTo(data, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port))); err != nil {
			continue
		}
	}
}
