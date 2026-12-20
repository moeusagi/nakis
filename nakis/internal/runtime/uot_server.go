package runtime

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/n-yarvex/nakis/internal/nmux"
	"github.com/n-yarvex/nakis/internal/protocol"
)

const (
	uotStreamCost = 256 << 10
	uotBudget     = 64 << 20
)

var errUoTStreamLimit = errors.New("udp stream limit reached")

func (l *Lair) reserveUoT() bool {
	for {
		cur := l.uotMem.Load()
		if cur+uotStreamCost > uotBudget {
			return false
		}
		if l.uotMem.CompareAndSwap(cur, cur+uotStreamCost) {
			return true
		}
	}
}

func (l *Lair) handleUoT(ctx context.Context, st *nmux.Stream) {
	if !l.reserveUoT() {
		_, _ = st.Write(protocol.OopsBytes(errnoOf(errUoTStreamLimit), oopsText(errUoTStreamLimit)))
		_ = st.CloseWrite()
		return
	}
	defer l.uotMem.Add(-uotStreamCost)
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		_, _ = st.Write(protocol.OopsBytes(errnoOf(err), oopsText(err)))
		_ = st.CloseWrite()
		return
	}
	if _, err := st.Write([]byte{protocol.Cozy}); err != nil {
		_ = st.Abort()
		_ = pc.Close()
		return
	}
	var started atomic.Bool
	var wmu sync.Mutex
	writeRec := func(host string, port uint16, data []byte) error {
		rec, err := protocol.EncodeUDPRecord(host, port, data)
		if err != nil {
			return err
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
			// Full-cone behavior: once the first outbound datagram has created
			// the NAT mapping, forward replies from any source to this stream.
			// There is deliberately no destination allowlist.
			if !started.Load() {
				continue
			}
			ua, ok := from.(*net.UDPAddr)
			if !ok {
				continue
			}
			ap := ua.AddrPort()
			ip := ap.Addr().WithZone("").Unmap()
			ap = netip.AddrPortFrom(ip, ap.Port())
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
		if err := st.SetReadDeadline(time.Now().Add(udpIdleDefault)); err != nil {
			return
		}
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
		if blockedAddr(ip) {
			continue
		}
		// Open the reply gate just before sending: a reply to the first
		// datagram may arrive on the goroutine before WriteTo returns.
		wasStarted := started.Swap(true)
		if _, err := pc.WriteTo(data, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port))); err != nil {
			if !wasStarted {
				started.Store(false)
			}
			continue
		}
	}
}
