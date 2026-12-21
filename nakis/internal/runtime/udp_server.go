package runtime

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/n-yarvex/nakis/internal/nmux"
	"github.com/n-yarvex/nakis/internal/protocol"
)

const (
	puffCost   = 256 << 10
	puffBudget = 64 << 20
	puffFlows  = 512
)

var errPuffFull = errors.New("udp association limit reached")

func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (l *Lair) reservePuff() bool {
	for {
		cur := l.puffMem.Load()
		if cur+puffCost > puffBudget {
			return false
		}
		if l.puffMem.CompareAndSwap(cur, cur+puffCost) {
			return true
		}
	}
}

type puffFlow struct {
	host string
	port uint16
}

type puff struct {
	pc    *net.UDPConn
	mu    sync.RWMutex
	flows map[netip.AddrPort]puffFlow
	last  atomic.Int64
}

func (p *puff) remember(ap netip.AddrPort, flow puffFlow) {
	p.mu.Lock()
	if _, ok := p.flows[ap]; !ok && len(p.flows) >= puffFlows {
		clear(p.flows)
	}
	p.flows[ap] = flow
	p.mu.Unlock()
}

func (p *puff) forget(ap netip.AddrPort, flow puffFlow) {
	p.mu.Lock()
	if p.flows[ap] == flow {
		delete(p.flows, ap)
	}
	p.mu.Unlock()
}

func (p *puff) find(ap netip.AddrPort) (puffFlow, bool) {
	p.mu.RLock()
	flow, ok := p.flows[ap]
	p.mu.RUnlock()
	return flow, ok
}

func (l *Lair) puffTargets(ctx context.Context, host string) []netip.Addr {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.WithZone("").Unmap()
		if blockedAddr(ip) {
			return nil
		}
		return []netip.Addr{ip}
	}
	rctx, cancel := context.WithTimeout(ctx, serverDialTimeout)
	defer cancel()
	list, err := l.names.Find(rctx, host)
	if err != nil {
		return nil
	}
	var v4, v6 []netip.Addr
	seen := make(map[netip.Addr]bool, len(list))
	for _, item := range list {
		ip, err := netip.ParseAddr(item)
		if err != nil {
			continue
		}
		ip = ip.WithZone("").Unmap()
		if seen[ip] || blockedAddr(ip) {
			continue
		}
		seen[ip] = true
		if ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	out := append(v4, v6...)
	if len(out) > dialWidth {
		out = out[:dialWidth]
	}
	return out
}

func (p *puff) replyLoop(st *nmux.Wisp, done chan<- struct{}) {
	defer close(done)
	buf := make([]byte, 0xffff)
	for {
		n, from, err := p.pc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		ap := from.AddrPort()
		ap = netip.AddrPortFrom(ap.Addr().WithZone("").Unmap(), ap.Port())
		flow, ok := p.find(ap)
		if !ok {
			continue
		}
		rec, err := protocol.PackPuff(flow.host, flow.port, buf[:n])
		if err != nil || len(rec) > nmux.MaxPuff {
			continue
		}
		if err := st.WritePuff(rec); err != nil {
			return
		}
		p.last.Store(time.Now().UnixNano())
	}
}

func (l *Lair) handlePuff(ctx context.Context, st *nmux.Wisp) {
	if len(st.Addr()) != 0 {
		_ = st.WritePuff(protocol.Yelp(0, "bad request"))
		return
	}
	if !l.reservePuff() {
		_ = st.WritePuff(protocol.Yelp(0, errPuffFull.Error()))
		return
	}
	defer l.puffMem.Add(-puffCost)
	pc, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		_ = st.WritePuff(protocol.Yelp(errnoOf(err), oopsText(err)))
		return
	}
	p := &puff{pc: pc, flows: make(map[netip.AddrPort]puffFlow)}
	p.last.Store(time.Now().UnixNano())
	if err := st.WritePuff([]byte{protocol.Cozy}); err != nil {
		_ = pc.Close()
		return
	}
	done := make(chan struct{})
	go p.replyLoop(st, done)
	defer func() {
		_ = pc.Close()
		<-done
	}()
	for {
		idleAt := time.Unix(0, p.last.Load()).Add(udpIdleDefault)
		_ = st.SetReadDeadline(idleAt)
		rec, err := st.ReadPuff()
		if err != nil {
			if isTimeout(err) && time.Since(time.Unix(0, p.last.Load())) < udpIdleDefault {
				continue
			}
			return
		}
		p.last.Store(time.Now().UnixNano())
		host, port, data, err := protocol.UnpackPuff(rec)
		if err != nil || port == 0 {
			continue
		}
		for _, ip := range l.puffTargets(ctx, host) {
			dst := netip.AddrPortFrom(ip, port)
			flow := puffFlow{host: host, port: port}
			p.remember(dst, flow)
			if _, err := pc.WriteToUDPAddrPort(data, dst); err != nil {
				p.forget(dst, flow)
				continue
			}
			break
		}
	}
}
