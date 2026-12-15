package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	capacity = 8192
	retryAt  = 5 * time.Second
)

type LookupFunc func(ctx context.Context, host string) ([]net.IPAddr, error)
type LookupTTLFunc func(ctx context.Context, host string) ([]string, time.Duration, error)

type DNSPool struct {
	servers []string
}

func NewDNSPool(entries []string) *DNSPool {
	p := &DNSPool{}
	seen := map[string]bool{}
	for _, e := range entries {
		host := strings.TrimSpace(e)
		if host == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(host); err != nil {
			host = net.JoinHostPort(strings.Trim(host, "[]"), "53")
		}
		if !seen[host] {
			seen[host] = true
			p.servers = append(p.servers, host)
		}
	}
	if len(p.servers) == 0 {
		return nil
	}
	return p
}

func (p *DNSPool) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	ips, _, err := p.LookupTTL(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IPAddr, 0, len(ips))
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil {
			out = append(out, net.IPAddr{IP: ip})
		}
	}
	return out, nil
}

func (p *DNSPool) LookupTTL(ctx context.Context, host string) ([]string, time.Duration, error) {
	if p == nil || len(p.servers) == 0 {
		return nil, 0, errors.New("dns: no servers")
	}
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}, time.Hour, nil
	}
	type reply struct {
		ips    []string
		ttl    time.Duration
		rcode  int
		err    error
		server string
	}
	total := len(p.servers) * 2
	ch := make(chan reply, total)
	for _, srv := range p.servers {
		for _, qt := range []uint16{1, 28} {
			go func(srv string, qt uint16) {
				qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				ips, ttl, rcode, err := queryWire(qctx, srv, host, qt)
				ch <- reply{ips: ips, ttl: ttl, rcode: rcode, err: err, server: srv}
			}(srv, qt)
		}
	}
	var got []string
	seen := map[string]bool{}
	var minTTL time.Duration
	notFound := false
	firstFound := false
	var grace <-chan time.Time
	var errorsOut []string
	for i := 0; i < total; i++ {
		var r reply
		select {
		case r = <-ch:
		case <-ctx.Done():
			if len(got) > 0 {
				return got, maxDur(minTTL, 5*time.Second), nil
			}
			return nil, 0, ctx.Err()
		case <-grace:
			if len(got) > 0 {
				return got, maxDur(minTTL, 5*time.Second), nil
			}
			grace = nil
		}
		if r.err != nil {
			errorsOut = append(errorsOut, r.server+": "+r.err.Error())
			continue
		}
		if r.rcode == 3 {
			notFound = true
			continue
		}
		if r.rcode != 0 {
			errorsOut = append(errorsOut, fmt.Sprintf("%s: rcode %d", r.server, r.rcode))
			continue
		}
		if len(r.ips) > 0 {
			for _, ip := range r.ips {
				if !seen[ip] {
					seen[ip] = true
					got = append(got, ip)
				}
			}
			if r.ttl > 0 && (minTTL == 0 || r.ttl < minTTL) {
				minTTL = r.ttl
			}
			if !firstFound {
				firstFound = true
				grace = time.After(120 * time.Millisecond)
			}
		}
	}
	if len(got) > 0 {
		ttl := maxDur(minTTL, 5*time.Second)
		if ttl > time.Hour {
			ttl = time.Hour
		}
		return got, ttl, nil
	}
	if notFound {
		return nil, 0, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	msg := "dns: no answer"
	if len(errorsOut) > 0 {
		msg += " (" + strings.Join(errorsOut, "; ") + ")"
	}
	return nil, 0, &net.DNSError{Err: msg, Name: host}
}

func maxDur(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

type dnsEntry struct {
	ips []string
	err error
	exp time.Time
}

type dnsCall struct {
	done chan struct{}
	ips  []string
	err  error
}

type NameCache struct {
	ttl       time.Duration
	lookup    LookupFunc
	ttlLookup LookupTTLFunc

	mu     sync.Mutex
	held   map[string]dnsEntry
	flying map[string]*dnsCall
}

func NewNames(ttl time.Duration, lookup LookupFunc) *NameCache {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	return &NameCache{ttl: ttl, lookup: lookup, held: map[string]dnsEntry{}, flying: map[string]*dnsCall{}}
}

func NewNamesWithTTL(ttl time.Duration, lookup LookupFunc, ttlLookup LookupTTLFunc) *NameCache {
	c := NewNames(ttl, lookup)
	c.ttlLookup = ttlLookup
	return c
}

func (c *NameCache) Resolve(ctx context.Context, host string) ([]string, error) {
	if net.ParseIP(host) != nil {
		return []string{host}, nil
	}
	var f *dnsCall
	var stale dnsEntry
	for f == nil {
		c.mu.Lock()
		if e, ok := c.held[host]; ok && time.Now().Before(e.exp) {
			c.mu.Unlock()
			return e.ips, e.err
		}
		if other, ok := c.flying[host]; ok {
			c.mu.Unlock()
			select {
			case <-other.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if other.err != nil && (errors.Is(other.err, context.Canceled) || errors.Is(other.err, context.DeadlineExceeded)) && ctx.Err() == nil {
				continue
			}
			return other.ips, other.err
		}
		f = &dnsCall{done: make(chan struct{})}
		c.flying[host] = f
		stale = c.held[host]
		c.mu.Unlock()
	}

	var ips []string
	ttl := c.ttl
	var err error
	if c.ttlLookup != nil {
		ips, ttl, err = c.ttlLookup(ctx, host)
		if ttl <= 0 {
			ttl = c.ttl
		}
	} else {
		var addrs []net.IPAddr
		addrs, err = c.lookup(ctx, host)
		for _, a := range addrs {
			ips = append(ips, a.String())
		}
	}
	if err == nil && len(ips) == 0 {
		err = errors.New("no address")
	}
	e := dnsEntry{exp: time.Now().Add(ttl)}
	switch {
	case err == nil:
		e.ips = ips
	case len(stale.ips) > 0:
		e.ips, e.exp = stale.ips, time.Now().Add(retryAt)
	default:
		e.err, e.exp = err, time.Now().Add(retryAt)
	}
	if ctx.Err() != nil && err != nil {
		e.exp = time.Time{}
	}

	c.mu.Lock()
	if len(c.held) >= capacity {
		for k := range c.held {
			delete(c.held, k)
			break
		}
	}
	c.held[host] = e
	delete(c.flying, host)
	c.mu.Unlock()

	f.ips, f.err = e.ips, e.err
	close(f.done)
	return f.ips, f.err
}

func Interleave(ips []string) []string {
	var v4, v6 []string
	for _, ip := range ips {
		if strings.IndexByte(ip, ':') >= 0 {
			v6 = append(v6, ip)
		} else {
			v4 = append(v4, ip)
		}
	}
	out := make([]string, 0, len(ips))
	for i := 0; i < len(v4) || i < len(v6); i++ {
		if i < len(v4) {
			out = append(out, v4[i])
		}
		if i < len(v6) {
			out = append(out, v6[i])
		}
	}
	return out
}
