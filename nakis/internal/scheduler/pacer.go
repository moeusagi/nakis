package scheduler

import (
	"math/rand/v2"
	"sync"
	"time"
)

type Pacer struct {
	mu   sync.Mutex
	ctrl *controller
	last time.Time
}

func New() *Pacer {
	return &Pacer{ctrl: newController(DefaultOptions())}
}

func NewWith(o Options) *Pacer {
	return &Pacer{ctrl: newController(o)}
}

func (p *Pacer) Plan(queued, urgent, streams int, rtt time.Duration, now time.Time) Plan {
	p.mu.Lock()
	gap := time.Duration(0)
	if !p.last.IsZero() {
		gap = now.Sub(p.last)
	}
	p.last = now
	p.mu.Unlock()
	return p.ctrl.plan(Input{
		Queued:  queued,
		Urgent:  urgent,
		Streams: streams,
		RTT:     rtt,
		Gap:     gap,
		Now:     now,
	})
}

func (p *Pacer) Flush(bytes int, took time.Duration, queued int) {
	p.mu.Lock()
	gap := time.Duration(0)
	if !p.last.IsZero() {
		gap = time.Since(p.last)
	}
	p.mu.Unlock()
	p.ctrl.report(Sample{
		Bytes:  bytes,
		Queued: queued,
		Took:   took,
		Gap:    gap,
		At:     time.Now(),
	})
}

func (p *Pacer) Stat() Stat {
	s := p.ctrl.snapshot()
	return Stat{
		Mode:       s.mode,
		Batch:      s.batch,
		Frame:      s.frame,
		Delay:      s.delay,
		Window:     s.window,
		Flushes:    s.flushes,
		Bytes:      s.bytes,
		Frames:     s.frames,
		Stalls:     s.stalls,
		Small:      s.small,
		UrgentHits: s.urgentHits,
		RTT:        s.rtt,
		RTTMin:     s.rttMin,
		RTTVar:     s.rttVar,
		Queue:      s.queue,
		Goodput:    s.goodput,
	}
}

func (p *Pacer) Mode() Mode { return p.ctrl.snapshot().mode }

func (p *Pacer) SetWindow(n int) { p.ctrl.setWindow(n) }

func (p *Pacer) MedianRTT() time.Duration { return p.ctrl.recentMedianRTT() }

func (p *Pacer) Chunks(n int) []int {
	if n <= 0 {
		return nil
	}
	p.ctrl.mu.Lock()
	if len(p.ctrl.shape) == 0 || p.ctrl.shapeAt >= len(p.ctrl.shape) {
		p.ctrl.mu.Unlock()
		return []int{n}
	}
	shape := p.ctrl.shape
	at := p.ctrl.shapeAt
	p.ctrl.mu.Unlock()
	var out []int
	for n > 0 && at < len(shape) {
		r := shape[at]
		at++
		if r.Min < 1 {
			r.Min = 1
		}
		if r.Max < r.Min {
			r.Max = r.Min
		}
		want := r.Min
		if r.Max > r.Min {
			want = r.Min + randIntN(r.Max-r.Min+1)
		}
		if want > n {
			want = n
		}
		if want < 1 {
			want = 1
		}
		out = append(out, want)
		n -= want
	}
	if n > 0 {
		out = append(out, n)
	}
	p.ctrl.mu.Lock()
	p.ctrl.shapeAt = at
	p.ctrl.mu.Unlock()
	return out
}

func (p *Pacer) ShapeLeft() int {
	p.ctrl.mu.Lock()
	defer p.ctrl.mu.Unlock()
	if len(p.ctrl.shape) <= p.ctrl.shapeAt {
		return 0
	}
	return len(p.ctrl.shape) - p.ctrl.shapeAt
}

func randIntN(n int) int {
	if n <= 1 {
		return 0
	}
	return rand.IntN(n)
}
