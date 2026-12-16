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

func (p *Pacer) Plan(in Input) Plan {
	p.mu.Lock()
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	if in.Gap <= 0 && !p.last.IsZero() {
		in.Gap = in.Now.Sub(p.last)
	}
	p.last = in.Now
	p.mu.Unlock()
	return p.ctrl.plan(in)
}

func (p *Pacer) Report(s Sample) {
	if s.At.IsZero() {
		s.At = time.Now()
	}
	p.ctrl.report(s)
}

func (p *Pacer) Flush(bytes int, took time.Duration, queued int) {
	p.Report(Sample{Bytes: bytes, Took: took, Queued: queued, Success: true})
}

func (p *Pacer) Stat() Stat {
	s := p.ctrl.snapshot()
	return Stat{
		Mode: s.mode, Batch: s.batch, Frame: s.frame, Delay: s.delay, Window: s.window,
		Flushes: s.flushes, Bytes: s.bytes, Frames: s.frames, Stalls: s.stalls,
		Small: s.small, UrgentHits: s.urgentHits, RTT: s.rtt, RTTMin: s.rttMin,
		RTTVar: s.rttVar, Queue: s.queue, Goodput: s.goodput,
	}
}

func (p *Pacer) Mode() Mode { return p.ctrl.snapshot().mode }

func (p *Pacer) Chunks(n int) []int {
	if n <= 0 {
		return nil
	}
	p.ctrl.mu.Lock()
	shape := p.ctrl.shape
	shape = append([]Range(nil), shape...)
	p.ctrl.mu.Unlock()
	if len(shape) == 0 {
		return []int{n}
	}
	out := make([]int, 0, len(shape))
	for n > 0 {
		progress := false
		for _, r := range shape {
			if n <= 0 {
				break
			}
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
			progress = true
		}
		if !progress {
			out = append(out, n)
			break
		}
	}
	return out
}

func randIntN(n int) int {
	if n <= 1 {
		return 0
	}
	return rand.IntN(n)
}
