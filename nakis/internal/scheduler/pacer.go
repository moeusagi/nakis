package scheduler

import (
	"math/rand/v2"
	"sync"
	"time"
)

type Pacer struct {
	mu       sync.Mutex
	ctrl     *brain
	lastSend time.Time
}

func Wake() *Pacer {
	return &Pacer{ctrl: newBrain(HomeTune())}
}

func WakeWith(o Tune) *Pacer {
	return &Pacer{ctrl: newBrain(o)}
}

func (p *Pacer) Idea(in Ask) Idea {
	p.mu.Lock()
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	if in.Gap <= 0 && !p.lastSend.IsZero() {
		in.Gap = in.Now.Sub(p.lastSend)
		if in.Gap < 0 {
			in.Gap = 0
		}
	}
	p.mu.Unlock()
	return p.ctrl.plan(in)
}

func (p *Pacer) Report(s Whiff) {
	if s.At.IsZero() {
		s.At = time.Now()
	}
	p.mu.Lock()
	p.lastSend = s.At
	p.mu.Unlock()
	p.ctrl.report(s)
}

func (p *Pacer) Flush(bytes int, took time.Duration, queued int) {
	p.Report(Whiff{Bytes: bytes, Took: took, Queued: queued, Success: true})
}

func (p *Pacer) Tally() Tally {
	s := p.ctrl.snapshot()
	return Tally{
		Mood: s.mode, Batch: s.batch, Frame: s.frame, Delay: s.delay, Window: s.window,
		Flushes: s.flushes, Bytes: s.bytes, Frames: s.frames, Stalls: s.stalls,
		Small: s.small, UrgentHits: s.urgentHits, RTT: s.rtt, RTTMin: s.rttMin,
		RTTVar: s.rttVar, Queue: s.queue, Goodput: s.goodput,
	}
}

func (p *Pacer) Mood() Mood { return p.ctrl.snapshot().mode }

func (p *Pacer) Window() int { return p.ctrl.snapshot().window }

func (p *Pacer) Chunks(n int) []int {
	if n <= 0 {
		return nil
	}
	p.ctrl.mu.Lock()
	shape := append([]Range(nil), p.ctrl.shape...)
	p.ctrl.mu.Unlock()
	if len(shape) == 0 {
		return []int{n}
	}
	const maxShapeChunks = 16
	const tailChunk = 8 << 10
	out := make([]int, 0, maxShapeChunks+8)
	for n > 0 && len(out) < maxShapeChunks {
		progress := false
		for _, r := range shape {
			if n <= 0 || len(out) >= maxShapeChunks {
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
			break
		}
	}
	for n > 0 {
		w := tailChunk
		if w > n {
			w = n
		}
		out = append(out, w)
		n -= w
	}
	return out
}

func randIntN(n int) int {
	if n <= 1 {
		return 0
	}
	return rand.IntN(n)
}
