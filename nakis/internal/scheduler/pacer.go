package scheduler

import (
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
	p.last = now
	p.mu.Unlock()
	return p.ctrl.plan(Input{
		Queued:  queued,
		Urgent:  urgent,
		Streams: streams,
		RTT:     rtt,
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
