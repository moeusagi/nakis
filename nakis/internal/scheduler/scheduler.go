package scheduler

import (
	"sync"
	"time"
)

const (
	floorBatch = 8 << 10
	ceilBatch  = 64 << 10
	startBatch = 32 << 10
	minDelay   = 120 * time.Microsecond
	maxDelay   = 2 * time.Millisecond
	minFrame   = 2 << 10
	maxFrame   = 16 << 10
)

type Plan struct {
	Delay  time.Duration
	Batch  int
	Frame  int
	Urgent bool
}

type Pacer struct {
	mu       sync.Mutex
	batch    int
	frame    int
	delay    time.Duration
	rtt      time.Duration
	gap      time.Duration
	busy     float64
	last     time.Time
	flushes  uint64
	bytes    uint64
	stalls   uint64
	small    uint64
	urgents  uint64
	avgBytes float64
}

func New() *Pacer {
	return &Pacer{
		batch: startBatch,
		frame: 8 << 10,
		delay: 300 * time.Microsecond,
	}
}

func (p *Pacer) Plan(queued, urgent, streams int, rtt time.Duration, now time.Time) Plan {
	p.mu.Lock()
	defer p.mu.Unlock()
	if rtt > 0 {
		if p.rtt == 0 {
			p.rtt = rtt
		} else {
			p.rtt = (p.rtt*7 + rtt) / 8
		}
	}
	plan := Plan{
		Batch: p.batch,
		Frame: p.frame,
	}
	if urgent > 0 {
		p.urgents++
		plan.Urgent = true
		plan.Delay = 0
		return plan
	}
	if queued <= 0 {
		return plan
	}
	d := p.rtt / 12
	if d < minDelay {
		d = minDelay
	}
	if d > maxDelay {
		d = maxDelay
	}
	if streams >= 8 {
		d = d * 3 / 4
	}
	if queued >= p.batch*3/4 {
		d = 0
	}
	if queued < 1024 {
		d = max(d, 500*time.Microsecond)
	}
	plan.Delay = d
	if queued < plan.Batch {
		plan.Batch = max(queued, 2048)
	}
	if streams > 0 && queued/streams < maxFrame {
		plan.Frame = max(min(maxFrame, max(minFrame, queued/max(streams, 1))), minFrame)
	}
	if p.last.IsZero() {
		p.last = now
	}
	p.gap = now.Sub(p.last)
	if p.gap > 0 && p.gap < time.Second {
		if p.delay == 0 {
			p.delay = p.gap
		} else {
			p.delay = (p.delay*15 + p.gap) / 16
		}
	}
	p.last = now
	return plan
}

func (p *Pacer) Flush(bytes int, took time.Duration, queued int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.flushes++
	p.bytes += uint64(bytes)
	if p.avgBytes == 0 {
		p.avgBytes = float64(bytes)
	} else {
		p.avgBytes = p.avgBytes*7/8 + float64(bytes)/8
	}
	ref := p.rtt
	if ref <= 0 {
		ref = 50 * time.Millisecond
	}
	if took > ref || (queued > p.batch*2 && took > ref/2) {
		p.stalls++
		p.batch -= 2 << 10
		if p.batch < floorBatch {
			p.batch = floorBatch
		}
		p.frame -= 512
		if p.frame < minFrame {
			p.frame = minFrame
		}
		return
	}
	if bytes >= p.batch*3/4 {
		p.batch += 4 << 10
		if p.batch > ceilBatch {
			p.batch = ceilBatch
		}
		p.frame += 1024
		if p.frame > maxFrame {
			p.frame = maxFrame
		}
	}
	if bytes <= 1200 {
		p.small++
		if p.small > 64 {
			p.delay = p.delay * 13 / 12
			if p.delay > maxDelay {
				p.delay = maxDelay
			}
		}
	}
}

type Stat struct {
	Batch   int
	Frame   int
	Delay   time.Duration
	Flushes uint64
	Bytes   uint64
	Stalls  uint64
	Small   uint64
	Urgent  uint64
	Avg     float64
}

func (p *Pacer) Stat() Stat {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Stat{
		Batch: p.batch, Frame: p.frame, Delay: p.delay,
		Flushes: p.flushes, Bytes: p.bytes, Stalls: p.stalls,
		Small: p.small, Urgent: p.urgents, Avg: p.avgBytes,
	}
}
