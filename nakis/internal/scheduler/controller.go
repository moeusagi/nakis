package scheduler

import (
	"github.com/n-yarvex/nakis/internal/autotune"
	"sync"
	"time"
)

type snapshot struct {
	batch      int
	frame      int
	delay      time.Duration
	window     int
	flushes    uint64
	bytes      uint64
	frames     uint64
	stalls     uint64
	small      uint64
	urgentHits uint64
	rtt        time.Duration
	rttMin     time.Duration
	rttVar     time.Duration
	queue      time.Duration
	goodput    float64
	mode       Mode
	hold       int
	cooldown   int
}

type controller struct {
	opt      Options
	mu       sync.Mutex
	batch    int
	frame    int
	delay    time.Duration
	window   int
	mode     Mode
	hold     int
	cooldown int
	rtt      time.Duration
	rttMin   time.Duration
	rttVar   time.Duration
	queue    time.Duration
	stall    float64
	goodput  float64
	smallPct float64
	burstPct float64
	lastGap  time.Duration
	lastFull bool
	shape    []Range
	shapeAt  int
	pack     int
	tail     int
	lull     time.Duration
	stats    snapshot
	history  *ring[Sample]
	auto     *autotune.Machine
}

func newController(o Options) *controller {
	if o.FloorBatch <= 0 {
		o.FloorBatch = DefaultOptions().FloorBatch
	}
	if o.CeilBatch < o.FloorBatch {
		o.CeilBatch = DefaultOptions().CeilBatch
	}
	if o.StartBatch < o.FloorBatch || o.StartBatch > o.CeilBatch {
		o.StartBatch = clampInt(o.StartBatch, o.FloorBatch, o.CeilBatch)
	}
	if o.MinFrame <= 0 {
		o.MinFrame = 2 << 10
	}
	if o.MaxFrame < o.MinFrame {
		o.MaxFrame = 16 << 10
	}
	if o.MinDelay <= 0 {
		o.MinDelay = 120 * time.Microsecond
	}
	if o.MaxDelay < o.MinDelay {
		o.MaxDelay = 2 * time.Millisecond
	}
	if o.History < 4 {
		o.History = 32
	}
	if o.Hold < 1 {
		o.Hold = 4
	}
	return &controller{
		opt:     o,
		batch:   o.StartBatch,
		frame:   8 << 10,
		delay:   300 * time.Microsecond,
		mode:    ModeMixed,
		history: newRing[Sample](o.History),
		auto:    autotune.New(autotune.DefaultBounds()),
		shape:   o.Shape,
		pack:    o.Pack,
		tail:    o.Tail,
		lull:    o.Lull,
	}
}

func (c *controller) plan(in Input) Plan {
	c.mu.Lock()
	defer c.mu.Unlock()
	if in.RTT > 0 {
		d := int64(in.RTT)
		c.rtt = time.Duration(ewma(int64(c.rtt), d, 8))
		if c.rttMin == 0 || in.RTT < c.rttMin {
			c.rttMin = in.RTT
		}
		diff := in.RTT - c.rtt
		if diff < 0 {
			diff = -diff
		}
		c.rttVar = durationEWMA(c.rttVar, diff, 4)
	}
	c.observeQueue(in)
	dec := c.auto.Observe(autotune.Sample{RTT: in.RTT, QueueBytes: in.Queued, Streams: in.Streams, Success: true, Now: in.Now})
	c.batch = clampInt((c.batch+dec.Batch)/2, c.opt.FloorBatch, c.opt.CeilBatch)
	c.frame = clampInt((c.frame+dec.Frame)/2, c.opt.MinFrame, c.opt.MaxFrame)
	if dec.Delay > 0 {
		c.delay = durationEWMA(c.delay, dec.Delay, 4)
	}
	c.pickMode(in)
	c.adjust(in)
	p := Plan{
		Delay: 0,
		Batch: c.batch,
		Frame: c.frame,
		Mode:  c.mode,
		Burst: 1,
	}
	if in.Urgent > 0 {
		c.stats.urgentHits++
		p.Urgent = true
		p.Delay = 0
		p.Burst = 2
		return p
	}
	if in.Queued <= 0 {
		return p
	}
	p.Delay = c.delayFor(in)
	if in.Gap >= c.lull && c.lull > 0 {
		p.Delay = 0
	}
	if c.pack > 0 && p.Batch > c.pack {
		p.Batch = c.pack
	}
	if c.tail > 0 && in.Queued < p.Batch+c.tail {
		p.Batch = max(in.Queued, 2048)
	}
	if in.Queued < p.Batch {
		p.Batch = clampInt(in.Queued, 2048, p.Batch)
	}
	if c.mode == ModeBulk {
		p.Frame = c.opt.MaxFrame
	} else if in.Streams > 0 {
		want := in.Queued / max(in.Streams, 1)
		p.Frame = clampInt(want, c.opt.MinFrame, c.frame)
	}
	p.Frame = clampInt(p.Frame, c.opt.MinFrame, c.opt.MaxFrame)
	if p.Batch > c.opt.CeilBatch {
		p.Batch = c.opt.CeilBatch
	}
	if p.Batch < 2048 {
		p.Batch = 2048
	}
	return p
}

func (c *controller) observeQueue(in Input) {
	q := 0
	if in.Queued > 0 {
		rate := c.goodput
		if rate < 1 {
			rate = 64 << 10
		}
		q = int(float64(in.Queued) / rate * float64(time.Second))
	}
	c.queue = durationEWMA(c.queue, time.Duration(q), 8)
}

func (c *controller) pickMode(in Input) {
	next := c.mode
	switch {
	case c.stall > 0.28 || (c.rtt > 0 && c.queue > c.rtt*2):
		next = ModeConstrained
	case in.Streams > 0 && in.Queued > 0 && in.Queued <= 2048 && in.Streams <= 3 && in.Datagram == 0:
		next = ModeInteractive
	case in.Queued >= c.batch*3/4 && c.stall < 0.08 && c.goodput > 48<<10:
		next = ModeBulk
	case c.goodput > 0 && in.Queued > 0 && c.smallPct > 0.6:
		next = ModeMixed
	case c.rtt > 0 && c.queue > c.rtt/2:
		next = ModeMixed
	}
	if next == c.mode {
		c.hold = 0
		return
	}
	c.hold++
	if c.hold < c.opt.Hold && next != ModeConstrained {
		return
	}
	c.mode = next
	c.hold = 0
	// Each mode change starts near the middle of the legal range instead
	// of inheriting an extreme left by the previous phase.
	switch c.mode {
	case ModeInteractive:
		c.batch = clampInt(c.opt.StartBatch/2, c.opt.FloorBatch, c.opt.CeilBatch)
		c.frame = clampInt(c.opt.MinFrame*2, c.opt.MinFrame, c.opt.MaxFrame)
	case ModeBulk:
		c.batch = clampInt(c.batch*3/4, c.opt.FloorBatch, c.opt.CeilBatch)
		c.frame = c.opt.MaxFrame
	case ModeConstrained:
		c.batch = clampInt(c.batch*3/4, c.opt.FloorBatch, c.opt.CeilBatch)
		c.frame = clampInt(c.frame*3/4, c.opt.MinFrame, c.opt.MaxFrame)
	case ModeCalm:
		c.batch = c.opt.StartBatch
		c.frame = clampInt(c.opt.MaxFrame/2, c.opt.MinFrame, c.opt.MaxFrame)
	}
}

func (c *controller) adjust(in Input) {
	switch c.mode {
	case ModeInteractive:
		c.frame = clampInt(c.frame/2+1, c.opt.MinFrame, c.opt.MaxFrame)
	case ModeBulk:
		if c.lastFull && c.cooldown <= 0 {
			c.batch = min(c.opt.CeilBatch, c.batch+4<<10)
			c.frame = min(c.opt.MaxFrame, c.frame+1024)
			c.cooldown = 3
		}
	case ModeConstrained:
		c.cooldown = 0
		c.batch = max(c.opt.FloorBatch, c.batch*3/4)
		c.frame = max(c.opt.MinFrame, c.frame*3/4)
	}
	if c.cooldown > 0 {
		c.cooldown--
	}
}

func (c *controller) delayFor(in Input) time.Duration {
	if in.Queued >= c.batch*3/4 || in.Urgent > 0 {
		return 0
	}
	base := c.opt.MinDelay
	if c.rtt > 0 {
		base = c.rtt / 12
	}
	if c.mode == ModeBulk {
		base = base / 2
	}
	if c.mode == ModeInteractive {
		base = base / 2
	}
	if in.Streams >= 8 {
		base = base * 3 / 4
	}
	if in.Queued < 1024 {
		base = max(base, 500*time.Microsecond)
	}
	if c.smallPct > 0.5 {
		base = base * 5 / 4
	}
	if c.queue > 0 && c.rtt > 0 && c.queue > c.rtt {
		base = 0
	}
	base = max(base, c.delay/2)
	return clampDur(base, c.opt.MinDelay, c.opt.MaxDelay)
}

func (c *controller) report(s Sample) {
	c.auto.Observe(autotune.Sample{RTT: s.RTT, QueueBytes: s.Queued, Streams: s.Streams, Bytes: s.Bytes, Took: s.Took, Success: true, Now: s.At})
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.RTT == 0 {
		s.RTT = c.rtt
	}
	c.history.push(s)
	if s.Bytes > 0 && s.Took > 0 {
		bp := float64(s.Bytes) / s.Took.Seconds()
		c.goodput = ewmaFloat(c.goodput, bp, 8)
	}
	if s.RTT > 0 {
		c.rtt = durationEWMA(c.rtt, s.RTT, 8)
	}
	ref := c.rtt
	if ref <= 0 {
		ref = 50 * time.Millisecond
	}
	st := 0.0
	if s.Took > ref*2 {
		st = 1
	} else if s.Took > ref {
		st = 0.5
	}
	c.stall = ewmaFloat(c.stall, st, 8)
	if st > 0 {
		c.batch = max(c.opt.FloorBatch, c.batch-2<<10)
		c.frame = max(c.opt.MinFrame, c.frame-512)
		c.stats.stalls++
	}
	if s.Bytes <= 1200 {
		c.stats.small++
	}
	if s.Bytes >= c.batch*3/4 {
		c.lastFull = true
	} else {
		c.lastFull = false
	}
	if s.Bytes > 0 {
		c.stats.bytes += uint64(s.Bytes)
		c.stats.frames++
	}
	c.stats.flushes++
	if s.Gap > 0 && s.Gap < time.Second {
		c.lastGap = durationEWMA(c.lastGap, s.Gap, 8)
	}
	// The delay tracks the arrival gap a little: if writers are clustered
	// we can afford to wait for a fuller real batch, if they are sparse we
	// must not add avoidable latency.
	if c.lastGap > 0 {
		c.delay = durationEWMA(c.delay, clampDur(c.lastGap, c.opt.MinDelay, c.opt.MaxDelay), 16)
	}
	c.stats.batch = c.batch
	c.stats.frame = c.frame
	c.stats.delay = c.delay
	c.stats.mode = c.mode
	c.stats.rtt = c.rtt
	c.stats.rttMin = c.rttMin
	c.stats.rttVar = c.rttVar
	c.stats.queue = c.queue
	c.stats.goodput = c.goodput
	c.stats.window = c.window
}

func ewmaFloat(old, cur float64, shift int) float64 {
	if old == 0 {
		return cur
	}
	return old + (cur-old)/float64(shift)
}

func (c *controller) snapshot() snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats
	s.mode = c.mode
	s.batch = c.batch
	s.frame = c.frame
	s.delay = c.delay
	s.rtt = c.rtt
	s.rttMin = c.rttMin
	s.rttVar = c.rttVar
	s.queue = c.queue
	s.goodput = c.goodput
	return s
}

func (c *controller) setWindow(n int) {
	c.mu.Lock()
	c.window = n
	c.mu.Unlock()
}

func (c *controller) recentMedianRTT() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	vals := make([]time.Duration, 0, c.history.len())
	c.history.each(func(s Sample) {
		if s.RTT > 0 {
			vals = append(vals, s.RTT)
		}
	})
	return medianDur(vals)
}
