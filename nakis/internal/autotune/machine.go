package autotune

import (
	"sync"
	"time"
)

type Machine struct {
	mu        sync.Mutex
	facts     Estimator
	bounds    Bounds
	state     State
	since     time.Time
	hold      time.Duration
	last      Facts
	batch     int
	frame     int
	delay     time.Duration
	window    int
	decisions uint64
	switches  uint64
	events    []Event
}

type Event struct {
	At     time.Time
	From   State
	To     State
	Reason string
}

func New(b Bounds) *Machine {
	if b.BatchMin <= 0 {
		b = DefaultBounds()
	}
	return &Machine{
		bounds: b,
		state:  Warmup,
		since:  time.Now(),
		batch:  clampInt((b.BatchMin+b.BatchMax)/2, b.BatchMin, b.BatchMax),
		frame:  clampInt((b.FrameMin+b.FrameMax)/2, b.FrameMin, b.FrameMax),
		delay:  b.DelayMin * 2,
		window: b.WindowMin * 2,
	}
}

func (m *Machine) Observe(s Sample) Decision {
	f := m.facts.Observe(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.last = f
	m.maybeSwitch(f, s)
	next := m.target(f, s)
	m.blend(next)
	m.decisions++
	return m.snapshot()
}

func (m *Machine) maybeSwitch(f Facts, s Sample) {
	now := s.Now
	if now.IsZero() {
		now = time.Now()
	}
	want, reason := m.pick(f, s)
	if want == m.state {
		m.hold = 0
		return
	}
	m.hold++
	minHold := 1
	minAge := 50 * time.Millisecond
	switch want {
	case Blackout, Probe, Congested, Lossy:
		minHold, minAge = 1, 0
	case Recover, Stream:
		minHold, minAge = 1, 20*time.Millisecond
	case Burst, Calm, Warmup:
		minHold, minAge = 2, 120*time.Millisecond
	}
	if m.hold < time.Duration(minHold) || (minAge > 0 && now.Sub(m.since) < minAge) {
		return
	}
	m.events = append(m.events, Event{At: now, From: m.state, To: want, Reason: reason})
	if len(m.events) > 32 {
		m.events = m.events[len(m.events)-32:]
	}
	m.state = want
	m.since = now
	m.switches++
	m.hold = 0
}

func (m *Machine) pick(f Facts, s Sample) (State, string) {
	if m.state == Probe && f.Timeout < 0.12 && f.Stall < 0.12 {
		return Recover, "recovering"
	}
	if m.state == Recover && f.Timeout < 0.03 && f.Stall < 0.10 && f.Goodput > 0 {
		return Stream, "recovered"
	}
	switch {
	case f.Failures >= 2 || f.Timeout > 0.55:
		return Blackout, "link unreachable"
	case f.Failures >= 1 || f.Timeout > 0.15:
		return Probe, "loss detected"
	case f.Stall > 0.22 || (f.RTT > 0 && f.Queue > f.RTT*3/2):
		return Congested, "queue or write stall"
	case f.RTTShort > 0 && f.RTTShort > f.RTTMin*3/2+35*time.Millisecond:
		return Lossy, "rtt spike"
	case f.RTT > 0 && f.Queue > f.RTT*3/4:
		return Congested, "queue building"
	case f.Goodput > 36<<10 && s.QueueBytes >= m.batch/2 && f.Stall < 0.10:
		return Burst, "full batches"
	case (f.Small > 0.45 || s.Small > 0) && s.Streams <= 3:
		return Calm, "interactive traffic"
	case f.Goodput > 0:
		return Stream, "steady transfer"
	default:
		return Warmup, "warming up"
	}
}

type target struct {
	batch, frame, window int
	delay                time.Duration
}

func (m *Machine) target(f Facts, s Sample) target {
	b := m.bounds
	rtt := f.RTT
	if rtt <= 0 {
		rtt = 50 * time.Millisecond
	}
	bdp := int(f.Goodput * rtt.Seconds())
	if bdp < b.BatchMin {
		bdp = b.BatchMin
	}
	if bdp > b.BatchMax {
		bdp = b.BatchMax
	}
	batch := bdp
	frame := b.FrameMin
	if x := batch / 4; x > frame {
		frame = x
	}
	if frame > b.FrameMax {
		frame = b.FrameMax
	}
	delay := rtt/10 + f.RTTVar/6
	if delay < b.DelayMin {
		delay = b.DelayMin
	}
	if delay > b.DelayMax {
		delay = b.DelayMax
	}
	window := bdp * 3
	if window < b.WindowMin {
		window = b.WindowMin
	}
	if window > b.WindowMax {
		window = b.WindowMax
	}
	switch m.state {
	case Blackout:
		batch, frame, delay, window = b.BatchMin, b.FrameMin, b.DelayMin, b.WindowMin
	case Probe:
		batch = b.BatchMin
		frame = b.FrameMin
		delay = b.DelayMin
	case Congested:
		batch = max(b.BatchMin, batch/2)
		frame = max(b.FrameMin, frame/2)
		delay = b.DelayMin
	case Lossy:
		batch = max(b.BatchMin, batch*2/3)
		frame = max(b.FrameMin, frame*2/3)
		delay = b.DelayMin
	case Burst:
		batch = min(b.BatchMax, batch*3/2)
		frame = b.FrameMax
		delay = b.DelayMin
	case Calm:
		batch = max(b.BatchMin, min(batch, b.BatchMin*3/2))
		frame = b.FrameMin
		delay = b.DelayMin * 2
	case Recover:
		batch = max(b.BatchMin, min(b.BatchMax, (b.BatchMin+batch)/2))
		frame = min(b.FrameMax, b.FrameMin*2)
		delay = b.DelayMin * 2
	case Stream:
		if f.Stall > 0.08 {
			batch = max(b.BatchMin, batch*3/4)
			delay = b.DelayMin
		}
	case Warmup:
		batch = clampInt((b.BatchMin+b.BatchMax)/2, b.BatchMin, b.BatchMax)
		frame = clampInt((b.FrameMin+b.FrameMax)/2, b.FrameMin, b.FrameMax)
		delay = b.DelayMin * 2
	}
	if batch < b.BatchMin {
		batch = b.BatchMin
	}
	if batch > b.BatchMax {
		batch = b.BatchMax
	}
	if frame < b.FrameMin {
		frame = b.FrameMin
	}
	if frame > b.FrameMax {
		frame = b.FrameMax
	}
	if delay < b.DelayMin {
		delay = b.DelayMin
	}
	if delay > b.DelayMax {
		delay = b.DelayMax
	}
	return target{batch, frame, window, delay}
}

func (m *Machine) blend(t target) {
	num, den := 1, 2
	switch m.state {
	case Burst, Stream, Recover:
		num, den = 2, 3
	case Congested, Lossy:
		num, den = 3, 4
	case Probe, Blackout:
		num, den = 1, 1
	case Calm:
		num, den = 1, 3
	case Warmup:
		num, den = 1, 2
	}
	m.batch = blendFrac(m.batch, t.batch, num, den)
	m.frame = blendFrac(m.frame, t.frame, num, den)
	m.window = blendFrac(m.window, t.window, 1, 2)
	m.delay = time.Duration(blendFrac64(int64(m.delay), int64(t.delay), num, den))
}

func blendFrac(old, cur, num, den int) int {
	if old == 0 {
		return cur
	}
	d := int(int64(cur-old) * int64(num) / int64(den))
	if d == 0 {
		if cur > old {
			d = 1
		} else if cur < old {
			d = -1
		}
	}
	return old + d
}

func blendFrac64(old, cur int64, num, den int) int64 {
	if old == 0 {
		return cur
	}
	d := (cur - old) * int64(num) / int64(den)
	if d == 0 {
		if cur > old {
			d = 1
		} else if cur < old {
			d = -1
		}
	}
	return old + d
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func (m *Machine) snapshot() Decision {
	reason := ""
	if len(m.events) > 0 {
		reason = m.events[len(m.events)-1].Reason
	}
	return Decision{
		Batch: m.batch, Frame: m.frame, Delay: m.delay, Window: m.window,
		State: m.state, Reason: reason, Confidence: 0.8,
		Hold: time.Since(m.since), Probe: m.state == Probe || m.state == Blackout,
	}
}

func (m *Machine) State() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

func (m *Machine) Facts() Facts {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last
}

func (m *Machine) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Event, len(m.events))
	copy(out, m.events)
	return out
}

func (m *Machine) Recovery() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state == Recover || m.state == Probe
}
