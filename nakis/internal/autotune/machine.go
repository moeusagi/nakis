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
		batch:  b.BatchMin * 2,
		frame:  b.FrameMin * 2,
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
	if m.state == Blackout || m.state == Lossy || m.state == Congested {
		if m.hold < 1 {
			return
		}
	} else if m.hold < 2 && now.Sub(m.since) < time.Second {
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
	if m.state == Probe && f.Timeout < 0.1 && f.Stall < 0.1 {
		return Recover, "recovering"
	}
	if m.state == Recover && f.Timeout < 0.05 && f.Stall < 0.1 && f.Goodput > 0 {
		return Stream, "recovered"
	}
	switch {
	case f.Failures >= 4 || f.Timeout > 0.75:
		return Blackout, "link unreachable"
	case f.Timeout > 0.25 || f.Failures >= 2:
		return Probe, "loss detected"
	case f.Stall > 0.30 || (f.RTT > 0 && f.Queue > f.RTT*2):
		return Congested, "queue or write stall"
	case f.RTTShort > 0 && f.RTTShort > f.RTTMin*3/2+50*time.Millisecond:
		return Lossy, "rtt spike"
	case f.RTT > 0 && f.Queue > f.RTT:
		return Congested, "queue building"
	case f.Goodput > 48<<10 && s.QueueBytes >= m.batch*3/4 && f.Stall < 0.08:
		return Burst, "full batches"
	case f.Small > 0.55 && s.Streams <= 3:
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
	frame := b.FrameMin + batch/8
	if frame > b.FrameMax {
		frame = b.FrameMax
	}
	delay := rtt/12 + f.RTTVar/8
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
		batch = (b.BatchMin + batch) / 2
		frame = b.FrameMin
		delay = b.DelayMin
	case Congested:
		batch = batch * 2 / 3
		frame = frame * 2 / 3
		delay = delay / 2
	case Lossy:
		batch = batch * 3 / 4
		delay = b.DelayMin
	case Burst:
		batch = bdp
		frame = b.FrameMax
	case Calm:
		batch = b.BatchMin
		frame = b.FrameMin
		delay = b.DelayMin * 2
	case Warmup:
		batch = b.BatchMin * 2
		frame = b.FrameMin * 2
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
	m.batch = blendInt(m.batch, t.batch, 4)
	m.frame = blendInt(m.frame, t.frame, 4)
	m.window = blendInt(m.window, t.window, 8)
	m.delay = time.Duration(blendInt64(int64(m.delay), int64(t.delay), 4))
}

func blendInt(old, cur, n int) int {
	if old == 0 {
		return cur
	}
	d := (cur - old) / n
	if d == 0 {
		if cur > old {
			d = 1
		} else if cur < old {
			d = -1
		}
	}
	return old + d
}

func blendInt64(old, cur int64, n int) int64 {
	if old == 0 {
		return cur
	}
	d := (cur - old) / int64(n)
	if d == 0 {
		if cur > old {
			d = 1
		} else if cur < old {
			d = -1
		}
	}
	return old + d
}

func (m *Machine) snapshot() Decision {
	reason := ""
	if len(m.events) > 0 {
		reason = m.events[len(m.events)-1].Reason
	}
	return Decision{
		Batch: m.batch, Frame: m.frame, Delay: m.delay, Window: m.window,
		State: m.state, Reason: reason, Confidence: 0.5,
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
