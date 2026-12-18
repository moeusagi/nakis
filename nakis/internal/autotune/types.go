package autotune

import "time"

type State uint8

const (
	Warmup State = iota
	Calm
	Stream
	Burst
	Lossy
	Congested
	Blackout
	Probe
	Recover
)

func (s State) String() string {
	switch s {
	case Warmup:
		return "warmup"
	case Calm:
		return "calm"
	case Stream:
		return "stream"
	case Burst:
		return "burst"
	case Lossy:
		return "lossy"
	case Congested:
		return "congested"
	case Blackout:
		return "blackout"
	case Probe:
		return "probe"
	case Recover:
		return "recover"
	}
	return "?"
}

type Sample struct {
	RTT        time.Duration
	QueueBytes int
	Streams    int
	Carriers   int
	Idle       int
	Urgent     int
	Small      int
	Bytes      int
	Took       time.Duration
	Success    bool
	Now        time.Time
}

type Facts struct {
	RTT        time.Duration
	RTTShort   time.Duration
	RTTVar     time.Duration
	RTTMin     time.Duration
	Queue      time.Duration
	Goodput    float64
	Stall      float64
	Small      float64
	Timeout    float64
	Failures   int
	Successes  int
	LastNeeded bool
	At         time.Time
}

type Bounds struct {
	BatchMin  int
	BatchMax  int
	FrameMin  int
	FrameMax  int
	DelayMin  time.Duration
	DelayMax  time.Duration
	WindowMin int
	WindowMax int
}

type Decision struct {
	Batch      int
	Frame      int
	Delay      time.Duration
	Window     int
	State      State
	Reason     string
	Confidence float64
	Hold       time.Duration
	Probe      bool
}

func DefaultBounds() Bounds {
	return Bounds{
		BatchMin:  8 << 10,
		BatchMax:  64 << 10,
		FrameMin:  2 << 10,
		FrameMax:  16 << 10,
		DelayMin:  120 * time.Microsecond,
		DelayMax:  2 * time.Millisecond,
		WindowMin: 256 << 10,
		WindowMax: 32 << 20,
	}
}
