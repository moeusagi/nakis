package scheduler

import (
	"math"
	"math/rand/v2"
	"time"
)

type Range struct{ Min, Max int }

func DefaultShape(up bool) []Range {
	count := 2 + rand.IntN(3)
	lo, hi := 60.0, 1400.0
	if up {
		count++
		lo, hi = 40, 1200
	}
	if count > 8 {
		count = 8
	}
	out := make([]Range, 0, count)
	for i := 0; i < count; i++ {
		l, h := lo, hi
		switch {
		case i == 0 && up:
			l, h = 110, 900
		case i == 0:
			l, h = 100, 1500
		case rand.IntN(5) == 0:
			l, h = 1400, 4000
		}
		t := int(math.Exp(math.Log(l) + rand.Float64()*(math.Log(h)-math.Log(l))))
		if t < 24 {
			t = 24
		}
		if t > 16382 {
			t = 16382
		}
		out = append(out, Range{t, t})
	}
	return out
}

func ShapeFromPairs(in [][2]int) []Range {
	out := make([]Range, 0, len(in))
	for _, p := range in {
		if p[0] > 0 && p[1] >= p[0] && p[1] <= 16382 && len(out) < 8 {
			out = append(out, Range{p[0], p[1]})
		}
	}
	return out
}

type ShapeTransition struct {
	At     time.Time
	Up     bool
	Bytes  int
	Chunks int
	Wait   time.Duration
}

func ShapeWaitFor(rtt time.Duration) time.Duration {
	if rtt <= 0 {
		return 2 * time.Millisecond
	}
	d := rtt / 50
	if d < 250*time.Microsecond {
		d = 250 * time.Microsecond
	}
	if d > 20*time.Millisecond {
		d = 20 * time.Millisecond
	}
	return d
}

func ClampShape(rs []Range) []Range {
	out := make([]Range, 0, len(rs))
	for _, r := range rs {
		if r.Min < 1 {
			r.Min = 1
		}
		if r.Max < r.Min {
			r.Max = r.Min
		}
		if r.Max > 16382 {
			r.Max = 16382
		}
		out = append(out, r)
		if len(out) == 8 {
			break
		}
	}
	return out
}
