package scheduler

import (
	"testing"
	"time"
)

func TestUrgentBypassesDelay(t *testing.T) {
	p := New()
	pl := p.Plan(4096, 16, 1, 100*time.Millisecond, time.Now())
	if pl.Delay != 0 || !pl.Urgent {
		t.Fatalf("urgent delayed: %+v", pl)
	}
}

func TestBounds(t *testing.T) {
	p := New()
	now := time.Now()
	for i := 0; i < 100; i++ {
		pl := p.Plan(8192, 0, 3, 80*time.Millisecond, now.Add(time.Duration(i)*time.Millisecond))
		if pl.Batch < floorBatch || pl.Batch > ceilBatch || pl.Frame < minFrame || pl.Frame > maxFrame {
			t.Fatalf("bounds broken %+v", pl)
		}
		p.Flush(8192, time.Millisecond, 8192)
	}
}

func TestQuietLinkHoldsLonger(t *testing.T) {
	slow, fast := New(), New()
	now := time.Now()
	a := slow.Plan(1000, 0, 1, 400*time.Millisecond, now)
	b := fast.Plan(1000, 0, 1, 20*time.Millisecond, now)
	if a.Delay < b.Delay {
		t.Fatalf("slow link should coalesce at least as long: %v < %v", a.Delay, b.Delay)
	}
}

func TestStallShrinksBatch(t *testing.T) {
	p := New()
	now := time.Now()
	p.Plan(20000, 0, 2, 50*time.Millisecond, now)
	before := p.Stat().Batch
	p.Flush(20000, 200*time.Millisecond, 1000)
	if p.Stat().Batch >= before {
		t.Fatal("batch did not shrink after stall")
	}
}
