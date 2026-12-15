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

func TestBoundsNeverBroken(t *testing.T) {
	p := New()
	now := time.Now()
	for i := 0; i < 400; i++ {
		pl := p.Plan(8192+(i%7)*4096, i%5, i%12, 80*time.Millisecond, now.Add(time.Duration(i)*time.Millisecond))
		if pl.Batch < 2048 || pl.Batch > DefaultOptions().CeilBatch {
			t.Fatalf("batch bounds %+v", pl)
		}
		if pl.Frame < DefaultOptions().MinFrame || pl.Frame > DefaultOptions().MaxFrame {
			t.Fatalf("frame bounds %+v", pl)
		}
		if pl.Delay < 0 || pl.Delay > DefaultOptions().MaxDelay {
			t.Fatalf("delay bounds %+v", pl)
		}
		p.Flush(pl.Batch, time.Millisecond, pl.Batch)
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
	for i := 0; i < 20; i++ {
		pl := p.Plan(50000, 0, 4, 30*time.Millisecond, now.Add(time.Duration(i)*2*time.Millisecond))
		p.Flush(pl.Batch, 200*time.Millisecond, 1000)
	}
	if p.Stat().Mode != ModeConstrained {
		t.Fatalf("stall did not enter constrained: %v", p.Stat().Mode)
	}
	if p.Stat().Batch > DefaultOptions().StartBatch {
		t.Fatalf("batch did not shrink: %d", p.Stat().Batch)
	}
}

func TestFullBatchesGrow(t *testing.T) {
	p := NewWith(Options{FloorBatch: 8 << 10, CeilBatch: 64 << 10, StartBatch: 16 << 10, MinFrame: 2 << 10, MaxFrame: 16 << 10, MinDelay: 100 * time.Microsecond, MaxDelay: 2 * time.Millisecond, History: 16, Hold: 2})
	now := time.Now()
	for i := 0; i < 60; i++ {
		pl := p.Plan(60000, 0, 2, 20*time.Millisecond, now.Add(time.Duration(i)*2*time.Millisecond))
		p.Flush(pl.Batch-1024, 500*time.Microsecond, 60000)
	}
	if p.Stat().Batch <= 16<<10 {
		t.Fatalf("batch never grew: %d", p.Stat().Batch)
	}
}

func TestTinyWritesStaySmall(t *testing.T) {
	p := New()
	now := time.Now()
	for i := 0; i < 30; i++ {
		pl := p.Plan(512, 0, 1, 30*time.Millisecond, now.Add(time.Duration(i)*time.Millisecond))
		if pl.Batch > 4096 {
			t.Fatalf("tiny plan over-batched: %+v", pl)
		}
		p.Flush(512, 100*time.Microsecond, 0)
	}
	if st := p.Stat(); st.Small != 30 || st.Bytes != 30*512 {
		t.Fatalf("stats wrong %+v", st)
	}
}

func TestModeNames(t *testing.T) {
	for m, want := range map[Mode]string{
		ModeCalm: "calm", ModeInteractive: "interactive", ModeMixed: "mixed", ModeBulk: "bulk", ModeConstrained: "constrained",
	} {
		if m.String() != want {
			t.Fatal(m, want)
		}
	}
}

func TestMedianAndStats(t *testing.T) {
	p := New()
	now := time.Now()
	for i := 1; i <= 10; i++ {
		pl := p.Plan(2048, 0, 2, time.Duration(i)*10*time.Millisecond, now.Add(time.Duration(i)*time.Millisecond))
		p.Flush(pl.Batch, time.Millisecond, 0)
	}
	st := p.Stat()
	if st.Flushes != 10 || st.Frames != 10 || st.Mode == 255 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	if p.MedianRTT() <= 0 {
		t.Fatal("median rtt missing")
	}
}

func BenchmarkPlan(b *testing.B) {
	p := New()
	now := time.Now()
	for i := 0; i < b.N; i++ {
		pl := p.Plan(16384, 0, 4, 40*time.Millisecond, now.Add(time.Duration(i)*time.Microsecond))
		if i%8 == 0 {
			p.Flush(pl.Batch, 200*time.Microsecond, 16384)
		}
	}
}

func TestChunksDoNotPad(t *testing.T) {
	p := NewWith(Options{FloorBatch: 8 << 10, CeilBatch: 64 << 10, StartBatch: 32 << 10, MinFrame: 2 << 10, MaxFrame: 16 << 10, MinDelay: 100 * time.Microsecond, MaxDelay: time.Millisecond, History: 8, Hold: 2, Shape: []Range{{Min: 100, Max: 200}, {Min: 300, Max: 400}, {Min: 9, Max: 9}}})
	for _, n := range []int{0, 1, 50, 100, 500, 5000} {
		ch := p.Chunks(n)
		sum := 0
		for _, c := range ch {
			if c <= 0 {
				t.Fatalf("bad chunk %v", ch)
			}
			sum += c
		}
		if sum != n {
			t.Fatalf("chunks padded or dropped: n=%d sum=%d ch=%v", n, sum, ch)
		}
	}
}
