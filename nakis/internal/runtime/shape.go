package runtime

import (
	"context"
	"github.com/n-yarvex/nakis/internal/autotune"
	"github.com/n-yarvex/nakis/internal/doh"
	"net"
	"time"

	"github.com/n-yarvex/nakis/internal/config"
	"github.com/n-yarvex/nakis/internal/nmux"
	"github.com/n-yarvex/nakis/internal/scheduler"
)

const (
	dialTimeoutDefault      = 8 * time.Second
	handshakeTimeoutDefault = 10 * time.Second
	poolLoDefault           = 2
	poolHiDefault           = 32
	poolMaxAgeDefault       = 45 * time.Second
	// poolWarmIdle is how many idle carriers older than poolMaxAgeDefault stay
	// connected instead of being swept. Keeping one spare already authenticated
	// means the next request starts without a new handshake; NUDP relies on this
	// for replay-safe 0-RTT (no early data is ever sent before authentication).
	poolWarmIdle           = 1
	maxStreamsDefault      = 128
	keepaliveDefault       = 15 * time.Second
	halfCloseDefault       = 120 * time.Second
	serverDialTimeout      = 5 * time.Second
	shutdownTimeoutDefault = 20 * time.Second
	shutdownGrace          = 200 * time.Millisecond
	maxConnsDefault        = 4096
	serverMaxStreams       = 1024
	udpIdleDefault         = 300 * time.Second
	handshakeSlotLimit     = 128
	serverHandshakeTimeout = 10 * time.Second
	writeTimeoutDefault    = 30 * time.Second
	acquireTimeoutDefault  = 10 * time.Second
)

func buildMuxOptions(up bool, maxStreams, window, maxWindow, sendPack, sendTail int, shapeUp [][2]int, tuner *autotune.Machine) nmux.Options {
	o := scheduler.DefaultOptions()
	base := sendPack
	if base <= 0 {
		if up {
			base = 20 << 10
		} else {
			base = 32 << 10
		}
	}
	base = clampInt(base, 1024, 65535)
	floor := base / 8
	if floor < 1024 {
		floor = 1024
	}
	frameMax := base / 2
	if frameMax < 1024 {
		frameMax = 1024
	}
	if frameMax > 16<<10 {
		frameMax = 16 << 10
	}
	frameMin := frameMax / 8
	if frameMin < 512 {
		frameMin = 512
	}
	if frameMin > 2048 {
		frameMin = 2048
	}
	o.FloorBatch = floor
	o.CeilBatch = base
	o.StartBatch = clampInt(base*3/4, floor, base)
	o.MinFrame = frameMin
	o.MaxFrame = frameMax
	o.Pack = base
	if sendTail > 0 {
		o.Tail = sendTail
	}
	o.Window = window
	o.MaxWindow = maxWindow
	o.MaxStreams = maxStreams
	o.Tuner = tuner
	if len(shapeUp) > 0 {
		o.Shape = scheduler.ShapeFromPairs(shapeUp)
	} else {
		o.Shape = scheduler.DefaultShape(up)
	}
	return nmux.Options{
		Pacer:            o,
		WriteTimeout:     writeTimeoutDefault,
		InitialWindow:    window,
		MaxWindow:        maxWindow,
		TickMin:          3 * time.Second,
		ProbeAfter:       keepaliveDefault,
		SilentPing:       2 * keepaliveDefault,
		PongTimeout:      10 * time.Second,
		HalfCloseTimeout: halfCloseDefault,
	}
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

func clientMuxOptions(cfg config.ClientConfig, tuner *autotune.Machine) nmux.Options {
	if cfg.Transport == "nudp" {
		return packetMuxOptions(true, cfg.MaxStreams, cfg.Window, cfg.MaxWindow, tuner)
	}
	return buildMuxOptions(true, cfg.MaxStreams, cfg.Window, cfg.MaxWindow, cfg.SendPack, cfg.SendTail, cfg.ShapeUp, tuner)
}

func serverMuxOptions(cfg config.ServerConfig, tuner *autotune.Machine) nmux.Options {
	if cfg.Transport == "nudp" {
		return packetMuxOptions(false, cfg.MaxStreams, cfg.Window, cfg.MaxWindow, tuner)
	}
	return buildMuxOptions(false, cfg.MaxStreams, cfg.Window, cfg.MaxWindow, cfg.SendPack, cfg.SendTail, cfg.ShapeUp, tuner)
}

// packetMuxOptions keeps the mux window and autotuning but disables batching,
// coalescing, shaping and pacing: every mux frame becomes one NUDP packet.
func packetMuxOptions(up bool, maxStreams, window, maxWindow int, tuner *autotune.Machine) nmux.Options {
	sendPack := 32 << 10
	if up {
		sendPack = 20 << 10
	}
	o := buildMuxOptions(up, maxStreams, window, maxWindow, sendPack, 512, nil, tuner)
	o.Packet = true
	// NUDP keeps one authenticated carrier warm in the pool, so it must not
	// be retired just for sitting idle; keepalive still detects dead links.
	o.RetireAfter = -1
	return o
}

func dohLookup(r *doh.Resolver) func(context.Context, string) ([]net.IPAddr, error) {
	return func(ctx context.Context, host string) ([]net.IPAddr, error) {
		addrs, err := r.Lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		out := make([]net.IPAddr, 0, len(addrs))
		for _, a := range addrs {
			out = append(out, net.IPAddr{IP: net.IP(a.AsSlice())})
		}
		return out, nil
	}
}
