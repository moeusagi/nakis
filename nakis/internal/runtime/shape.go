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
	maxStreamsDefault       = 128
	keepaliveDefault        = 15 * time.Second
	halfCloseDefault        = 120 * time.Second
	serverDialTimeout       = 5 * time.Second
	shutdownTimeoutDefault  = 20 * time.Second
	shutdownGrace           = 200 * time.Millisecond
	maxConnsDefault         = 4096
	serverMaxStreams        = 1024
	udpIdleDefault          = 300 * time.Second
	handshakeSlotLimit      = 128
	serverHandshakeTimeout  = 10 * time.Second
	writeTimeoutDefault     = 5 * time.Second
	acquireTimeoutDefault   = 10 * time.Second
)

func buildMuxOptions(up bool, window, maxWindow, sendPack, sendTail int, shapeUp [][2]int, tuner *autotune.Machine) nmux.Options {
	o := scheduler.DefaultOptions()
	o.Tuner = tuner
	if sendPack > 0 {
		o.Pack = sendPack
		if o.CeilBatch > sendPack {
			o.CeilBatch = sendPack
		}
	}
	if sendTail > 0 {
		o.Tail = sendTail
	}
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
		PongTimeout:      4 * time.Second,
		HalfCloseTimeout: halfCloseDefault,
	}
}

func clientMuxOptions(cfg config.ClientConfig, tuner *autotune.Machine) nmux.Options {
	return buildMuxOptions(true, cfg.Window, cfg.MaxWindow, cfg.SendPack, cfg.SendTail, cfg.ShapeUp, tuner)
}

func serverMuxOptions(cfg config.ServerConfig, tuner *autotune.Machine) nmux.Options {
	return buildMuxOptions(false, cfg.Window, cfg.MaxWindow, cfg.SendPack, cfg.SendTail, cfg.ShapeUp, tuner)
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
