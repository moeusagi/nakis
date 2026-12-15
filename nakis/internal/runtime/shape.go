package runtime

import (
	"time"

	"github.com/n-yarvex/nakis/internal/config"
	"github.com/n-yarvex/nakis/internal/nmux"
	"github.com/n-yarvex/nakis/internal/scheduler"
)

func pacerOpts(pack, tail, quiet int, shape [][2]int, wait config.Span, up bool) scheduler.Options {
	o := scheduler.DefaultOptions()
	if pack > 0 {
		o.Pack = pack
		if o.CeilBatch > pack {
			o.CeilBatch = pack
		}
	}
	if tail > 0 {
		o.Tail = tail
	}
	if quiet > 0 {
		o.Quiet = quiet
	}
	if wait > 0 {
		o.ShapeWait = wait.D()
	}
	if len(shape) > 0 {
		o.Shape = scheduler.ShapeFromPairs(shape)
	} else {
		o.Shape = scheduler.DefaultShape(up)
	}
	if len(o.Shape) == 0 {
		o.Shape = nil
	}
	return o
}

func clientMuxOptions(cfg config.ClientConfig) nmux.Options {
	return nmux.Options{
		Pacer:            pacerOpts(cfg.SendPack, cfg.SendTail, cfg.SendQuiet, cfg.ShapeUp, cfg.ShapeWait, true),
		TickMin:          3 * time.Second,
		ProbeAfter:       cfg.Keepalive.D(),
		SilentPing:       2 * cfg.Keepalive.D(),
		PongTimeout:      4 * time.Second,
		HalfCloseTimeout: cfg.HalfCloseTimeout.D(),
	}
}

func serverMuxOptions(cfg config.ServerConfig) nmux.Options {
	return nmux.Options{
		Pacer:            pacerOpts(cfg.SendPack, cfg.SendTail, cfg.SendQuiet, cfg.ShapeUp, cfg.ShapeWait, false),
		TickMin:          3 * time.Second,
		ProbeAfter:       cfg.Keepalive.D(),
		SilentPing:       2 * cfg.Keepalive.D(),
		PongTimeout:      4 * time.Second,
		HalfCloseTimeout: cfg.HalfCloseTimeout.D(),
	}
}
