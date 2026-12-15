package runtime

import (
	"time"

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
	maxConnsDefault         = 4096
	serverMaxStreams        = 1024
	udpIdleDefault          = 300 * time.Second
	handshakeSlotLimit      = 128
	serverHandshakeTimeout  = 10 * time.Second
)

func muxOptions(up bool) nmux.Options {
	o := scheduler.DefaultOptions()
	o.Shape = scheduler.DefaultShape(up)
	return nmux.Options{
		Pacer:            o,
		TickMin:          3 * time.Second,
		ProbeAfter:       keepaliveDefault,
		SilentPing:       2 * keepaliveDefault,
		PongTimeout:      4 * time.Second,
		HalfCloseTimeout: halfCloseDefault,
	}
}

func clientMuxOptions() nmux.Options { return muxOptions(true) }
func serverMuxOptions() nmux.Options { return muxOptions(false) }
