package runtime

import (
	"context"
	"net"
	"time"

	"github.com/n-yarvex/nakis/internal/nmux"
	"github.com/n-yarvex/nakis/internal/nudp"
)

// dialNudp opens a full-duplex NUDP carrier (or a paired up/down pair when
// nudp_split is enabled). All stream traffic is carried by nmux inside NUDP.
func (s *scout) dialNudp(ctx context.Context, addr string) (*carrier, error) {
	dial := func(dctx context.Context) (net.Conn, error) {
		raw, err := s.dialer.DialContext(dctx, "tcp", addr)
		if err == nil {
			tuneConn(raw)
		}
		return raw, err
	}
	conn, err := nudp.Dial(ctx, dial, nudp.DialConfig{
		Key:     s.nudpKey,
		UUID:    s.id,
		Split:   s.nudpSplit,
		Timeout: s.handshake,
	})
	if err != nil {
		return nil, err
	}
	return &carrier{sess: nmux.ClientWith(conn, s.mux), opened: time.Now()}, nil
}
