package runtime

import (
	"errors"
	"io"
	"net"
	"sync"
)

type halfCloser interface {
	CloseWrite() error
}

type aborter interface {
	Abort() error
}

func closeWrite(c net.Conn) error {
	if h, ok := c.(halfCloser); ok {
		return h.CloseWrite()
	}
	return nil
}

func abortConn(c net.Conn) {
	if l, ok := c.(interface{ SetLinger(int) error }); ok {
		_ = l.SetLinger(0)
	}
	_ = c.Close()
}

func abortStream(c net.Conn) {
	if a, ok := c.(aborter); ok {
		_ = a.Abort()
	} else {
		if l, ok := c.(interface{ SetLinger(int) error }); ok {
			_ = l.SetLinger(0)
		}
		_ = c.Close()
	}
}

func Relay(local, remote net.Conn) {
	var once sync.Once
	finish := func(err error) {
		once.Do(func() {
			if err != nil {
				abortStream(local)
				abortStream(remote)
			}
			_ = local.Close()
			_ = remote.Close()
		})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := io.Copy(remote, local); err != nil {
			if errors.Is(err, net.ErrClosed) {
				finish(nil)
			} else {
				finish(err)
			}
			return
		}
		if err := closeWrite(remote); err != nil {
			finish(err)
		}
	}()
	if _, err := io.Copy(local, remote); err != nil {
		if errors.Is(err, net.ErrClosed) {
			finish(nil)
		} else {
			finish(err)
		}
	} else if err := closeWrite(local); err != nil {
		finish(err)
	}
	<-done
	finish(nil)
}
