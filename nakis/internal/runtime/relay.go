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

func closeWrite(c net.Conn) {
	if h, ok := c.(halfCloser); ok {
		_ = h.CloseWrite()
	}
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
				abortConn(local)
				abortStream(remote)
			}
			_ = local.Close()
			_ = remote.Close()
		})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := io.Copy(remote, local); err != nil && !errors.Is(err, net.ErrClosed) {
			finish(err)
			return
		}
		closeWrite(remote)
	}()
	if _, err := io.Copy(local, remote); err != nil && !errors.Is(err, net.ErrClosed) {
		finish(err)
	} else {
		if l, ok := c.(interface{ SetLinger(int) error }); ok {
			_ = l.SetLinger(0)
		}
		closeWrite(local)
	}
	<-done
	finish(nil)
}
