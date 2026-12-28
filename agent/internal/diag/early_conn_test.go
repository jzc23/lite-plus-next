package diag

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type delayedSaltConn struct {
	net.Conn
	saltReady atomic.Bool
}

func (d *delayedSaltConn) Write(p []byte) (int, error) {
	time.Sleep(30 * time.Millisecond)
	d.saltReady.Store(true)
	return len(p), nil
}

func (d *delayedSaltConn) Read(p []byte) (int, error) {
	if !d.saltReady.Load() {
		return 0, errors.New("bad request salt")
	}
	return copy(p, "ok"), nil
}

func (d *delayedSaltConn) Close() error {
	return nil
}

func TestFirstWriteGuardConnPreventsEarlyReadRace(t *testing.T) {
	c := newFirstWriteGuardConn(&delayedSaltConn{})

	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 8)
		n, err := c.Read(buf)
		if err != nil {
			readErr <- err
			return
		}
		if string(buf[:n]) != "ok" {
			readErr <- errors.New("unexpected payload")
			return
		}
		readErr <- nil
	}()

	time.Sleep(5 * time.Millisecond)
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatalf("write failed: %v", err)
	}

	if err := <-readErr; err != nil {
		t.Fatalf("expected guarded Read to wait for Write completion, got: %v", err)
	}
}
