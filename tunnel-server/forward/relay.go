// Package forward provides full-duplex byte-stream relay with pooled buffers and half-close support.
package forward

import (
	"io"
	"net"
	"sync"
	"time"
)

const bufSize = 32 * 1024

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, bufSize)
		return &b
	},
}

type closeWriter interface {
	CloseWrite() error
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

// idleConn refreshes the read deadline before every Read so active connections never expire.
type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleConn) Read(p []byte) (int, error) {
	if c.idle > 0 {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.idle))
	}
	return c.Conn.Read(p)
}

// Relay copies bytes in both directions until both directions finish or idle timeout expires.
// idle <= 0 disables the read deadline. Returns bytes copied a->b and b->a.
func Relay(a, b net.Conn, idle time.Duration) (aToB, bToA int64) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		aToB, _ = io.CopyBuffer(b, &idleConn{Conn: a, idle: idle}, *bp)
		closeWrite(b)
	}()
	go func() {
		defer wg.Done()
		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		bToA, _ = io.CopyBuffer(a, &idleConn{Conn: b, idle: idle}, *bp)
		closeWrite(a)
	}()
	wg.Wait()
	return
}

// RelayFileTransfer relays a file stream and closes the opposite side when
// either direction ends. yamux streams do not implement CloseWrite, so this is
// how a visitor cancellation (client -> server EOF) reaches the agent and
// unblocks its pending file read so it can discard the partial temp file.
func RelayFileTransfer(a, b net.Conn, idle time.Duration) (aToB, bToA int64) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		aToB, _ = io.CopyBuffer(b, &idleConn{Conn: a, idle: idle}, *bp)
		_ = b.Close()
	}()
	go func() {
		defer wg.Done()
		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		bToA, _ = io.CopyBuffer(a, &idleConn{Conn: b, idle: idle}, *bp)
		_ = a.Close()
	}()
	wg.Wait()
	return
}

// IdleTimeout selects a sensible idle timeout by protocol/port.
func IdleTimeout(proto string, port uint16) time.Duration {
	switch proto {
	case "http", "HTTP":
		return 5 * time.Minute
	case "ssh", "vnc", "SSH", "VNC":
		return 30 * time.Minute
	default:
		if port == 22 || port == 5900 || port == 3389 {
			return 30 * time.Minute
		}
		return 10 * time.Minute
	}
}
