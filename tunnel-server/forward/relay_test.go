package forward

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestRelayBidirectional(t *testing.T) {
	lnA, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnA.Close()
	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnB.Close()

	b, err := net.Dial("tcp", lnB.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	a, err := net.Dial("tcp", lnA.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	go func() {
		c, err := lnA.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		d, err := lnB.Accept()
		if err != nil {
			return
		}
		defer d.Close()
		Relay(c, d, 2*time.Second)
	}()

	want := []byte("hello through tunnel")
	if _, err := a.Write(want); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(b, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	// Half-close a -> b; the reverse direction should still work.
	if err := a.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	want2 := []byte("reply")
	if _, err := b.Write(want2); err != nil {
		t.Fatal(err)
	}
	got2 := make([]byte, len(want2))
	if _, err := io.ReadFull(a, got2); err != nil {
		t.Fatal(err)
	}
	if string(got2) != string(want2) {
		t.Fatalf("reverse got %q, want %q", got2, want2)
	}
}
