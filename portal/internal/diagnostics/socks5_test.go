package diagnostics

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestDialSOCKS5H(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	gotHost := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		// Read greeting
		greet := make([]byte, 3)
		if _, err := io.ReadFull(conn, greet); err != nil {
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00})

		// Read CONNECT ATYP=0x03
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		hostBuf := make([]byte, hdr[4])
		if _, err := io.ReadFull(conn, hostBuf); err != nil {
			return
		}
		portBuf := make([]byte, 2)
		if _, err := io.ReadFull(conn, portBuf); err != nil {
			return
		}
		gotHost <- string(hostBuf)

		// Reply success with 0.0.0.0:0
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_, _ = conn.Write([]byte("OK"))
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := DialSOCKS5H(ctx, ln.Addr().String(), "api.ipify.org:443")
	if err != nil {
		t.Fatalf("DialSOCKS5H failed: %v", err)
	}
	defer conn.Close()

	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || string(resp) != "OK" {
		t.Fatalf("unexpected tunnel data: %q err=%v", string(resp), err)
	}
	if h := <-gotHost; h != "api.ipify.org" {
		t.Fatalf("expected remote hostname api.ipify.org, got %q", h)
	}
}
