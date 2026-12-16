// Minimal TLS 1.3 server used as an offline REALITY `dest` by
// tests/xray_interop.py.
//
// Usage: reality_dest <cert.pem> <key.pem> <portfile>
//
// It listens on 127.0.0.1:0, writes the bound "127.0.0.1:port" to <portfile>,
// prints it on stdout, and then completes TLS 1.3 handshakes (echoing whatever
// it reads).
//
// The harness runs it with GODEBUG=tlsmlkem=0 so the server offers X25519 only:
// Xray 26's REALITY server replays the dest's ServerHello and rejects the
// server flight produced by OpenSSL/Python (it negotiates X25519MLKEM768 or
// emits a different encrypted-extensions record shape). The certificate is the
// ECDSA P-256 test fixture (tests/fixtures/localhost.crt); an Ed25519 dest is
// rejected by Xray's REALITY server as well.
//
// Standard library only: build with `go build -o reality_dest main.go` (or let
// tests/xray_interop.py build and run it).
package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: reality_dest <cert.pem> <key.pem> <portfile>")
		os.Exit(2)
	}
	cert, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, "load cert:", err)
		os.Exit(1)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(1)
	}
	addr := ln.Addr().String()
	if err := os.WriteFile(os.Args[3], []byte(addr), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "write portfile:", err)
		os.Exit(1)
	}
	fmt.Println(addr)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			tc, ok := c.(*tls.Conn)
			if !ok {
				return
			}
			if err := tc.Handshake(); err != nil {
				return
			}
			_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, 4096)
			for {
				n, err := tc.Read(buf)
				if n > 0 {
					if _, werr := tc.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}(c)
	}
}
