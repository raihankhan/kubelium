// SPDX-License-Identifier: Apache-2.0

// Command sink is a TCP/UDP responder for sensor benchmarks.
//
// A single-accept tool like nc exits after one connection, which makes a
// connection-churn benchmark measure the sink's restart latency rather than the
// sensor. This accepts concurrently and keeps accepting for its whole lifetime.
package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	var (
		tcpAddr  = flag.String("tcp", "127.0.0.1:19999", "TCP listen address (empty disables)")
		tcp6Addr = flag.String("tcp6", "", "IPv6 TCP listen address (empty disables)")
		udpAddr  = flag.String("udp", "127.0.0.1:5353", "UDP listen address (empty disables)")
	)
	flag.Parse()

	var wg sync.WaitGroup
	var accepted, udpPkts atomic.Uint64

	startTCP := func(network, addr string) {
		if addr == "" {
			return
		}

		ln, err := net.Listen(network, addr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen %s %s: %v\n", network, addr, err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "sink listening %s on %s\n", network, addr)

		for {
			c, err := ln.Accept()
			if err != nil {
				fmt.Fprintf(os.Stderr, "accept: %v\n", err)
				return
			}
			accepted.Add(1)

			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()

				// Drain so the client's write completes, then close promptly.
				// A slow close would hold the socket in a non-closed state and
				// distort the lifecycle the sensor observes.
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}

	if *tcpAddr != "" {
		wg.Add(1)
		go func() { defer wg.Done(); startTCP("tcp", *tcpAddr) }()
	}
	if *tcp6Addr != "" {
		wg.Add(1)
		go func() { defer wg.Done(); startTCP("tcp6", *tcp6Addr) }()
	}

	if *udpAddr != "" {
		pc, err := net.ListenPacket("udp", *udpAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen udp %s: %v\n", *udpAddr, err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "sink listening udp on %s\n", *udpAddr)

		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 65535)
			for {
				n, addr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				udpPkts.Add(1)

				// A DNS response is not required: the benchmark measures the
				// sensor's parse of the QUERY, and replying with garbage would
				// add noise. Echoing a minimal response keeps the client from
				// retransmitting.
				if n > 12 {
					resp := make([]byte, n)
					copy(resp, buf[:n])
					resp[2] |= 0x80 // QR = response
					resp[3] = 0     // NOERROR
					_, _ = pc.WriteTo(resp, addr)
				}
			}
		}()
	}

	// Periodic progress, so a long run is observable. A ticker is required: the
	// previous form received from a channel nothing ever sent to, which is a
	// busy loop that would burn a core and pollute the benchmark.
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for range t.C {
			fmt.Fprintf(os.Stderr, "sink accepted=%d udp=%d\n", accepted.Load(), udpPkts.Load())
		}
	}()

	wg.Wait()
}
