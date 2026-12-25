// SPDX-License-Identifier: Apache-2.0

// Command loadgen generates controlled network load for sensor benchmarks.
//
// It is deliberately a separate binary from the sensor so that its own CPU cost
// is not attributed to the sensor: the benchmark measures the SENSOR process's
// CPU and RSS, never the generator's.
//
// Rate control uses a token ticker feeding a worker pool, so the achieved rate
// is reported rather than assumed. A generator that silently falls short of its
// target would make a benchmark meaningless.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// mode selects what kind of traffic to generate.
const (
	modeConnect = "connect" // short-lived TCP connections (churn)
	modeHold    = "hold"    // long-lived TCP connections
	modeDNS     = "dns"     // UDP DNS queries
	modeUDP     = "udp"     // UDP datagrams
)

func main() {
	var (
		mode     = flag.String("mode", modeConnect, "connect|hold|dns|udp")
		rate     = flag.Int("rate", 1000, "target operations per second")
		duration = flag.Duration("duration", 30*time.Second, "how long to run")
		target   = flag.String("target", "127.0.0.1:19999", "destination host:port")
		targets  = flag.String("targets", "", "comma-separated destinations (spreads the 4-tuple space)")
		workers  = flag.Int("workers", 64, "concurrent workers")
		v6       = flag.Bool("v6", false, "use IPv6")
	)
	flag.Parse()

	dests := []string{*target}
	if *targets != "" {
		dests = splitComma(*targets)
	}

	fmt.Fprintf(os.Stderr, "loadgen mode=%s rate=%d/s duration=%s dests=%d workers=%d v6=%v\n",
		*mode, *rate, *duration, len(dests), *workers, *v6)

	run(modeOrDefault(*mode), *rate, *duration, dests, *workers, *v6)
}

func modeOrDefault(m string) string {
	switch m {
	case modeConnect, modeHold, modeDNS, modeUDP:
		return m
	default:
		return modeConnect
	}
}

func splitComma(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == ',' {
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// stats accumulates outcomes.
type stats struct {
	ok      atomic.Uint64
	failed  atomic.Uint64
	bytesTx atomic.Uint64
}

func run(mode string, rate int, duration time.Duration, dests []string, workers int, v6 bool) {
	var st stats

	// A token channel fed by a ticker gives rate control without letting a slow
	// worker bunch the operations: if the workers cannot keep up, tokens are
	// dropped and the ACHIEVED rate is reported honestly.
	tokens := make(chan struct{}, rate*2)

	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Producer.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(tokens)

		if rate <= 0 {
			<-stop
			return
		}

		interval := time.Second / time.Duration(rate)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				select {
				case tokens <- struct{}{}:
				default:
					// Workers are saturated. Dropping the token keeps the
					// generator from building an unbounded backlog, and the
					// achieved rate below reflects the shortfall.
				}
			}
		}
	}()

	// Workers.
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(id) + time.Now().UnixNano()))

			for range tokens {
				dest := dests[rng.Intn(len(dests))]
				switch mode {
				case modeConnect:
					doConnect(dest, v6, &st)
				case modeHold:
					doConnect(dest, v6, &st)
				case modeDNS:
					doDNS(dest, &st, rng)
				case modeUDP:
					doUDP(dest, v6, &st)
				}
			}
		}(i)
	}

	start := time.Now()
	time.Sleep(duration)
	close(stop)
	wg.Wait()
	elapsed := time.Since(start)

	ok := st.ok.Load()
	failed := st.failed.Load()
	total := ok + failed

	fmt.Printf("RESULT mode=%s target_rate=%d achieved_rate=%.1f ok=%d failed=%d elapsed=%s bytes=%d\n",
		mode, rate, float64(total)/elapsed.Seconds(), ok, failed, elapsed.Round(time.Millisecond), st.bytesTx.Load())
}

func dial(dest string, v6 bool, timeout time.Duration) (net.Conn, error) {
	network := "tcp"
	if v6 {
		network = "tcp6"
	}
	return net.DialTimeout(network, dest, timeout)
}

// doConnect opens and immediately closes a TCP connection.
func doConnect(dest string, v6 bool, st *stats) {
	c, err := dial(dest, v6, 2*time.Second)
	if err != nil {
		st.failed.Add(1)
		return
	}

	// Write a byte so the connection carries data, which exercises the send
	// path as well as the connect path.
	if _, err := c.Write([]byte("x")); err == nil {
		st.bytesTx.Add(1)
	}
	_ = c.Close()
	st.ok.Add(1)
}

// doDNS sends one UDP DNS query.
func doDNS(dest string, st *stats, rng *rand.Rand) {
	// A well-formed A query for a synthetic name, so the sensor's DNS parser
	// has real work to do.
	q := buildDNSQuery(fmt.Sprintf("bench-%d.example.com", rng.Intn(1000)))

	c, err := net.DialTimeout("udp", dest, 2*time.Second)
	if err != nil {
		st.failed.Add(1)
		return
	}
	defer c.Close()

	_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(q); err != nil {
		st.failed.Add(1)
		return
	}
	st.bytesTx.Add(uint64(len(q)))
	st.ok.Add(1)
}

// doUDP sends one UDP datagram.
func doUDP(dest string, v6 bool, st *stats) {
	network := "udp"
	if v6 {
		network = "udp6"
	}

	c, err := net.DialTimeout(network, dest, 2*time.Second)
	if err != nil {
		st.failed.Add(1)
		return
	}
	defer c.Close()

	payload := make([]byte, 512)
	if _, err := c.Write(payload); err != nil {
		st.failed.Add(1)
		return
	}
	st.bytesTx.Add(uint64(len(payload)))
	st.ok.Add(1)
}

// buildDNSQuery assembles a minimal A query.
func buildDNSQuery(name string) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], uint16(rand.Intn(65536)))
	b[2] = 0x01 // RD
	binary.BigEndian.PutUint16(b[4:6], 1)

	labelStart := 0
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			b = append(b, byte(i-labelStart))
			b = append(b, name[labelStart:i]...)
			labelStart = i + 1
		}
	}
	b = append(b, byte(len(name)-labelStart))
	b = append(b, name[labelStart:]...)
	b = append(b, 0)

	var qt, qc [2]byte
	binary.BigEndian.PutUint16(qt[:], 1) // A
	binary.BigEndian.PutUint16(qc[:], 1) // IN
	b = append(b, qt[:]...)
	b = append(b, qc[:]...)

	return b
}
