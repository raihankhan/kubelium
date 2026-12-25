// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubDNS answers TXT queries from a fixed table, standing in for Team Cymru.
//
// A real resolver would make these tests depend on a third-party service and on
// network reachability, which is exactly the kind of coupling that makes a test
// pass in CI and fail in a restricted environment. The table is the contract:
// the query FORMAT is what the parser is being tested against.
type stubDNS struct {
	mu    sync.Mutex
	txt   map[string][]string
	calls []string
}

func (s *stubDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	s.mu.Lock()
	s.calls = append(s.calls, name)
	got, ok := s.txt[strings.ToLower(name)]
	s.mu.Unlock()
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return got, nil
}

func (s *stubDNS) queries() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.calls))
	copy(out, s.calls)
	return out
}

// newNetworkResolverForTest builds a resolver with an injected TXT lookup.
//
// The seam exists so no test depends on Team Cymru being reachable: a test that
// queries a third-party service passes in CI and fails in a restricted
// environment, which is the worst kind of flaky.
func newNetworkResolverForTest(opts NetworkOptions, txt func(context.Context, string) ([]string, error), srv *httptest.Server) *NetworkResolver {
	if opts.Logger.GetLevel() == zerolog.Disabled {
		opts.Logger = zerolog.Nop()
	}
	if opts.Workers <= 0 {
		opts.Workers = 1
	}
	if opts.CacheSize <= 0 {
		opts.CacheSize = networkCacheSize
	}

	client := opts.HTTPClient
	if client == nil && srv != nil {
		client = srv.Client()
	}
	if client == nil {
		client = &http.Client{Timeout: networkLookupTimeout}
	}

	n := &NetworkResolver{
		txtLookup:     txt,
		http:          client,
		log:           opts.Logger,
		cityEnabled:   opts.City,
		ipapiEndpoint: ipAPIEndpointFor(opts.IPAPIEndpoint),
		cache:         make(map[netip.Addr]GeoInfo, 1024),
		inflight:      make(map[netip.Addr]struct{}, 256),
		queue:         make(chan netip.Addr, networkQueueSize),
		closed:        make(chan struct{}),
	}
	for i := 0; i < opts.Workers; i++ {
		n.wg.Add(1)
		go n.worker()
	}
	return n
}

// resolverFor builds a resolver wired to a stub DNS table and optional HTTP
// server, with workers started.
func resolverFor(t *testing.T, dns *stubDNS, city bool, srv *httptest.Server) *NetworkResolver {
	t.Helper()

	opts := NetworkOptions{Logger: zerolog.Nop(), City: city, Workers: 1}
	// Point the city endpoint at the stub whenever one is supplied.
	//
	// Leaving it empty made these tests reach the real ip-api.com, which makes
	// them depend on a third party AND on the rate limit being observed at that
	// instant — and a test that silently tests nothing when the address happens
	// to resolve is worse than no test.
	if srv != nil {
		opts.IPAPIEndpoint = srv.URL + "/json/%s?fields=status,message,country,countryCode,region,city"
	}

	n := newNetworkResolverForTest(opts, dns.LookupTXT, srv)
	t.Cleanup(func() { _ = n.Close() })
	return n
}

// resolveSync enqueues an address and waits for a worker to resolve it.
//
// Lookup is deliberately asynchronous, so a test that wants a result has to
// wait for one. The wait is bounded and fails the test rather than hanging.
func resolveSync(t *testing.T, n *NetworkResolver, addr netip.Addr) GeoInfo {
	t.Helper()

	n.Lookup(addr)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if got := n.Lookup(addr); !got.IsZero() {
			return got
		}
		// A cached MISS is also a terminal state, so check the cache directly
		// rather than only the zero-value signal.
		n.mu.RLock()
		_, done := n.cache[addr.Unmap()]
		n.mu.RUnlock()
		if done {
			return n.Lookup(addr)
		}
		time.Sleep(5 * time.Millisecond)
	}

	t.Fatalf("address %s was never resolved", addr)
	return GeoInfo{}
}

// TestCymruQueryFormatIsReversedOctets pins the IPv4 query shape.
//
// The zone is a reversed-octet form, the same convention as a PTR record.
// Getting it wrong yields NXDOMAIN, which is indistinguishable from "Cymru has
// no record for this address" — so a format bug reads as missing data rather
// than as a bug.
func TestCymruQueryFormatIsReversedOctets(t *testing.T) {
	q, ok := cymruOriginQuery(netip.MustParseAddr("1.2.3.4"))
	require.True(t, ok)
	assert.Equal(t, "4.3.2.1.origin.asn.cymru.com", q)
}

// TestCymruQueryFormatIsReversedNibbles pins the IPv6 query shape.
//
// 32 nibbles, fully expanded and reversed. A compressed form is NOT accepted by
// the zone, so an implementation that passed the address through as text would
// silently resolve nothing for every IPv6 peer.
func TestCymruQueryFormatIsReversedNibbles(t *testing.T) {
	q, ok := cymruOriginQuery(netip.MustParseAddr("2606:4700:4700::1111"))
	require.True(t, ok)

	// The expected string is BUILT rather than written by hand.
	//
	// A hand-written expectation of a reversed-nibble form is easy to get wrong
	// in the same way the implementation could: an earlier version of this test
	// asserted "4.7.0.0.4.7.0.6.2.6" for the tail, which is the address in
	// FORWARD nibble order. The implementation was right and the expectation was
	// wrong, which is exactly the failure mode this test exists to catch — so
	// the test derives its expectation from the address instead of restating a
	// transformation it would otherwise duplicate.
	var want []string
	b := netip.MustParseAddr("2606:4700:4700::1111").As16()
	const hex = "0123456789abcdef"
	for i := 15; i >= 0; i-- {
		want = append(want, string(hex[b[i]&0xf]), string(hex[b[i]>>4]))
	}
	assert.Equal(t, strings.Join(want, ".")+"."+cymruOrigin6, q)

	assert.Len(t, strings.Split(strings.TrimSuffix(q, "."+cymruOrigin6), "."), 32,
		"the IPv6 form must be exactly 32 nibbles, fully expanded")
}

// TestCymruQueryFormatMatchesPTRConvention is the independent check.
//
// The reversed-nibble form is the same convention as an IPv6 PTR record, which
// is defined by the RFC rather than by this code. Comparing against
// net.LookupAddr's reverse form would be ideal but needs a live resolver, so
// this asserts the structural property instead: the reversed nibbles, read back
// in order, reconstruct the original address.
func TestCymruQueryFormatMatchesPTRConvention(t *testing.T) {
	addr := netip.MustParseAddr("2606:4700:4403::ac40:904e")
	q, ok := cymruOriginQuery(addr)
	require.True(t, ok)

	labels := strings.Split(strings.TrimSuffix(q, "."+cymruOrigin6), ".")
	require.Len(t, labels, 32)

	// Reverse back into address order.
	//
	// Each label is ONE nibble. labels[k] is nibble position (31-k) of the
	// address, where nibble position 2i is the high nibble of byte i and 2i+1
	// the low nibble. An earlier version indexed l[1] as though a label were a
	// whole byte, which panics — a useful reminder that this form is
	// nibble-per-label, not byte-per-label.
	var b [16]byte
	for k, l := range labels {
		require.Len(t, l, 1, "each label must be exactly one nibble")
		v := strings.IndexByte(hexDigits, l[0])
		require.GreaterOrEqual(t, v, 0, "label %d (%q) is not hex", k, l)

		nibblePos := 31 - k
		byteIdx := nibblePos / 2
		if nibblePos%2 == 0 {
			b[byteIdx] |= byte(v) << 4 // high nibble
		} else {
			b[byteIdx] |= byte(v) // low nibble
		}
	}
	assert.Equal(t, addr, netip.AddrFrom16(b),
		"the query must be the address in reversed nibble order, reconstructible back to itself")
}

const hexDigits = "0123456789abcdef"

// TestCymruParsesOriginAndOrg is the field-index contract.
//
// The origin reply is "ASN | prefix | country | registry | date" and the org
// reply is "ASN | country | registry | date | ORG". Reading the wrong index
// names a registry as an organisation — a plausible-looking wrong answer that no
// type check would catch.
func TestCymruParsesOriginAndOrg(t *testing.T) {
	dns := &stubDNS{txt: map[string][]string{
		"4.3.2.1.origin.asn.cymru.com": {"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"},
		"as13335.asn.cymru.com":        {"13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"},
	}}
	n := resolverFor(t, dns, false, nil)

	geo := resolveSync(t, n, netip.MustParseAddr("1.2.3.4"))

	assert.Equal(t, uint(13335), geo.ASN)
	assert.Equal(t, "CLOUDFLARENET - Cloudflare, Inc., US", geo.ASOrg)
	assert.Equal(t, "AU", geo.Country, "the country comes from the origin reply's third field")
}

// TestCymruNoRecordIsNotAnError covers the normal NXDOMAIN case.
//
// An address with no record is a correct answer, and the resolver must not
// retry it forever: re-querying on every record would stop the queue draining.
func TestCymruNoRecordIsNotAnError(t *testing.T) {
	dns := &stubDNS{txt: map[string][]string{}}
	n := resolverFor(t, dns, false, nil)

	geo := resolveSync(t, n, netip.MustParseAddr("203.0.113.1"))
	assert.True(t, geo.IsZero(), "no record means not enriched, not an error")
}

// TestOrgLookupIsKeyedOnASNNotAddress is the property that makes the second
// query affordable.
//
// A cluster talking to many addresses in one network resolves the organisation
// once per address here — but the answer is cached per address, so the cost is
// bounded. The test pins that the org query uses the ASN, not the address.
func TestOrgLookupIsKeyedOnASNNotAddress(t *testing.T) {
	dns := &stubDNS{txt: map[string][]string{
		"4.3.2.1.origin.asn.cymru.com": {"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"},
		"as13335.asn.cymru.com":        {"13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"},
	}}
	n := resolverFor(t, dns, false, nil)
	resolveSync(t, n, netip.MustParseAddr("1.2.3.4"))

	queries := dns.queries()
	require.Len(t, queries, 2, "origin then org")
	// Uppercase AS<n>: the zone is case-insensitive to a resolver, but the
	// stub table is keyed on what was actually sent, and Cymru's documented
	// form is uppercase. Asserting lowercase would pin a spelling rather than
	// the property — that the org lookup is keyed on the ASN.
	assert.Equal(t, "AS13335."+cymruASN, queries[1],
		"the org query must be keyed on the ASN, not the address")
}

// TestLookupNeverBlocks is the load-bearing property.
//
// Lookup runs on the ingest hot path at roughly 5,900 records a second per
// node. If it blocked on DNS, one unreachable resolver would stall record
// acceptance and turn an enrichment outage into a data-loss outage. An
// unresolved address must return immediately and appear later.
func TestNetworkLookupNeverBlocks(t *testing.T) {
	// A resolver that blocks far longer than any test should tolerate.
	slow := func(ctx context.Context, name string) ([]string, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Second):
			return nil, nil
		}
	}
	n := newNetworkResolverForTest(NetworkOptions{Logger: zerolog.Nop(), Workers: 1}, slow, nil)
	t.Cleanup(func() { _ = n.Close() })

	start := time.Now()
	geo := n.Lookup(netip.MustParseAddr("1.2.3.4"))
	elapsed := time.Since(start)

	assert.True(t, geo.IsZero(), "an unresolved address returns the zero value")
	assert.Less(t, elapsed, 100*time.Millisecond,
		"Lookup must not wait on the network; it runs on the ingest hot path")
}

// TestQueueOverflowDropsRatherThanBlocking is the other half of that property.
//
// A workload scanning the internet would enqueue an address per target. A full
// queue must degrade enrichment, never apply backpressure to the kernel, and
// the drop must be counted so an operator can tell "no new peers" from
// "enrichment is falling behind".
func TestQueueOverflowDropsRatherThanBlocking(t *testing.T) {
	block := func(ctx context.Context, name string) ([]string, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Second):
			return nil, nil
		}
	}
	n := newNetworkResolverForTest(NetworkOptions{Logger: zerolog.Nop(), Workers: 1}, block, nil)
	t.Cleanup(func() { _ = n.Close() })

	// Far more addresses than the queue can hold.
	for i := 0; i < networkQueueSize*3; i++ {
		addr := netip.AddrFrom4([4]byte{203, 0, 113, byte(i % 256)})
		// Distinct addresses, so the inflight guard does not collapse them.
		addr = netip.AddrFrom4([4]byte{byte(200 + i/256), 0, 113, byte(i % 256)})
		n.Lookup(addr)
	}

	assert.Greater(t, n.Dropped(), uint64(0),
		"an overflowing queue must count its drops, not block or grow")
}

// TestIPAPIParsesCityAndRegion covers the HTTP source.
func TestIPAPIParsesCityAndRegion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","country":"Australia","countryCode":"AU","region":"QLD","city":"South Brisbane"}`))
	}))
	t.Cleanup(srv.Close)

	dns := &stubDNS{txt: map[string][]string{}}
	n := resolverFor(t, dns, true, srv)

	geo := resolveSync(t, n, netip.MustParseAddr("1.2.3.4"))
	assert.Equal(t, "South Brisbane", geo.City)
	assert.Equal(t, "QLD", geo.Region)
	assert.Equal(t, "AU", geo.Country)
}

// TestIPAPIRateLimitIsNotRetried pins the budget behaviour.
//
// ip-api allows 45 requests a minute without a key. Retrying a rate-limited
// address would spend the budget on the same peer while the queue backs up
// behind it, so the address is cached as a miss instead.
func TestIPAPIRateLimitIsNotRetried(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)

	dns := &stubDNS{txt: map[string][]string{}}
	n := resolverFor(t, dns, true, srv)

	resolveSync(t, n, netip.MustParseAddr("1.2.3.4"))
	assert.Equal(t, 1, hits, "a rate-limited lookup must not retry")
}

// TestCityFetchedEvenWhenDNSSuppliesCountry is the regression that matters most
// here.
//
// The city lookup was originally gated on the DNS source having no country. That
// made it unreachable in practice: Cymru's origin zone ALWAYS returns a country,
// so the condition was never true and city was never fetched even with cityHttp
// enabled — for every address, silently, looking exactly like "ip-api has no
// city for this peer".
func TestCityFetchedEvenWhenDNSSuppliesCountry(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(`{"status":"success","country":"Australia","countryCode":"AU","region":"QLD","city":"South Brisbane"}`))
	}))
	t.Cleanup(srv.Close)

	dns := &stubDNS{txt: map[string][]string{
		"4.3.2.1.origin.asn.cymru.com": {"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"},
		"as13335.asn.cymru.com":        {"13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"},
	}}
	n := resolverFor(t, dns, true, srv)

	geo := resolveSync(t, n, netip.MustParseAddr("1.2.3.4"))

	assert.Equal(t, 1, hits, "city must be fetched; a known country is not a known city")
	assert.Equal(t, "South Brisbane", geo.City)
	assert.Equal(t, "QLD", geo.Region)
	// The DNS source's country wins: it is a registry allocation, which is the
	// more stable answer.
	assert.Equal(t, "AU", geo.Country)
	assert.Equal(t, "CLOUDFLARENET - Cloudflare, Inc., US", geo.ASOrg)
}

// TestCitySkippedWhenAlreadyKnown protects the ip-api budget.
//
// A cached address with a city must not be re-fetched: the budget is 45 a
// minute, and re-fetching would spend it on peers already enriched.
func TestCitySkippedWhenAlreadyKnown(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(`{"status":"success","country":"Australia","countryCode":"AU","city":"South Brisbane"}`))
	}))
	t.Cleanup(srv.Close)

	dns := &stubDNS{txt: map[string][]string{
		"4.3.2.1.origin.asn.cymru.com": {"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"},
		"as13335.asn.cymru.com":        {"13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"},
	}}
	n := resolverFor(t, dns, true, srv)

	addr := netip.MustParseAddr("1.2.3.4")
	resolveSync(t, n, addr)
	first := hits

	// Repeated lookups must be served from cache.
	for i := 0; i < 20; i++ {
		n.Lookup(addr)
	}
	assert.Equal(t, first, hits, "a cached address must not spend the ip-api budget again")
}

// TestCitySuppliesCountryWhenDNSCannot covers the gap-filling direction.
//
// An address Cymru has no record for still gets a country from ip-api, which is
// the only source left.
func TestCitySuppliesCountryWhenDNSCannot(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"success","country":"Australia","countryCode":"AU","region":"QLD","city":"South Brisbane"}`))
	}))
	t.Cleanup(srv.Close)

	dns := &stubDNS{txt: map[string][]string{}} // no records at all
	n := resolverFor(t, dns, true, srv)

	geo := resolveSync(t, n, netip.MustParseAddr("1.2.3.4"))
	assert.Equal(t, "AU", geo.Country, "ip-api fills the country when DNS cannot")
	assert.Equal(t, "Australia", geo.CountryName)
	assert.Equal(t, "South Brisbane", geo.City)
}

// TestASNOnlyDeploymentNeedsNoHTTP verifies the City=false path issues no HTTP.
//
// An ASN-only deployment should need no HTTP egress at all, which matters
// because the sensor's NetworkPolicy is deliberately narrow.
func TestASNOnlyDeploymentNeedsNoHTTP(t *testing.T) {
	dns := &stubDNS{txt: map[string][]string{
		"4.3.2.1.origin.asn.cymru.com": {"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"},
	}}
	n := resolverFor(t, dns, false, nil)

	geo := resolveSync(t, n, netip.MustParseAddr("1.2.3.4"))
	assert.Equal(t, uint(13335), geo.ASN)
	assert.Empty(t, geo.City, "an ASN-only deployment resolves no city")
}

// TestNonIPHostIsZero keeps the DNS-name rule the MMDB path enforces.
//
// A DNS name's identity is the name. Attributing one resolved address's
// properties to it would be wrong, and the address can differ per flow.
func TestNetworkNonIPHostIsZero(t *testing.T) {
	dns := &stubDNS{txt: map[string][]string{}}
	n := resolverFor(t, dns, true, nil)

	assert.True(t, n.LookupString("api.stripe.com").IsZero())
	assert.Empty(t, dns.queries(), "a hostname must not be looked up at all")
}

// TestCacheServesRepeatLookupsWithoutQuerying is what keeps the hot path cheap.
//
// The same peer appears on thousands of records; only the first may reach the
// network.
func TestNetworkCacheServesRepeatLookupsWithoutQuerying(t *testing.T) {
	dns := &stubDNS{txt: map[string][]string{
		"4.3.2.1.origin.asn.cymru.com": {"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"},
		"as13335.asn.cymru.com":        {"13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"},
	}}
	n := resolverFor(t, dns, false, nil)

	addr := netip.MustParseAddr("1.2.3.4")
	resolveSync(t, n, addr)
	before := len(dns.queries())

	for i := 0; i < 100; i++ {
		got := n.Lookup(addr)
		assert.Equal(t, uint(13335), got.ASN)
	}
	assert.Equal(t, before, len(dns.queries()),
		"a cached address must not be re-queried")
}

// TestIPv4MappedSharesCacheEntry stops a dual-stack sensor from resolving one
// peer twice and rendering it as two nodes with identical enrichment.
func TestNetworkIPv4MappedSharesCacheEntry(t *testing.T) {
	dns := &stubDNS{txt: map[string][]string{
		"4.3.2.1.origin.asn.cymru.com": {"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"},
	}}
	n := resolverFor(t, dns, false, nil)

	resolveSync(t, n, netip.MustParseAddr("1.2.3.4"))
	before := len(dns.queries())

	n.Lookup(netip.MustParseAddr("::ffff:1.2.3.4"))
	assert.Equal(t, before, len(dns.queries()),
		"an IPv4-mapped address must hit the same cache entry")
}

// TestCloseWaitsForWorkers prevents a late lookup writing to a cache the caller
// believes is dead.
func TestCloseWaitsForWorkers(t *testing.T) {
	dns := &stubDNS{txt: map[string][]string{
		"4.3.2.1.origin.asn.cymru.com": {"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"},
	}}
	n := newNetworkResolverForTest(NetworkOptions{Logger: zerolog.Nop(), Workers: 2}, dns.LookupTXT, nil)

	n.Lookup(netip.MustParseAddr("1.2.3.4"))
	require.NoError(t, n.Close())

	// Calling Close twice must not panic on an already-closed channel.
	require.NoError(t, n.Close())
}
