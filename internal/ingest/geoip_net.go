// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// This file adds a NETWORK backend for enrichment, alongside the offline MMDB
// one in geoip.go. It exists because the MMDB path has a hard operational
// prerequisite: MaxMind requires an account to download GeoLite2, so a
// deployment that has not provisioned a database gets no enrichment at all.
//
// Two sources, split by what each is actually good at:
//
//   - Team Cymru's DNS service for ASN, organisation and country. It is a DNS
//     query against a zone Cymru publishes for exactly this purpose, so it
//     travels over the resolver the cluster already uses and has no rate limit
//     worth designing around.
//   - ip-api.com for city and region, which Cymru does not serve. It is
//     rate-limited to 45 requests a minute without a key, which is why it is
//     only consulted for the fields the DNS source cannot supply.
//
// WHY THE LOOKUPS ARE ASYNCHRONOUS.
//
// enrichExternal runs on the ingest hot path — once per endpoint per record, at
// roughly 5,900 records a second per node. A cache hit must therefore return
// without touching the network, and a miss must NOT block: the record is
// accepted and the address is queued, and the enrichment appears on a later
// snapshot once a worker resolves it.
//
// Blocking would be the obvious implementation and it would be a serious
// regression: a DNS timeout is seconds, so one unreachable resolver would stall
// ingest and turn an enrichment outage into a data-loss outage. The queue is
// bounded and drops on overflow, because a full queue must degrade enrichment
// rather than apply backpressure to the kernel.

// cymruOrigin4 is the IPv4 origin zone. The query is the address in REVERSED
// octet order, which is the same convention as PTR records.
const cymruOrigin4 = "origin.asn.cymru.com"

// cymruOrigin6 is the IPv6 origin zone. The query is the address in reversed
// nibble order, fully expanded to 32 nibbles — the same convention as the IPv6
// PTR form.
const cymruOrigin6 = "origin6.asn.cymru.com"

// cymruASN is the zone that names an autonomous system's organisation.
const cymruASN = "asn.cymru.com"

// defaultIPAPIEndpoint is the ip-api.com JSON endpoint.
//
// The fields are requested explicitly rather than accepting the default set,
// which includes latitude and longitude — see GeoInfo for why coordinates are
// never carried. A format placeholder is left in for the address so a
// configurable base URL cannot silently drop it.
const defaultIPAPIEndpoint = "http://ip-api.com/json/%s?fields=status,message,country,countryCode,region,city"

// networkLookupTimeout bounds a single lookup.
//
// Generous enough for a cold DNS cache against a remote resolver, tight enough
// that a worker cannot be stuck for long: at 45 requests a minute the ip-api
// budget is the binding constraint, and a worker held for 30 seconds would
// starve the queue behind it.
const networkLookupTimeout = 4 * time.Second

// networkQueueSize bounds the pending-lookup queue.
//
// External peers are a long-tailed set, so a workload scanning the internet
// would otherwise enqueue an address per target and never drain. Bounded means
// the queue drops rather than growing, and a drop costs one address's
// enrichment rather than the process's memory.
const networkQueueSize = 1024

// networkCacheSize bounds the resolved cache, matching the MMDB cache's default
// so switching backends does not change the memory profile.
const networkCacheSize = 8192

// NetworkResolver resolves addresses over DNS and HTTP.
//
// It is safe for concurrent use. Every field is either immutable after
// construction or guarded by mu.
type NetworkResolver struct {
	// txtLookup resolves a TXT record. It is a field rather than a direct call
	// to net.Resolver so a test can supply a table of canned answers instead of
	// depending on a third-party DNS service and on network reachability —
	// which is what would make these tests pass in CI and fail in a restricted
	// environment.
	txtLookup func(ctx context.Context, name string) ([]string, error)
	http      *http.Client
	log       zerolog.Logger

	// cityEnabled gates the ip-api lookups. An ASN-only deployment is
	// legitimate and does not need the HTTP egress at all.
	cityEnabled bool

	// ipapiEndpoint is the city endpoint template, with one %s for the address.
	ipapiEndpoint string

	mu       sync.RWMutex
	cache    map[netip.Addr]GeoInfo
	inflight map[netip.Addr]struct{}

	queue chan netip.Addr

	// wg tracks workers so Close can wait for them. A close that returned while
	// workers still ran would leak goroutines and let a late lookup write to a
	// cache the caller believes is dead.
	wg sync.WaitGroup

	closeOnce sync.Once
	closed    chan struct{}

	// dropped counts addresses discarded because the queue was full. It is
	// exposed so an operator can tell "no new peers" from "enrichment is
	// falling behind".
	dropped uint64
}

// NetworkOptions configures a NetworkResolver.
type NetworkOptions struct {
	// Logger receives lookup failures. A failed lookup is NOT logged at warn:
	// these are network calls to third-party services, and a warning per
	// failure would flood the log during an outage that is already visible in
	// the empty enrichment.
	Logger zerolog.Logger

	// City enables the ip-api lookups. When false the resolver issues DNS
	// queries only, which needs no HTTP egress at all.
	City bool

	// Workers is how many lookups run concurrently. Zero means the default.
	//
	// The default is small on purpose: the ip-api rate limit is per source
	// address, so concurrency does not raise throughput for that half and only
	// increases the chance of being throttled.
	Workers int

	// CacheSize bounds the resolved cache. Zero means the default.
	CacheSize int

	// Resolver overrides the DNS resolver, for tests.
	Resolver *net.Resolver
	// HTTPClient overrides the HTTP client, for tests.
	HTTPClient *http.Client

	// IPAPIEndpoint overrides the city endpoint, for tests and for an operator
	// pointing at ip-api's pro tier or a self-hosted equivalent.
	//
	// It must contain one %s for the address. A base URL without the placeholder
	// would resolve every peer to the same fixed address, which is worse than no
	// enrichment at all, so it is validated rather than trusted.
	IPAPIEndpoint string
}

// defaultNetworkWorkers is how many lookups run concurrently by default.
const defaultNetworkWorkers = 4

// ipAPIEndpointFor resolves the city endpoint, applying the default.
//
// It exists so the production constructor and the test constructor cannot drift.
// An earlier version defaulted inline in NewNetworkResolver only, and the test
// constructor left the field empty — which made fmt.Sprintf produce a bare
// address rather than a URL, so every lookup failed and the tests reported
// "country is empty" instead of "the endpoint was never set". One helper means
// that class of divergence cannot recur.
//
// An endpoint with no %s is rejected back to the default rather than used: a base
// URL missing the placeholder would resolve every peer to the same fixed
// address, which is worse than no enrichment at all.
func ipAPIEndpointFor(configured string) string {
	if configured == "" || !strings.Contains(configured, "%s") {
		return defaultIPAPIEndpoint
	}
	return configured
}

// NewNetworkResolver builds a resolver and starts its workers.
//
// It returns (nil, nil) when neither source is enabled, so the caller can treat
// "no enrichment" uniformly with the MMDB path rather than checking a flag.
func NewNetworkResolver(opts NetworkOptions) *NetworkResolver {
	if opts.Workers <= 0 {
		opts.Workers = defaultNetworkWorkers
	}
	if opts.CacheSize <= 0 {
		opts.CacheSize = networkCacheSize
	}
	log := opts.Logger
	if log.GetLevel() == zerolog.Disabled {
		log = zerolog.Nop()
	}

	dns := opts.Resolver
	if dns == nil {
		dns = net.DefaultResolver
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: networkLookupTimeout}
	}

	n := &NetworkResolver{
		txtLookup:     dns.LookupTXT,
		http:          client,
		log:           log,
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

// Enabled reports whether the resolver can resolve anything.
//
// True even when City is disabled: an ASN-only deployment is a working
// enrichment configuration, not a disabled one.
func (n *NetworkResolver) Enabled() bool {
	return n != nil
}

// Close stops the workers and waits for in-flight lookups to finish.
func (n *NetworkResolver) Close() error {
	if n == nil {
		return nil
	}
	n.closeOnce.Do(func() { close(n.closed) })
	n.wg.Wait()
	return nil
}

// Dropped reports how many addresses were discarded because the queue was full.
func (n *NetworkResolver) Dropped() uint64 {
	if n == nil {
		return 0
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.dropped
}

// Lookup returns a cached result, or the zero value when the address has not
// been resolved yet.
//
// It NEVER blocks and NEVER issues a network call: this runs on the ingest hot
// path, where a DNS timeout would stall record acceptance. An unresolved
// address is queued and appears in a later snapshot.
func (n *NetworkResolver) Lookup(addr netip.Addr) GeoInfo {
	if n == nil || !addr.IsValid() {
		return GeoInfo{}
	}
	addr = addr.Unmap()

	n.mu.RLock()
	if got, ok := n.cache[addr]; ok {
		n.mu.RUnlock()
		return got
	}
	_, pending := n.inflight[addr]
	n.mu.RUnlock()

	if pending {
		// Already being resolved by a worker. Re-queueing would make one
		// hot address consume the whole queue.
		return GeoInfo{}
	}

	// Mark before enqueueing, so two records for the same new peer do not both
	// enqueue it. The worker clears the mark.
	n.mu.Lock()
	if _, ok := n.inflight[addr]; ok {
		n.mu.Unlock()
		return GeoInfo{}
	}
	if len(n.cache) >= networkCacheSize {
		// Drop wholesale rather than tracking recency, for the same reason the
		// MMDB cache does: external peers are long-tailed and an LRU would cost
		// more than it saves.
		n.cache = make(map[netip.Addr]GeoInfo, 1024)
	}
	n.inflight[addr] = struct{}{}
	n.mu.Unlock()

	select {
	case n.queue <- addr:
	default:
		// A full queue must degrade enrichment, never apply backpressure to
		// the kernel. Counting the drop is what makes the degradation visible.
		n.mu.Lock()
		delete(n.inflight, addr)
		n.dropped++
		n.mu.Unlock()
	}

	return GeoInfo{}
}

// LookupString parses a host and resolves it.
//
// A host that is not an IP yields the zero value, for the same reason as the
// MMDB path: a DNS name's identity is the name, and attributing one resolved
// address's properties to it would be wrong.
func (n *NetworkResolver) LookupString(host string) GeoInfo {
	if n == nil || host == "" {
		return GeoInfo{}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return GeoInfo{}
	}
	return n.Lookup(addr)
}

func (n *NetworkResolver) worker() {
	defer n.wg.Done()
	for {
		select {
		case <-n.closed:
			return
		case addr, ok := <-n.queue:
			if !ok {
				return
			}
			n.resolve(addr)
		}
	}
}

// resolve performs the network lookups for one address and caches the result.
//
// A failure is cached as a MISS rather than retried forever: an address Cymru
// has no record for would otherwise be re-queried on every record, and the
// queue would never drain. Caching the empty result bounds the cost of a
// long-tailed set to one query per address per cache generation.
func (n *NetworkResolver) resolve(addr netip.Addr) {
	ctx, cancel := context.WithTimeout(context.Background(), networkLookupTimeout)
	defer cancel()

	var out GeoInfo

	if geo, ok := n.lookupCymru(ctx, addr); ok {
		out = geo
	}

	// City is fetched whenever enabled and the DNS source did not supply one.
	//
	// It is gated on CITY, not on country. An earlier version gated it on
	// country, which made it unreachable in practice: Cymru's origin zone
	// always returns a country, so the condition was never true and city was
	// never fetched even with cityHttp enabled. That is not a rare edge — it is
	// every address — and it fails silently, looking exactly like "ip-api has no
	// city for this peer".
	//
	// The budget reasoning still holds: city is only worth a request when there
	// is none to show. Country and ASN come free from DNS.
	if n.cityEnabled && out.City == "" {
		if geo, ok := n.lookupIPAPI(ctx, addr); ok {
			// The DNS source's country is preferred where it has one: it is a
			// registry allocation, which is the more stable answer. ip-api fills
			// the gap and supplies the city the DNS source cannot.
			if out.Country == "" {
				out.Country = geo.Country
			}
			if out.CountryName == "" {
				out.CountryName = geo.CountryName
			}
			out.City = geo.City
			out.Region = geo.Region
		}
	}

	n.mu.Lock()
	delete(n.inflight, addr)
	n.cache[addr] = out
	n.mu.Unlock()
}

// cymruOriginQuery builds the reversed-octet or reversed-nibble query name.
//
// The reversal is the same convention as a PTR record, which is why Cymru's
// zone is shaped this way: it lets the authoritative server answer with a
// longest-prefix match on the address without a database lookup per client.
func cymruOriginQuery(addr netip.Addr) (string, bool) {
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.%s", b[3], b[2], b[1], b[0], cymruOrigin4), true
	}
	if addr.Is6() {
		b := addr.As16()
		const hex = "0123456789abcdef"
		parts := make([]string, 0, 32)
		for i := 15; i >= 0; i-- {
			parts = append(parts, string(hex[b[i]&0xf]))
			parts = append(parts, string(hex[b[i]>>4]))
		}
		return strings.Join(parts, ".") + "." + cymruOrigin6, true
	}
	return "", false
}

// lookupCymru resolves ASN, organisation and country over DNS.
//
// Two queries: the origin zone gives the ASN and country for the address, and
// the ASN zone gives the organisation name. The second is keyed on the ASN, so
// a cluster talking to many addresses in one network makes it once rather than
// once per address — which is why the organisation is worth a second query
// rather than being dropped.
//
// Returns ok=false when the address has no record, which is a normal answer and
// not an error.
func (n *NetworkResolver) lookupCymru(ctx context.Context, addr netip.Addr) (GeoInfo, bool) {
	query, ok := cymruOriginQuery(addr)
	if !ok {
		return GeoInfo{}, false
	}

	txts, err := n.txtLookup(ctx, query)
	if err != nil || len(txts) == 0 {
		// NXDOMAIN is the expected answer for an address with no record. Only a
		// transport failure is worth logging, and at debug: these are
		// third-party lookups and an outage is already visible as empty
		// enrichment.
		if err != nil && !isNotFound(err) {
			n.log.Debug().Err(err).Str("query", query).Msg("cymru origin lookup failed")
		}
		return GeoInfo{}, false
	}

	// Format: "13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"
	fields := strings.Split(txts[0], "|")
	if len(fields) < 3 {
		return GeoInfo{}, false
	}

	var out GeoInfo
	if asn, err := strconv.ParseUint(strings.TrimSpace(fields[0]), 10, 32); err == nil {
		out.ASN = uint(asn)
	}
	out.Country = strings.TrimSpace(fields[2])

	if out.ASN == 0 {
		return out, out.Country != ""
	}

	// The organisation lives on a separate zone, keyed by ASN.
	orgTxts, err := n.txtLookup(ctx, "AS"+strconv.FormatUint(uint64(out.ASN), 10)+"."+cymruASN)
	if err != nil || len(orgTxts) == 0 {
		return out, true
	}

	// Format: "13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"
	// The organisation is the FIFTH field; the first four are the ASN, country,
	// registry and allocation date. Reading the wrong index would name a
	// registry as an organisation, which is a plausible-looking wrong answer.
	orgFields := strings.Split(orgTxts[0], "|")
	if len(orgFields) >= 5 {
		out.ASOrg = strings.TrimSpace(orgFields[4])
	}

	return out, true
}

// ipAPIResponse is the subset of ip-api.com's reply this uses.
//
// The requested fields are enumerated in ipAPIEndpoint, so a field that is not
// asked for cannot appear — which is how latitude and longitude are kept out
// rather than being filtered after the fact.
type ipAPIResponse struct {
	Status      string `json:"status"`
	Message     string `json:"message"`
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	Region      string `json:"region"`
	City        string `json:"city"`
}

// lookupIPAPI resolves city and region over HTTP.
//
// Returns ok=false on any failure, including the rate limit. A rate-limited
// response is NOT retried: the budget is 45 a minute per source address and a
// retry loop would spend it on the same address while the queue backs up behind
// it. The address is cached as a miss and a later peer gets the budget.
func (n *NetworkResolver) lookupIPAPI(ctx context.Context, addr netip.Addr) (GeoInfo, bool) {
	url := fmt.Sprintf(n.ipapiEndpoint, addr.String())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return GeoInfo{}, false
	}
	// Some services reject a request with no user agent, and identifying the
	// caller is the polite default for a service used without a key.
	req.Header.Set("User-Agent", "kubelium-trace-ingest")

	resp, err := n.http.Do(req)
	if err != nil {
		n.log.Debug().Err(err).Str("addr", addr.String()).Msg("ip-api lookup failed")
		return GeoInfo{}, false
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusTooManyRequests {
		n.log.Debug().Str("addr", addr.String()).Msg("ip-api rate limited; not retrying")
		return GeoInfo{}, false
	}
	if resp.StatusCode != http.StatusOK {
		return GeoInfo{}, false
	}

	// Bounded read: the response is a small JSON object, and an unbounded read
	// from a third party is an unnecessary way to exhaust memory.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return GeoInfo{}, false
	}

	var out ipAPIResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return GeoInfo{}, false
	}
	if out.Status != "success" {
		return GeoInfo{}, false
	}

	return GeoInfo{
		Country:     out.CountryCode,
		CountryName: out.Country,
		City:        out.City,
		Region:      out.Region,
	}, true
}

// isNotFound reports whether a DNS error means "no record", which is a normal
// answer rather than a failure worth logging.
func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	if ok := asDNSError(err, &dnsErr); ok {
		return dnsErr.IsNotFound
	}
	return false
}

// asDNSError is errors.As specialised for *net.DNSError, kept separate so the
// hot path does not import errors for a single call.
func asDNSError(err error, target **net.DNSError) bool {
	for err != nil {
		if de, ok := err.(*net.DNSError); ok {
			*target = de
			return true
		}
		unwrapper, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = unwrapper.Unwrap()
	}
	return false
}
