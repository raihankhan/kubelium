// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"fmt"
	"net/netip"
	"sync"

	geoip2 "github.com/oschwald/geoip2-golang/v2"
	"github.com/rs/zerolog"
)

// GeoInfo is what is known about an external peer, from whichever backend
// answered — the offline MaxMind database or the network resolver in
// geoip_net.go.
//
// Every field is optional. A backend that does not carry a record for an
// address, or a deployment with neither backend configured, yields the zero
// value — which the graph renders as "not enriched" rather than as a location
// that happens to be empty. The distinction matters: an operator must be able
// to tell "this address is unknown to us" from "we resolved it and its country
// field is blank".
type GeoInfo struct {
	// ASN is the autonomous system number, 0 when absent.
	ASN uint `json:"asn,omitempty"`
	// ASOrg is the registered organisation for the ASN.
	ASOrg string `json:"asOrg,omitempty"`

	// Country is the ISO 3166-1 alpha-2 code ("US").
	Country string `json:"country,omitempty"`
	// CountryName is the English country name.
	CountryName string `json:"countryName,omitempty"`
	// City is the English city name. Absent from the Country and ASN databases.
	City string `json:"city,omitempty"`
	// Region is the first subdivision (state/province), English name.
	Region string `json:"region,omitempty"`

	// Latitude and Longitude are approximate and deliberately NOT exposed to the
	// graph: MaxMind's own documentation warns they must not be used to identify
	// a particular address or household, and a security surface that renders a
	// map pin invites exactly that use. Country and city carry the same
	// investigative value without the precision.
	//
	// They are retained on the struct so a future consumer that genuinely needs
	// them does not have to re-plumb the reader, and so the test can assert the
	// lookup actually reached the record.
	Latitude  *float64 `json:"-"`
	Longitude *float64 `json:"-"`
}

// IsZero reports whether nothing was resolved.
//
// Used by the caller to decide whether to attach an enrichment at all: an empty
// GeoInfo on a node is worse than no GeoInfo, because the UI would render an
// empty country rather than an honest absence.
func (g GeoInfo) IsZero() bool {
	return g.ASN == 0 && g.ASOrg == "" && g.Country == "" &&
		g.CountryName == "" && g.City == "" && g.Region == ""
}

// Enricher resolves external addresses against offline MaxMind databases.
//
// Two databases are supported and either may be absent:
//
//	City — country, city, region (GeoLite2-City.mmdb / GeoIP2-City.mmdb)
//	ASN  — autonomous system number and organisation (GeoLite2-ASN.mmdb)
//
// They are separate files because MaxMind sells them separately, and a
// deployment should be able to start with ASN only — which is the field that
// actually answers "is this a known cloud provider or unfamiliar
// infrastructure" — without also needing the larger City database.
//
// THE DATABASE IS NEVER BAKED INTO AN IMAGE. GeoLite2 is licensed CC BY-SA 4.0,
// which permits redistribution with attribution but imposes ShareAlike on the
// licensed data. Embedding the file in a container image would arguably make
// that image a derivative work under ShareAlike, which conflicts with this
// project's Apache-2.0 licensing. Mounting the file avoids the question
// entirely and costs nothing operationally: the database is refreshed on its
// own schedule by whoever downloads it, not by a sensor release.
//
// Lookups are served from memory-mapped files, so a lookup is a tree walk with
// no allocation and no network. The cache below exists only to avoid repeating
// the walk for the same address on every topology snapshot.
type Enricher struct {
	city *geoip2.Reader
	asn  *geoip2.Reader

	// net is the network backend, consulted when the databases cannot answer.
	//
	// It is a fallback rather than a replacement: a mounted database is
	// authoritative and offline, and when it has a record that record wins. The
	// network path exists for the deployment that has no database at all, which
	// is the default — MaxMind requires an account to download GeoLite2, so
	// "no enrichment" was the only alternative.
	//
	// It is nil when network enrichment is disabled.
	net *NetworkResolver

	log zerolog.Logger

	mu    sync.RWMutex
	cache map[netip.Addr]GeoInfo
	// maxCache bounds the map. External peers are a long-tailed set, and an
	// unbounded map would grow with every scan of the internet a workload
	// happens to perform.
	maxCache int
}

// EnricherOptions configures an Enricher. Both paths may be empty.
type EnricherOptions struct {
	// CityDB is a path to a GeoLite2/GeoIP2 City database.
	CityDB string
	// ASNDB is a path to a GeoLite2/GeoIP2 ASN database.
	ASNDB string

	Logger zerolog.Logger
	// MaxCache bounds the resolved-address cache. Zero means the default.
	MaxCache int

	// Network enables the DNS/HTTP backend as a fallback. Zero value means
	// disabled, so the offline behaviour is unchanged unless asked for.
	Network *NetworkOptions
}

// defaultGeoCacheSize bounds the enrichment cache.
//
// Sized for a busy cluster rather than for the internet: a node with a few
// hundred distinct external peers over a window fits comfortably, and the
// long tail beyond that is evicted wholesale rather than tracked with an LRU —
// which would cost a linked list and a lock on every lookup for a set this
// small.
const defaultGeoCacheSize = 8192

// NewEnricher opens the configured databases.
//
// It returns (nil, nil) when no database is configured, which callers must
// treat as "enrichment disabled" rather than an error: enrichment is an
// optional capability and the sensor is fully functional without it.
//
// A configured path that fails to open IS an error. Silently continuing with no
// enrichment would make a typo in a path look like "MaxMind has no data for any
// of these addresses", which is indistinguishable from a working deployment
// with an empty database.
func NewEnricher(opts EnricherOptions) (*Enricher, error) {
	if opts.CityDB == "" && opts.ASNDB == "" && opts.Network == nil {
		return nil, nil
	}

	log := opts.Logger
	if log.GetLevel() == zerolog.Disabled {
		log = zerolog.Nop()
	}

	e := &Enricher{
		log:      log,
		cache:    make(map[netip.Addr]GeoInfo, 1024),
		maxCache: opts.MaxCache,
	}
	if e.maxCache <= 0 {
		e.maxCache = defaultGeoCacheSize
	}

	if opts.CityDB != "" {
		r, err := geoip2.Open(opts.CityDB)
		if err != nil {
			return nil, fmt.Errorf("open city database %q: %w", opts.CityDB, err)
		}
		e.city = r
		log.Info().
			Str("path", opts.CityDB).
			Str("type", r.Metadata().DatabaseType).
			Msg("geoip city database opened")
	}

	if opts.Network != nil {
		// Built before the ASN reader so a failure below closes it too.
		e.net = NewNetworkResolver(*opts.Network)
	}

	if opts.ASNDB != "" {
		r, err := geoip2.Open(opts.ASNDB)
		if err != nil {
			// Close the city reader already opened, so a failed constructor does
			// not leak a mapped file. The network resolver is closed for the same
			// reason: its workers would otherwise outlive a constructor that
			// returned an error.
			if e.city != nil {
				_ = e.city.Close()
			}
			if e.net != nil {
				_ = e.net.Close()
			}
			return nil, fmt.Errorf("open asn database %q: %w", opts.ASNDB, err)
		}
		e.asn = r
		log.Info().
			Str("path", opts.ASNDB).
			Str("type", r.Metadata().DatabaseType).
			Msg("geoip asn database opened")
	}

	return e, nil
}

// Enabled reports whether enrichment can resolve anything.
//
// True when a database is open OR the network backend is configured. An
// ASN-only network deployment is a working configuration, not a disabled one.
func (e *Enricher) Enabled() bool {
	return e != nil && (e.city != nil || e.asn != nil || e.net != nil)
}

// Close releases the mapped database files.
func (e *Enricher) Close() error {
	if e == nil {
		return nil
	}
	var firstErr error
	if e.city != nil {
		if err := e.city.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if e.asn != nil {
		if err := e.asn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if e.net != nil {
		if err := e.net.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Lookup resolves an address.
//
// Returns the zero GeoInfo when enrichment is disabled, the address is not an IP
// (a DNS name reaches the graph as an external node too, and there is nothing to
// look up), or the databases have no record.
//
// A missing record is NOT an error and must not be logged as one: MaxMind
// genuinely has no data for parts of the address space, and a warning per miss
// would flood the log with correct behaviour. The zero value is what the graph
// renders as "not enriched".
func (e *Enricher) Lookup(addr netip.Addr) GeoInfo {
	if !e.Enabled() || !addr.IsValid() {
		return GeoInfo{}
	}

	// Normalise so an IPv4-mapped IPv6 address shares a cache entry with the
	// plain IPv4 form. A dual-stack sensor can report either spelling for the
	// same peer, and two entries for one address would also render as two nodes
	// with identical enrichment.
	addr = addr.Unmap()

	e.mu.RLock()
	if got, ok := e.cache[addr]; ok {
		e.mu.RUnlock()
		return got
	}
	e.mu.RUnlock()

	var out GeoInfo

	if e.asn != nil {
		if rec, err := e.asn.ASN(addr); err == nil && rec != nil {
			out.ASN = rec.AutonomousSystemNumber
			out.ASOrg = rec.AutonomousSystemOrganization
		}
	}

	if e.city != nil {
		if rec, err := e.city.City(addr); err == nil && rec != nil {
			out.Country = rec.Country.ISOCode
			out.CountryName = rec.Country.Names.English
			out.City = rec.City.Names.English
			if len(rec.Subdivisions) > 0 {
				// Ordered largest to smallest; the first is the state/province,
				// which is the granularity an operator can act on.
				out.Region = rec.Subdivisions[0].Names.English
			}
			out.Latitude = rec.Location.Latitude
			out.Longitude = rec.Location.Longitude
		}
	}

	// The network backend fills only what the databases did not.
	//
	// A database record wins where it exists: it is authoritative and offline,
	// and overriding it with a third-party answer would make the same address
	// resolve differently depending on which backend happened to answer first.
	// The network path's job is the deployment with no database, and the
	// address the database has never heard of.
	//
	// The lookup never blocks: it returns whatever is cached and enqueues on a
	// miss, so a result appears on a later snapshot rather than stalling record
	// acceptance.
	//
	// pendingNetwork records whether the network backend still owes an answer
	// for this address, which decides whether THIS result may be cached below.
	pendingNetwork := false
	if e.net != nil && (out.ASN == 0 || out.Country == "" || out.City == "") {
		if net := e.net.Lookup(addr); !net.IsZero() {
			if out.ASN == 0 {
				out.ASN = net.ASN
				out.ASOrg = net.ASOrg
			}
			if out.Country == "" {
				out.Country = net.Country
				out.CountryName = net.CountryName
			}
			if out.City == "" {
				out.City = net.City
			}
			if out.Region == "" {
				out.Region = net.Region
			}
		} else {
			pendingNetwork = true
		}
	}

	// Caching a result the network backend has not finished answering would pin
	// the incomplete value forever: the outer cache short-circuits every later
	// call, so the worker's answer — which arrives a moment later — could never
	// be read. That is not a slow path, it is a permanent one, and it is
	// invisible: the address simply stays unenriched and looks like "Cymru has
	// no record for this".
	//
	// So a pending lookup is NOT cached. The cost is re-walking the database on
	// each record for the few seconds until the worker lands — a tree walk with
	// no allocation, against a network round trip it is already paying for.
	if pendingNetwork {
		return out
	}

	e.mu.Lock()
	if len(e.cache) >= e.maxCache {
		// Drop wholesale rather than tracking recency: external peers are
		// long-tailed, so the entries evicted are overwhelmingly the ones never
		// seen again, and a per-lookup LRU would cost more than it saves.
		e.cache = make(map[netip.Addr]GeoInfo, 1024)
	}
	e.cache[addr] = out
	e.mu.Unlock()

	return out
}

// LookupString parses a host and resolves it.
//
// A host that is not an IP — a DNS name, or the display-only names the decoder
// uses for unattributable endpoints — yields the zero value.
func (e *Enricher) LookupString(host string) GeoInfo {
	if !e.Enabled() || host == "" {
		return GeoInfo{}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return GeoInfo{}
	}
	return e.Lookup(addr)
}
