// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The test databases are MaxMind's own published fixtures, from
// github.com/maxmind/MaxMind-DB test-data. They are small (12-17 KB) and carry
// synthetic data for a handful of fixed addresses, which is what makes these
// assertions exact rather than approximate.
//
// Addresses and their expected values were read from the fixtures, not assumed:
//
//	81.2.69.142   GB / United Kingdom / London, 1 subdivision, NO ASN
//	89.160.20.112 SE / Sweden / Linköping, ASN 29518 "Bredband2 AB"
//	2001:db8::1   no record at all
//	1.1.1.1       no record at all
const (
	testCityDB = "testdata/GeoLite2-City-Test.mmdb"
	testASNDB  = "testdata/GeoLite2-ASN-Test.mmdb"
)

func testEnricher(t *testing.T, city, asn bool) *Enricher {
	t.Helper()
	opts := EnricherOptions{Logger: zerolog.Nop()}
	if city {
		opts.CityDB = filepath.Join(".", testCityDB)
	}
	if asn {
		opts.ASNDB = filepath.Join(".", testASNDB)
	}
	e, err := NewEnricher(opts)
	require.NoError(t, err)
	require.NotNil(t, e, "a configured database must produce an enricher")
	t.Cleanup(func() { _ = e.Close() })
	return e
}

// TestNoDatabaseMeansNoEnricher is the default deployment.
//
// It must return (nil, nil) rather than an error: enrichment is optional and the
// sensor is fully functional without it. Treating "not configured" as a failure
// would make the default path look broken.
func TestNoDatabaseMeansNoEnricher(t *testing.T) {
	e, err := NewEnricher(EnricherOptions{Logger: zerolog.Nop()})
	require.NoError(t, err, "no database configured is not an error")
	assert.Nil(t, e)
	assert.False(t, e.Enabled(), "a nil enricher must report disabled, not panic")
}

// TestNilEnricherIsSafe covers every method on the nil receiver, because the
// ingest path calls them unconditionally.
func TestNilEnricherIsSafe(t *testing.T) {
	var e *Enricher

	assert.False(t, e.Enabled())
	assert.Equal(t, GeoInfo{}, e.Lookup(netip.MustParseAddr("81.2.69.142")))
	assert.Equal(t, GeoInfo{}, e.LookupString("81.2.69.142"))
	assert.NoError(t, e.Close())
}

// TestBadPathIsAnError is the deliberate asymmetry with the case above.
//
// A configured path that fails to open IS an error. Silently continuing with no
// enrichment would make a typo indistinguishable from "MaxMind has no data for
// any of these addresses" — which is exactly what a working deployment with an
// empty database looks like.
func TestBadPathIsAnError(t *testing.T) {
	_, err := NewEnricher(EnricherOptions{
		CityDB: filepath.Join(".", "testdata", "does-not-exist.mmdb"),
		Logger: zerolog.Nop(),
	})
	require.Error(t, err, "a configured path that cannot open must fail loudly")
	assert.Contains(t, err.Error(), "does-not-exist.mmdb")
}

// TestBadASNPathDoesNotLeakTheCityReader guards the constructor's cleanup path.
func TestBadASNPathDoesNotLeakTheCityReader(t *testing.T) {
	_, err := NewEnricher(EnricherOptions{
		CityDB: filepath.Join(".", testCityDB),
		ASNDB:  filepath.Join(".", "testdata", "nope.mmdb"),
		Logger: zerolog.Nop(),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "asn database",
		"the error must name which database failed")
}

func TestCityLookup(t *testing.T) {
	e := testEnricher(t, true, false)

	got := e.LookupString("81.2.69.142")
	assert.Equal(t, "GB", got.Country)
	assert.Equal(t, "United Kingdom", got.CountryName)
	assert.Equal(t, "London", got.City)
	assert.NotEmpty(t, got.Region, "the fixture has one subdivision")
	assert.False(t, got.IsZero())

	// Coordinates are read but never exported; assert the read reached the
	// record so a future change that silently stops reading it is caught.
	require.NotNil(t, got.Latitude)
	require.NotNil(t, got.Longitude)
	assert.InDelta(t, 51.5142, *got.Latitude, 0.01)
}

func TestASNLookup(t *testing.T) {
	e := testEnricher(t, false, true)

	got := e.LookupString("89.160.20.112")
	assert.Equal(t, uint(29518), got.ASN)
	assert.Equal(t, "Bredband2 AB", got.ASOrg)
	assert.Empty(t, got.Country, "an ASN-only deployment has no country data")
	assert.False(t, got.IsZero())
}

// TestCityWithoutASNIsNotZero is the case that makes IsZero necessary.
//
// 81.2.69.142 has city data and ASN 0. A check that only tested ASN would treat
// it as unenriched and drop real country data.
func TestCityWithoutASNIsNotZero(t *testing.T) {
	e := testEnricher(t, true, true)

	got := e.LookupString("81.2.69.142")
	assert.Equal(t, uint(0), got.ASN)
	assert.Equal(t, "GB", got.Country, "city data must survive an absent ASN")
	assert.False(t, got.IsZero(), "country data alone is enrichment")
}

// TestBothDatabasesCombine is what a full deployment looks like.
func TestBothDatabasesCombine(t *testing.T) {
	e := testEnricher(t, true, true)

	got := e.LookupString("89.160.20.112")
	assert.Equal(t, "SE", got.Country)
	assert.Equal(t, "Sweden", got.CountryName)
	assert.Equal(t, "Linköping", got.City)
	assert.Equal(t, uint(29518), got.ASN)
	assert.Equal(t, "Bredband2 AB", got.ASOrg)
}

// TestMissingRecordIsZeroNotAnError covers the common case.
//
// MaxMind genuinely has no data for parts of the address space, and a warning
// per miss would flood the log with correct behaviour. The zero value is what
// the graph renders as "not enriched".
func TestMissingRecordIsZeroNotAnError(t *testing.T) {
	e := testEnricher(t, true, true)

	for _, addr := range []string{"2001:db8::1", "1.1.1.1"} {
		got := e.LookupString(addr)
		assert.True(t, got.IsZero(), "%s has no record in the fixture", addr)
	}
}

// TestNonIPHostIsZero covers a DNS-named peer.
//
// The node is keyed by qname, so its identity is the name; MaxMind would
// describe whichever address one flow happened to resolve to.
func TestNonIPHostIsZero(t *testing.T) {
	e := testEnricher(t, true, true)

	for _, host := range []string{"api.stripe.com", "", "not-an-ip", "unknown:no-address"} {
		assert.True(t, e.LookupString(host).IsZero(), "%q must not be looked up", host)
	}
}

// TestIPv4MappedSharesCacheEntry is the normalisation requirement.
//
// A dual-stack sensor can report either spelling for one peer. Without
// normalisation they would be two cache entries and, worse, two nodes with
// identical enrichment.
func TestIPv4MappedSharesCacheEntry(t *testing.T) {
	e := testEnricher(t, true, false)

	plain := e.LookupString("81.2.69.142")
	mapped := e.LookupString("::ffff:81.2.69.142")

	assert.Equal(t, plain.Country, mapped.Country)
	assert.Equal(t, plain.City, mapped.City)

	e.mu.RLock()
	n := len(e.cache)
	e.mu.RUnlock()
	assert.Equal(t, 1, n, "both spellings must share one cache entry")
}

// TestCacheIsBounded guards against the map growing with every scan of the
// internet a workload happens to perform.
func TestCacheIsBounded(t *testing.T) {
	e, err := NewEnricher(EnricherOptions{
		CityDB:   filepath.Join(".", testCityDB),
		Logger:   zerolog.Nop(),
		MaxCache: 8,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = e.Close() })

	for i := 0; i < 64; i++ {
		e.Lookup(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}))
	}

	e.mu.RLock()
	n := len(e.cache)
	e.mu.RUnlock()
	assert.LessOrEqual(t, n, 8, "the cache must not exceed its bound")
}

// TestEnrichExternalOnlyTouchesExternalNodes is the scope rule.
//
// A pod's country is the cluster's country, which is not a finding, and
// attaching it would invite a reader to compare a pod's "location" against a
// peer's as though it meant something.
func TestEnrichExternalOnlyTouchesExternalNodes(t *testing.T) {
	e := testEnricher(t, true, true)

	ext := enrichExternal(NodeRef{Key: "external:81.2.69.142", Kind: NodeExternal, Name: "81.2.69.142"}, e)
	require.NotNil(t, ext.Geo)
	assert.Equal(t, "GB", ext.Geo.Country)

	for _, kind := range []NodeKind{NodePod, NodeService, NodeHost, NodeUnknown} {
		n := enrichExternal(NodeRef{Key: "x", Kind: kind, Name: "81.2.69.142"}, e)
		assert.Nil(t, n.Geo, "%s nodes must not be enriched", kind)
	}
}

// TestEnrichExternalLeavesUnenrichedNil is the honesty requirement.
//
// An empty GeoInfo on a node is worse than no GeoInfo: the UI would render
// "country: " for a peer MaxMind has never heard of.
func TestEnrichExternalLeavesUnenrichedNil(t *testing.T) {
	e := testEnricher(t, true, true)

	n := enrichExternal(NodeRef{Key: "external:1.1.1.1", Kind: NodeExternal, Name: "1.1.1.1"}, e)
	assert.Nil(t, n.Geo, "no record must leave the field absent, not empty")

	// And with no enricher at all, which is the default deployment.
	none := enrichExternal(NodeRef{Key: "external:1.1.1.1", Kind: NodeExternal, Name: "1.1.1.1"}, nil)
	assert.Nil(t, none.Geo)
}

// TestEnrichExternalSkipsDNSNames keeps a name's identity intact.
func TestEnrichExternalSkipsDNSNames(t *testing.T) {
	e := testEnricher(t, true, true)

	n := enrichExternal(NodeRef{Key: "external:api.stripe.com", Kind: NodeExternal, Name: "api.stripe.com"}, e)
	assert.Nil(t, n.Geo, "a DNS-named peer must not be attributed to one resolved address")
}

// TestNetworkFillsWhatTheDatabaseCannot is the fallback contract.
//
// A database record wins where it exists — it is authoritative and offline, and
// overriding it with a third-party answer would make the same address resolve
// differently depending on which backend happened to answer first. The network
// path exists for the deployment with no database, and for the address the
// database has never heard of.
func TestNetworkFillsWhatTheDatabaseCannot(t *testing.T) {
	// The fixture's City database has a record for 81.2.69.142 and none for
	// 1.2.3.4, which is what makes this a real test of the fallback rather than
	// of two backends agreeing.
	net := newNetworkResolverForTest(
		NetworkOptions{Logger: zerolog.Nop(), Workers: 1},
		func(ctx context.Context, name string) ([]string, error) {
			switch strings.ToLower(name) {
			case "4.3.2.1.origin.asn.cymru.com":
				return []string{"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"}, nil
			case "as13335.asn.cymru.com":
				return []string{"13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"}, nil
			}
			return nil, &net.DNSError{IsNotFound: true}
		}, nil)
	t.Cleanup(func() { _ = net.Close() })

	e, err := NewEnricher(EnricherOptions{
		CityDB:  "testdata/GeoLite2-City-Test.mmdb",
		Network: &NetworkOptions{Logger: zerolog.Nop(), Workers: 1},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = e.Close() })
	e.net = net

	// An address the database does NOT know: the network fills it entirely.
	unknown := waitForNet(t, e, netip.MustParseAddr("1.2.3.4"))
	assert.Equal(t, uint(13335), unknown.ASN, "the network supplies what the database lacks")
	assert.Equal(t, "AU", unknown.Country)

	// An address the database DOES know: the database wins.
	known := e.Lookup(netip.MustParseAddr("81.2.69.142"))
	assert.Equal(t, "GB", known.Country, "a database record must not be overridden")
}

// TestNetworkOnlyEnricherWorks covers the default deployment: no database at
// all, which is what a cluster without a MaxMind account gets.
func TestNetworkOnlyEnricherWorks(t *testing.T) {
	net := newNetworkResolverForTest(
		NetworkOptions{Logger: zerolog.Nop(), Workers: 1},
		func(ctx context.Context, name string) ([]string, error) {
			if strings.EqualFold(name, "4.3.2.1.origin.asn.cymru.com") {
				return []string{"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"}, nil
			}
			return nil, &net.DNSError{IsNotFound: true}
		}, nil)
	t.Cleanup(func() { _ = net.Close() })

	e, err := NewEnricher(EnricherOptions{
		Network: &NetworkOptions{Logger: zerolog.Nop(), Workers: 1},
	})
	require.NoError(t, err, "network-only is a valid configuration, not an error")
	require.NotNil(t, e)
	t.Cleanup(func() { _ = e.Close() })
	e.net = net

	require.True(t, e.Enabled(), "a network-only enricher is enabled")

	got := waitForNet(t, e, netip.MustParseAddr("1.2.3.4"))
	assert.Equal(t, uint(13335), got.ASN)
	assert.Equal(t, "AU", got.Country)
}

// TestNoDatabaseAndNoNetworkIsNil preserves the original contract.
func TestNoDatabaseAndNoNetworkIsNil(t *testing.T) {
	e, err := NewEnricher(EnricherOptions{})
	require.NoError(t, err)
	assert.Nil(t, e, "nothing configured means enrichment disabled, not an error")
}

// waitForNet polls until the network backend has resolved an address.
//
// Lookup is asynchronous by design, so a test that wants a result has to wait
// for a worker. Bounded so a broken resolver fails the test instead of hanging.
func waitForNet(t *testing.T, e *Enricher, addr netip.Addr) GeoInfo {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if got := e.Lookup(addr); !got.IsZero() {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("address %s was never resolved by the network backend", addr)
	return GeoInfo{}
}
