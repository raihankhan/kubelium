# MaxMind test fixtures

`GeoLite2-City-Test.mmdb` and `GeoLite2-ASN-Test.mmdb` are MaxMind's published
test databases, used only by `geoip_test.go`.

- Source: https://github.com/maxmind/MaxMind-DB/tree/main/test-data
- Licence: Apache-2.0 (the MaxMind-DB repository)
- Fetched: 2026-12-25

They contain synthetic data for a handful of fixed addresses, which is what lets
the tests assert exact values rather than approximate ones:

| Address       | Country | City      | ASN               |
|---------------|---------|-----------|-------------------|
| 81.2.69.142   | GB      | London    | none              |
| 89.160.20.112 | SE      | Linköping | 29518 Bredband2 AB |
| 2001:db8::1   | —       | —         | —                 |
| 1.1.1.1       | —       | —         | —                 |

Do not replace these with a real GeoLite2 database. The real ones are licensed
CC BY-SA 4.0, which permits redistribution with attribution but imposes
ShareAlike — incompatible with this project's Apache-2.0 licensing. That is also
why production deployments MOUNT the database rather than baking it into an
image; see `internal/ingest/geoip.go`.
