<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">vgi-bgp</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-bgp/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-bgp/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-bgp/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-bgp?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/bgp/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-bgp</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

A [VGI](https://query.farm) worker that decodes **MRT** routing dumps
(RouteViews / RIPE RIS archives — `BGP4MP` update streams and `TABLE_DUMP_V2`
RIB snapshots) into DuckDB rows: BGP updates and RIB entries with prefixes,
AS-paths, communities, and next-hops. Route-leak / hijack / RIB-diff analysis
becomes a SQL JOIN against `vgi-threatintel`, `vgi-netflow`, and RPKI data
instead of an ETL-to-Parquet step.

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/bgp/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'bgp' AS bgp (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-bgp'
);

-- AS-path and community helpers over inline literals: hop count, origin AS,
-- prepend count, path membership, large-community classification, and
-- standard-community parse.
SELECT bgp.main.path_length([7018, 174, 174, 13335]) AS hops;
SELECT bgp.main.origin_asn([7018, 174, 13335]) AS origin;
SELECT bgp.main.as_path_prepends([7018, 174, 174, 13335]) AS prepends;
SELECT bgp.main.path_contains([7018, 174, 13335], 174) AS via_174;
SELECT bgp.main.is_large_community('65001:1:2') AS is_large;
SELECT bgp.main.community_parse('65001:100').asn AS asn;

-- Count the AS hops in an inline AS-path literal.
SELECT bgp.main.path_length([7018, 174, 13335]) AS hops;

-- Get the origin AS (last ASN) of an inline AS-path literal.
SELECT bgp.main.origin_asn([7018, 174, 13335]) AS origin;
```

## Documentation

- **[Orchard: vgi-bgp](https://query.farm/products/orchard/connectors/bgp/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/bgp/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## Development

```sh
make check   # everything CI runs: lint, unit tests, SQL tests, metadata lint
```

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
