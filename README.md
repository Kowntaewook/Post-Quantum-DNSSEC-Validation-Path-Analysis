# Post-Quantum DNSSEC Validation Path Analysis

An evidence-first CLI for examining how a recursive resolver behaves during
ML-DSA-44 DNSSEC migration. It probes the five public test zones at
[dnstest.dev](https://dnstest.dev/post-quantum/), stores raw DNS replies, and
replays them to produce conservative findings about validation, downgrade
policy, transport fallback, and changes over time.

## Quick start

Requires Python 3.10 or newer.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/pqdnssec probe --resolver 1.1.1.1 --output evidence/first.json
.venv/bin/pqdnssec analyze evidence/first.json
.venv/bin/pqdnssec timeline evidence/first.json evidence/second.json
```

`probe` makes four queries per zone: a normal `A` query to observe the
resolver's validation result, followed by `CD=1` queries for `A`, `DS`, and
`DNSKEY` to collect record evidence even when validation fails. All queries
set `DO=1` and advertise a 1232-byte EDNS UDP payload. A truncated UDP reply
triggers a TCP retry. A UDP error also triggers TCP, with the error preserved
as a separate event. Use `--case downgrade` to select a single test case,
`--timeout` to change the per-attempt deadline, or `--port` for a local lab.
`probe` refuses to overwrite an existing evidence file; use a new path for
each run. A single selected case cannot establish policy findings that need
the other control cases.

The JSON evidence contains the original query and response wire bytes in
Base64, SHA-256 digests, timestamps, response flags, EDEs, relevant RRsets,
byte counts, and transport attempts. `analyze` checks the stored bytes and
re-parses them before issuing findings. The digests detect accidental changes
to the stored bytes; they do not authenticate who created the file.
The analyzer also reads schema 1 captures made by the first draft version,
reconstructing the newly required signer information from their raw wire bytes.
Responses lacking expected recursive-resolver flags are marked inconclusive;
this can expose DNS interception or a query sent to the wrong endpoint.

## Findings and limits

The five zones provide controls for classical DNSSEC validation, valid and
invalid ML-DSA-44 signatures, a classical-valid/PQ-invalid downgrade case,
and a PQ-valid/classical-invalid upgrade case. The downgrade finding is only
issued after the control cases establish ML-DSA-44 validation behavior.
Accepting the classical path can be consistent with [RFC 6840](https://www.rfc-editor.org/rfc/rfc6840.html)'s normal
any-valid-path behavior; a PQ-required policy is stricter local policy.

Structural candidate algorithms require matching DS digest and DNSKEY key
tag, an RRSIG over DNSKEY by that key, and an RRSIG over `A` by a key with
the same algorithm. This checks record linkage, **not** cryptographic
signature validity. The `AD` flag and response code describe the resolver's
output, but DNS packets alone cannot prove which internal path it chose.
Cache state, resolver logs, a controlled authoritative zone, and trusted
network capture are needed for stronger incident attribution. `timeline`
reports observed transitions without assigning a cause.
It also compares a fingerprint of DS, DNSKEY, and RRSIG record content while
ignoring TTL changes caused by normal caching. The first version examines
the test-zone delegation and answer records; it does not reconstruct the
entire chain from the DNS root or ingest resolver-internal logs or PCAP files.

This tool queries test zones controlled by another party; their contents can
change. Always retain the captured evidence when presenting a result.
One external-runner capture is archived in `measurements/` with a source run
and SHA-256 manifest. Its test replays the original DNS wire evidence; it
does not claim that the same results will hold at a later time.
