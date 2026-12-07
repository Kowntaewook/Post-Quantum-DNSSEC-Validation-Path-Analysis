# Post-Quantum DNSSEC Validation Path Analysis

An evidence-first CLI for examining how a recursive resolver behaves during
ML-DSA-44 DNSSEC migration. It probes the five public test zones at
[dnstest.dev](https://dnstest.dev/post-quantum/), stores raw DNS replies, and
replays them to produce conservative observations about validation, mixed
algorithm controls, transport fallback, and changes over time.

## Quick start

Requires Python 3.11 or newer. ML-DSA-44 signature validation uses
`dnspython` 2.9.2 or newer and its `cryptography` DNSSEC extra.

Independent DNSSEC verification can be run on captures from the same resolver:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/pqdnssec probe --resolver 1.1.1.1 --output evidence/first.json
.venv/bin/pqdnssec collect-chain --resolver 1.1.1.1 --output evidence/chain.json
.venv/bin/pqdnssec verify-chain evidence/first.json evidence/chain.json --output evidence/verification.json
.venv/bin/pqdnssec analyze evidence/first.json
```

The verifier starts with the pinned, signed IANA root anchor, checks each
parent-signed DS and child DNSKEY RRset, then verifies each test zone's A
RRSIG at the latest response time in the sample. The output reports every signature separately;
structural algorithm candidates and resolver AD behavior remain distinct.
The path above the experimental zones uses classical algorithms, so a valid
ML-DSA signature at a child does not establish end-to-end post-quantum security.

To compare separate captures over time, run
`.venv/bin/pqdnssec timeline evidence/first.json evidence/second.json`.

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
invalid ML-DSA-44 signatures, a classical-valid/PQ-invalid case (named
`downgrade` by the test zone), and a PQ-valid/classical-invalid case (named
`upgrade`). [RFC 6840 §5.11](https://www.rfc-editor.org/rfc/rfc6840.html#section-5.11)
recommends accepting any single valid path. Thus `NOERROR AD` for either
mixed case is an **expected control result**, not a new security finding or
proof of the resolver's internal key choice. Requiring a PQ path even when a
classical signature is valid would be an additional local policy. The JSON
field names `downgrade` and `upgrade` remain for archived capture compatibility.

Structural candidate algorithms require matching DS digest and DNSKEY key
tag, an RRSIG over DNSKEY by that key, and an RRSIG over `A` by a key with
the same algorithm. This checks record linkage, **not** cryptographic
signature validity. The `AD` flag and response code describe the resolver's
output, but DNS packets alone cannot prove which internal path it chose.
Cache state, resolver logs, a controlled authoritative zone, and trusted
network capture are needed for stronger incident attribution. `timeline`
reports observed transitions without assigning a cause.
It also compares a fingerprint of DS, DNSKEY, and RRSIG record content while
ignoring TTL changes caused by normal caching. The active probe examines
the test-zone delegation and answer records. `collect-chain` and `verify-chain`
independently check a sampled root-to-child chain from sequential responses
gathered within 120 seconds. These responses are not an atomic DNS snapshot.
The PCAP and log importers below add packet and reported-resolver observations.

This tool queries test zones controlled by another party; their contents can
change. Always retain the captured evidence when presenting a result.
One external-runner capture is archived in `measurements/` with a source run
and SHA-256 manifest. Its test replays the original DNS wire evidence; it
does not claim that the same results will hold at a later time.

The later `measurements/2026-12-07-chain-run-47734299863/` archive includes
the probe, 19 chain queries, independent verification, a client-side PCAP,
imported packet events, and hashes for every file. In that sample, all 10
root-to-test-zone links validated. The valid PQ answer verified with algorithm
18; the invalid PQ answer failed; the downgrade sample verified with algorithm
13 while its algorithm 18 signature failed; the upgrade sample showed the
inverse. The PCAP importer linked 23 DNS query/response pairs. Locally signed
controls in `tests/test_controlled_lab.py` exercise algorithm migration, answer
tampering, signature time bounds, and PQ key rollover. They do not model a
recursive resolver's cache or fallback policy.

## Import a packet capture

Install Wireshark's `tshark` command, then import a plaintext DNS PCAP or
PCAPNG file:

```sh
pqdnssec import-pcap capture.pcapng --vantage client --clock-source system-ntp \
  --clock-uncertainty-ms 10 --output evidence/capture-events.json
```

The importer uses TShark's TCP/DNS reassembly and retains every dissected DNS
message's wire bytes, hash, packet frame references, 5-tuple, original and
UTC-normalized timestamps, and source PCAP hash. It links a response to a
query only when the endpoints, transport, DNS ID, question, and time agree;
multiple candidates remain ambiguous. A possible UDP-to-TCP retry is a time
correlation, not a proven client action. A TCP DNS timestamp is the frame in
which reassembly completed. If earlier segment frames are unavailable,
`first_frame_at_utc` is null. `--clock-offset-ms` is an explicit correction
added to the capture host's timestamp; unknown clock uncertainty remains
unknown. Client-side captures cannot expose a remote resolver's cache or
internal DNSSEC decision. DNS over TLS and HTTPS is outside this importer.

For a controlled PowerDNS Recursor, import its structured `Question`,
`Answer`, and packet-cache hit log lines and correlate them with a client or
downstream PCAP:

```sh
pqdnssec import-recursor-log recursor.log --resolver-id lab-1 \
  --resolver-address 127.0.0.1 --resolver-version 5.5.0-beta \
  --clock-source system-ntp --output evidence/recursor-events.json
pqdnssec join evidence/capture-events.json evidence/recursor-events.json \
  --output evidence/joined.json
```

The adapter follows [PowerDNS's documented structured log format](https://doc.powerdns.com/recursor/running.html#logging-details-of-queries-and-answers).
It retains every raw line, including lines it cannot parse. The joined
timeline shows matched and ambiguous observations plus successive per-answer
validation-state reports for the same client IP. These are not persistent
zone-state or cache transitions. A reported `Secure` state is not an
independent signature check. A missing trace does not prove a cache hit;
PowerDNS may answer from its packet cache without producing that trace.
An `Answer` log can report the underlying `NOERROR` data and a `Bogus`
validation state while the client receives `SERVFAIL`; the join preserves
both codes when endpoint, question, port, and time match.

## Live Recursor experiment

Run the manual `Verify and measure DNSSEC` GitHub workflow with
`mode=recursor`. It starts the pinned PowerDNS Recursor 5.5 RC1 image on an
isolated loopback listener, validates DNSSEC locally, and uses 1.1.1.1 as a
recursive forwarder. The run records the image digest, linked OpenSSL version,
algorithm list, root trust anchors, configuration, raw log/trace, client and
upstream PCAPs, cache counters, and every query's wire response. The importer
uses `--dns-port 5300` to decode the local DNS listener.

The cache sequence wipes the `dnstest.dev` subtree, queries the valid PQ name,
repeats it within its TTL, wipes the subtree again, and queries it once more.
The assessment requires the warm query to have an explicit PowerDNS packet-cache
log event, a hit-counter increase, and no additional upstream query or DNSSEC
validation. After the second wipe it requires renewed misses, upstream queries,
and validations. Ancestor cache entries may remain; this is a subtree-wipe
experiment. Separate upstream CD=1/DO=1 packets and signed raw answers guard
against mistaking Cloudflare's own `SERVFAIL` for local rejection of a bogus
signature. The public zones cannot be changed by this lab to test an
authoritative rollover or timed signature mutation.

The archived [2026-12-07 Recursor run](measurements/2026-12-07-recursor-run-47736295446/)
passed all 12 evidence checks. Its `assessment.json` records the five-zone
outcomes and independently verified signatures; its manifest hashes every raw
and derived file. During the warm valid-PQ query, the packet-cache hit counter
rose by 2 (UDP and TCP), while outgoing queries and DNSSEC validations did not
increase. After the subtree wipe, cache misses rose by 2, outgoing queries by
19, and DNSSEC validations by 2. Both bogus controls had correlated upstream
CD=1/DO=1 signed answers and joined local Bogus-log to client-SERVFAIL events.
The image is executed by SHA-256 digest; the run records Recursor 5.5.0 RC1,
OpenSSL 3.5.9, and root trust anchor tag 38696.

## Direct iterative and cache-controlled experiment

The separate manual workflow mode `recursor-direct` uses
[`lab/recursor-direct.yml`](lab/recursor-direct.yml). It removes the recursive
forwarder so Recursor starts from its root hints and queries authoritative
servers itself. The configuration disables the packet cache and aggressive
NSEC cache. The run wipes the `dnstest.dev` record-cache subtree before each
of two identical ML-DSA-44 queries, then saves client and all outbound DNS packets,
logs and counters, then replays the five public controls and independently
checks the sampled root-to-child chain. Its assessment requires matched
upstream RD=0/AA=1 signed answers, multiple upstream destinations, a recorded
subtree wipe, and new outgoing queries and validations on the repeat. The first
run showed that `recordcache.max_entries: 0` still allowed record-cache hits
in this image, so a zero-size setting alone is not used as evidence of cache
disablement. Ancestor records and internal memoization may remain cached.
Access to public authoritative servers on port 53 must be verified by the runner.
The archived [direct Recursor run](measurements/2026-12-07-recursor-direct-run-47753440341/)
passed 9/9 checks. The second lookup followed a wipe of nine records in the
target subtree and generated 19 outgoing DNS queries and a new DNSSEC
validation; the packet-cache hit counter remained at zero.

## Controlled mixed-signature experiment

The manual workflow mode `recursor-controlled` starts a local authoritative
server for `mixed.pqdnssec.test` and a separate validating Recursor with two
local DS trust anchors (algorithms 13 and 18). Each A RRset has both signatures.
The five cases are both valid, expired classical with valid PQ, valid classical
with bad PQ, expired classical with bad PQ, and bad classical with expired PQ.
An independent verifier checks each signature against the saved DNSKEYs and
classifies the failure at capture time; it also verifies that an expired
signature would have validated within its original time window. The packet
cache is disabled and the zone's record-cache subtree is wiped before each
client query. Client and authority PCAPs, authoritative wire records, Recursor
logs, and correlation output are saved as workflow artifacts. This can show
whether the resolver accepts any valid signature and what error it reports
when both fail, but it cannot prove the exact order of its internal checks.
In the observed run, the detailed trace included both an expired-signature
message and an invalid-signature message for each double-failure case. The
structured validation log reported the same generic `Bogus - No valid RRSIG`
state for both, with client `SERVFAIL`. The trace is an observation from this
Recursor version and run; it is not a stable promise about evaluation order.
The archived [controlled Recursor run](measurements/2026-12-07-recursor-controlled-run-47754123582/)
passed 14/14 checks. The three cases with at least one valid signature returned
`NOERROR AD`; the two double-failure cases returned `SERVFAIL`. CD=1 queries
retrieved the signed A RRsets for independent verification. Each archive
contains a SHA-256 manifest for its raw and derived evidence.
