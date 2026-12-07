# Project Memory

## Hot Memory

- [decision][refs:2][last_referenced:2026-12-07][last_verified:2026-12-07] Treat a negative test zone's `SERVFAIL` as policy evidence only when the controls pass and its `CD=1` query returns an A answer with the expected RRSIG algorithms. Otherwise report inconclusive; even a matching result is only consistent with the published test-zone behavior, not proof of the resolver's internal path. Evidence: `src/pqdnssec/analysis.py`, `tests/test_probe_analysis.py`, and https://dnstest.dev/post-quantum/.
- [decision][refs:2][last_referenced:2026-12-07][last_verified:2026-12-07] Preserve received DNS wire bytes even for malformed or mismatched replies, never overwrite an existing evidence file, and keep schema 1 captures replayable from raw bytes. Evidence: `src/pqdnssec/probe.py`, `src/pqdnssec/cli.py`, `src/pqdnssec/analysis.py`, and `tests/test_probe_analysis.py`.
- [decision][refs:1][last_referenced:2026-12-07][last_verified:2026-12-07] Keep packet capture and resolver log observations source-specific, with frame/line references and clock provenance. Correlate only on endpoint, DNS question, transport and time; mark ambiguity. A client-side PCAP, absent upstream packet or missing trace cannot establish a remote resolver's chosen signature path or cache hit. Evidence: `src/pqdnssec/pcap.py`, `src/pqdnssec/recursor_log.py`, `src/pqdnssec/forensics.py`, and `tests/test_recursor_join.py`.
- [decision][refs:1][last_referenced:2026-12-07][last_verified:2026-12-07] Verify saved wire hashes and query bindings before cryptography. Pin the IANA root anchor inside the installed package, require a short sample window, and validate all signatures at the latest sample time. Describe this as a sampled chain through classical ancestors with a PQ-signed child, not an atomic snapshot or end-to-end PQ security. Evidence: `src/pqdnssec/chain.py`, `src/pqdnssec/trust_anchors/PROVENANCE.md`, `tests/test_archived_chain.py`.
- [decision][refs:1][last_referenced:2026-12-07][last_verified:2026-12-07] A live Recursor cache or bogus-validation claim requires a resolver log event joined to its client packet plus counter changes or correlated upstream CD=1/DO=1 signed data; preserve log/wire RCODE differences. Wipe only the test-zone subtree and identify the 1.1.1.1 forwarder, so the run does not imply a globally cold cache or a controlled authoritative rollover. Evidence: `lab/assess_recursor_lab.py`, `src/pqdnssec/forensics.py`, `measurements/2026-12-07-recursor-run-47736295446/assessment.json`, `tests/test_archived_recursor_lab.py`.

## Warm Memory

## Cold Memory

## Archived Decisions
