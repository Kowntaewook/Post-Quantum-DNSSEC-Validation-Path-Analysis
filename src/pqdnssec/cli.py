"""Command-line entry points for capture, analysis and time comparison."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from .analysis import analyze_capture, timeline
from .chain import collect_chain, verify_chain
from .forensics import join_evidence
from .pcap import import_pcap
from .probe import CASES, capture
from .recursor_log import import_recursor_log


def _read_json(path: str) -> dict:
    with open(path, encoding="utf-8") as source:
        return json.load(source)


def _write_json(path: str, value: dict) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(value, output, ensure_ascii=False, indent=2)
            output.write("\n")
        os.link(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _print_report(report: dict) -> None:
    print(f"Resolver: {report['resolver']}  Captured: {report['captured_at']}")
    print("Case            Validator response  Structural candidates")
    for case_id, case in report["cases"].items():
        candidates = ", ".join(map(str, case["candidate_algorithms"])) or "none observed"
        print(f"{case_id:15} {case['observed']:19} {candidates}")
    print("\nFindings")
    for name, finding in report["findings"].items():
        print(f"  {name}: {finding}")
    if report["warnings"]:
        print("\nWarnings")
        for warning in report["warnings"]:
            print(f"  - {warning}")
    print(f"\nTransport retries: {len(report['transport_events'])}")
    for event in report["transport_events"]:
        outcome = "TCP succeeded" if event["tcp_succeeded"] else "TCP failed"
        print(f"  {event['case_id']} {event['kind']}: {event['reason']}, {outcome}")
    print("\nLimits")
    for limit in report["limits"]:
        print(f"  - {limit}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pqdnssec")
    commands = parser.add_subparsers(dest="command", required=True)
    probe = commands.add_parser("probe", help="collect raw DNS responses from the five test zones")
    probe.add_argument("--resolver", required=True, help="recursive resolver IPv4 or IPv6 address")
    probe.add_argument("--port", type=int, default=53)
    probe.add_argument("--timeout", type=float, default=3.0)
    probe.add_argument("--case", action="append", choices=CASES, dest="cases")
    probe.add_argument("--output", required=True, help="JSON evidence file to create")
    probe.add_argument("--format", choices=("text", "json"), default="text")
    analyze = commands.add_parser("analyze", help="verify and reanalyze saved evidence")
    analyze.add_argument("evidence")
    analyze.add_argument("--format", choices=("text", "json"), default="text")
    compare = commands.add_parser("timeline", help="show changed observations across captures")
    compare.add_argument("evidence", nargs="+", help="two or more evidence files")
    compare.add_argument("--format", choices=("text", "json"), default="text")
    pcap = commands.add_parser("import-pcap", help="import plaintext DNS events from a PCAP")
    pcap.add_argument("pcap")
    pcap.add_argument("--vantage", required=True, help="where packets were captured")
    pcap.add_argument("--clock-source", required=True, help="capture host clock provenance")
    pcap.add_argument("--clock-offset-ms", type=float, default=0)
    pcap.add_argument("--clock-uncertainty-ms", type=float)
    pcap.add_argument("--tshark", default="tshark")
    pcap.add_argument("--dns-port", type=int, default=53, help="decode DNS on this TCP/UDP port")
    pcap.add_argument("--output", required=True)
    recursor = commands.add_parser("import-recursor-log", help="import PowerDNS Recursor structured logs")
    recursor.add_argument("log")
    recursor.add_argument("--resolver-id", required=True)
    recursor.add_argument("--resolver-address", required=True)
    recursor.add_argument("--resolver-version", required=True)
    recursor.add_argument("--clock-source", required=True)
    recursor.add_argument("--clock-offset-ms", type=float, default=0)
    recursor.add_argument("--clock-uncertainty-ms", type=float)
    recursor.add_argument("--output", required=True)
    join = commands.add_parser("join", help="correlate PCAP replies with Recursor answer logs")
    join.add_argument("pcap_events")
    join.add_argument("recursor_events")
    join.add_argument("--window-ms", type=float, default=1000)
    join.add_argument("--output", required=True)
    chain = commands.add_parser("collect-chain", help="collect CD=1 DNSKEY/DS responses for root-to-test-zone verification")
    chain.add_argument("--resolver", required=True)
    chain.add_argument("--port", type=int, default=53)
    chain.add_argument("--timeout", type=float, default=3.0)
    chain.add_argument("--output", required=True)
    verify = commands.add_parser("verify-chain", help="independently verify captured DNSSEC signatures")
    verify.add_argument("evidence")
    verify.add_argument("chain_evidence")
    verify.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "probe":
            evidence = capture(args.resolver, args.port, args.timeout, args.cases)
            _write_json(args.output, evidence)
            print(f"Evidence saved: {args.output}", file=sys.stderr)
            report = analyze_capture(evidence)
        elif args.command == "analyze":
            report = analyze_capture(_read_json(args.evidence))
        elif args.command == "import-pcap":
            imported = import_pcap(
                args.pcap,
                args.vantage,
                args.clock_source,
                args.clock_offset_ms,
                args.clock_uncertainty_ms,
                args.tshark,
                args.dns_port,
            )
            _write_json(args.output, imported)
            print(
                f"Imported {len(imported['events'])} DNS messages and "
                f"{len(imported['transactions'])} matched transactions: {args.output}"
            )
            return 0
        elif args.command == "import-recursor-log":
            imported = import_recursor_log(
                args.log,
                args.resolver_id,
                args.resolver_address,
                args.resolver_version,
                args.clock_source,
                args.clock_offset_ms,
                args.clock_uncertainty_ms,
            )
            _write_json(args.output, imported)
            print(f"Imported {len(imported['events'])} log events: {args.output}")
            return 0
        elif args.command == "join":
            result = join_evidence(
                _read_json(args.pcap_events), _read_json(args.recursor_events), args.window_ms
            )
            _write_json(args.output, result)
            print(f"Joined {len(result['links'])} Recursor answer/cache events: {args.output}")
            return 0
        elif args.command == "collect-chain":
            result = collect_chain(args.resolver, args.port, args.timeout)
            _write_json(args.output, result)
            print(f"Collected {len(result['observations'])} chain queries: {args.output}")
            return 0
        elif args.command == "verify-chain":
            result = verify_chain(_read_json(args.evidence), _read_json(args.chain_evidence))
            _write_json(args.output, result)
            print(f"Verified {len(result['links'])} DNSSEC chain zones: {args.output}")
            return 0
        else:
            if len(args.evidence) < 2:
                parser.error("timeline requires at least two evidence files")
            events = timeline([_read_json(path) for path in args.evidence])
            if args.format == "json":
                print(json.dumps(events, ensure_ascii=False, indent=2))
            else:
                print(f"Observed transitions: {len(events)}")
                for event in events:
                    changes = []
                    if event["before"]["observed"] != event["after"]["observed"]:
                        changes.append(
                            f"response {event['before']['observed']} -> {event['after']['observed']}"
                        )
                    if (event["before"]["candidate_algorithms"]
                            != event["after"]["candidate_algorithms"]):
                        changes.append("candidate algorithms changed")
                    if (event["before"]["rrset_fingerprint_sha256"]
                            != event["after"]["rrset_fingerprint_sha256"]):
                        changes.append("DS/DNSKEY/RRSIG evidence changed")
                    print(f"{event['at']} {event['resolver']} {event['case_id']}: " + "; ".join(changes))
            return 0
        if args.format == "json":
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            _print_report(report)
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print(f"pqdnssec: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
