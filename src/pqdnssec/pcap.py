"""Import plaintext DNS from PCAP using TShark's TCP reassembly."""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import struct
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import dns.exception
import dns.flags
import dns.message
import dns.rdatatype

from .probe import summarize_wire


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _dns_raw_items(value) -> list[list]:
    if value is None:
        return []
    if isinstance(value, list) and value and isinstance(value[0], list):
        return value
    if isinstance(value, list) and value and isinstance(value[0], str):
        return [value]
    raise ValueError("unexpected TShark dns_raw shape")


def _parse_time(value: str, offset_ms: float) -> str:
    # TShark versions emit either decimal epoch seconds or an ISO timestamp.
    if value.endswith("Z"):
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    elif "T" in value:
        timestamp = datetime.fromisoformat(value)
    else:
        timestamp = datetime.fromtimestamp(float(value), timezone.utc)
    if timestamp.tzinfo is None:
        raise ValueError("TShark frame timestamp has no timezone")
    return (timestamp.astimezone(timezone.utc) + timedelta(milliseconds=offset_ms)).isoformat()


def _run_tshark(pcap_bytes: bytes, output_format: str, binary: str, dns_port: int) -> list[dict]:
    command = [
        binary,
        "-r", "-",
        "-o", "tcp.desegment_tcp_streams:TRUE",
        "-o", "dns.desegment_dns_messages:TRUE",
        "-T", output_format,
        "--no-duplicate-keys",
    ]
    if dns_port != 53:
        command.extend(["-d", f"udp.port=={dns_port},dns", "-d", f"tcp.port=={dns_port},dns"])
    try:
        process = subprocess.run(command, input=pcap_bytes, capture_output=True, check=True)
    except FileNotFoundError as error:
        raise ValueError("TShark is required for PCAP import") from error
    except subprocess.CalledProcessError as error:
        raise ValueError(f"TShark failed: {error.stderr.decode(errors='replace').strip()}") from error
    return json.loads(process.stdout)


def _clock_ms(earlier: str, later: str) -> float:
    start = datetime.fromisoformat(earlier)
    end = datetime.fromisoformat(later)
    return round((end - start).total_seconds() * 1000, 3)


def _correlate(events: list[dict]) -> list[dict]:
    """Pair by 5-tuple, ID, question and time; leave ambiguous matches explicit."""
    transactions = []
    queries = []
    udp_truncations = []
    for event in events:
        if event.get("dns_id") is None or event.get("qname") is None:
            continue
        if not event["is_response"]:
            if event["transport"] == "tcp":
                possible_retries = [
                    old
                    for old in udp_truncations
                    if old["qname"] == event["qname"]
                    and old["qtype"] == event["qtype"]
                    and old["dst_ip"] == event["src_ip"]
                    and old["src_ip"] == event["dst_ip"]
                    and 0 <= _clock_ms(old["observed_at_utc"], event["observed_at_utc"]) <= 5000
                ]
                if len(possible_retries) == 1:
                    event["possible_retry_of_udp_response_event_id"] = possible_retries[0]["event_id"]
                elif len(possible_retries) > 1:
                    event["possible_retry_candidates"] = [item["event_id"] for item in possible_retries]
            queries.append(event)
            continue
        candidates = [
            query
            for query in queries
            if query["transport"] == event["transport"]
            and query["src_ip"] == event["dst_ip"]
            and query["src_port"] == event["dst_port"]
            and query["dst_ip"] == event["src_ip"]
            and query["dst_port"] == event["src_port"]
            and query["dns_id"] == event["dns_id"]
            and query["qname"] == event["qname"]
            and query["qtype"] == event["qtype"]
            and (event["transport"] != "tcp" or query["tcp_stream"] == event["tcp_stream"])
            and 0 <= _clock_ms(query["observed_at_utc"], event["observed_at_utc"]) <= 60000
        ]
        if len(candidates) == 1:
            query = candidates[0]
            queries.remove(query)
            event["correlation"] = {"status": "matched", "query_event_id": query["event_id"]}
            query["correlation"] = {"status": "matched", "response_event_id": event["event_id"]}
            transactions.append(
                {
                    "query_event_id": query["event_id"],
                    "response_event_id": event["event_id"],
                    "elapsed_ms": _clock_ms(query["observed_at_utc"], event["observed_at_utc"]),
                }
            )
        elif len(candidates) > 1:
            event["correlation"] = {
                "status": "ambiguous",
                "query_event_ids": [query["event_id"] for query in candidates],
            }
        else:
            event["correlation"] = {"status": "unmatched"}
        if event["transport"] == "udp" and event["dns_summary"]["tc"]:
            udp_truncations.append(event)
    for query in queries:
        query.setdefault("correlation", {"status": "unmatched"})
    return transactions


def import_pcap(
    path: str,
    vantage: str,
    clock_source: str,
    clock_offset_ms: float = 0,
    clock_uncertainty_ms: float | None = None,
    tshark: str = "tshark",
    dns_port: int = 53,
) -> dict:
    source = Path(path)
    if not source.is_file():
        raise ValueError(f"PCAP file not found: {source}")
    if clock_uncertainty_ms is not None and clock_uncertainty_ms < 0:
        raise ValueError("clock uncertainty must be nonnegative")
    if not vantage or not clock_source:
        raise ValueError("capture vantage and clock source are required")
    if not 1 <= dns_port <= 65535:
        raise ValueError("DNS port must be between 1 and 65535")
    binary = shutil.which(tshark)
    if binary is None:
        raise ValueError("TShark is required for PCAP import")
    pcap_bytes = source.read_bytes()
    decoded = _run_tshark(pcap_bytes, "json", binary, dns_port)
    raw = _run_tshark(pcap_bytes, "jsonraw", binary, dns_port)
    if len(decoded) != len(raw):
        raise ValueError("TShark decoded/raw frame counts differ")
    pcap_digest = hashlib.sha256(pcap_bytes).hexdigest()
    frame_times = {}
    for packet in decoded:
        frame = packet["_source"]["layers"]["frame"]
        frame_times[int(frame["frame.number"])] = frame["frame.time_epoch"]
    events = []
    for decoded_packet, raw_packet in zip(decoded, raw):
        layers = decoded_packet["_source"]["layers"]
        raw_layers = raw_packet["_source"]["layers"]
        frame = layers["frame"]
        frame_number = int(frame["frame.number"])
        transport = "tcp" if "tcp" in layers else "udp" if "udp" in layers else None
        if transport is None:
            continue
        network = layers.get("ip") or layers.get("ipv6")
        if network is None:
            continue
        prefix = "ip" if "ip" in layers else "ipv6"
        src_ip = network[f"{prefix}.src"]
        dst_ip = network[f"{prefix}.dst"]
        ports = layers[transport]
        src_port = int(ports[f"{transport}.srcport"])
        dst_port = int(ports[f"{transport}.dstport"])
        tcp_stream = int(ports["tcp.stream"]) if transport == "tcp" else None
        refs = [frame_number]
        if transport == "tcp":
            refs = [int(value) for value in _as_list(layers.get("tcp.segments", {}).get("tcp.segment"))]
            if not refs:
                refs = [frame_number]
        for message_index, item in enumerate(_dns_raw_items(raw_layers.get("dns_raw"))):
            if not isinstance(item, list) or not item:
                raise ValueError(f"frame {frame_number}: invalid DNS raw field")
            packet_wire = bytes.fromhex(item[0].replace(":", ""))
            wire = packet_wire
            if transport == "tcp":
                if len(packet_wire) < 2:
                    raise ValueError(f"frame {frame_number}: incomplete TCP DNS length prefix")
                length = struct.unpack("!H", packet_wire[:2])[0]
                if length != len(packet_wire) - 2:
                    raise ValueError(f"frame {frame_number}: TCP DNS length mismatch")
                wire = packet_wire[2:]
            reassembled = transport == "tcp" and (
                len(refs) > 1 or len(packet_wire) > int(ports.get("tcp.len", 0))
            )
            event = {
                "event_id": f"pcap:{pcap_digest[:16]}:{frame_number}:{message_index}",
                "frame_number": frame_number,
                "frame_refs": refs,
                "message_index": message_index,
                "transport": transport,
                "tcp_stream": tcp_stream,
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "packet_time_original": frame["frame.time_epoch"],
                "observed_at_utc": _parse_time(frame["frame.time_epoch"], clock_offset_ms),
                "first_frame_at_utc": (
                    _parse_time(frame_times[min(refs)], clock_offset_ms)
                    if not reassembled or len(refs) > 1
                    else None
                ),
                "frame_refs_complete": not reassembled or len(refs) > 1,
                "time_semantics": "reassembly_completion" if reassembled else "packet",
                "dns_wire_b64": base64.b64encode(wire).decode("ascii"),
                "dns_wire_sha256": hashlib.sha256(wire).hexdigest(),
                "dns_bytes": len(wire),
            }
            try:
                message = dns.message.from_wire(wire)
                summary = summarize_wire(wire)
                event["dns_summary"] = summary
                event["dns_id"] = message.id
                event["is_response"] = bool(message.flags & dns.flags.QR)
                if message.question:
                    event["qname"] = message.question[0].name.canonicalize().to_text()
                    event["qtype"] = dns.rdatatype.to_text(message.question[0].rdtype)
                else:
                    event["qname"] = None
                    event["qtype"] = None
            except (dns.exception.DNSException, ValueError) as error:
                event["parse_error"] = f"{type(error).__name__}: {error}"
            events.append(event)
    events.sort(key=lambda event: (event["observed_at_utc"], event["frame_number"], event["message_index"]))
    transactions = _correlate(events)
    return {
        "kind": "pcap-dns-events",
        "schema_version": 1,
        "source": {
            "file": str(source),
            "sha256": pcap_digest,
            "vantage": vantage,
            "clock_source": clock_source,
            "clock_offset_ms": clock_offset_ms,
            "clock_uncertainty_ms": clock_uncertainty_ms,
            "tshark": subprocess.run([binary, "--version"], capture_output=True, text=True, check=True).stdout.splitlines()[0],
            "dns_port": dns_port,
        },
        "events": events,
        "transactions": transactions,
        "limits": [
            "A reassembled TCP DNS timestamp is its completion frame; first_frame_at_utc is null when TShark does not expose all segment frames.",
            "Client-side capture cannot reveal a recursive resolver's internal signature path, upstream cache, or validation decision.",
            "A TCP query after a UDP TC response is only a possible retry; shared IPs and NAT prevent causal identification from packets alone.",
            "Only plaintext DNS dissected by TShark is imported; encrypted DNS is out of scope.",
        ],
    }
