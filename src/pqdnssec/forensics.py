"""Join packet and resolver-log observations without inferring hidden behavior."""

from __future__ import annotations

from collections import Counter
from datetime import datetime


ANSWER_MESSAGES = {
    "Answer",
    "Question answered from packet cache",
    "TCP question answered from packet cache",
}
CACHE_HIT_MESSAGES = ANSWER_MESSAGES - {"Answer"}


def _difference_ms(left: str, right: str) -> float:
    return round(
        abs((datetime.fromisoformat(left) - datetime.fromisoformat(right)).total_seconds()) * 1000,
        3,
    )


def join_evidence(pcap: dict, recursor_log: dict, window_ms: float = 1000) -> dict:
    if pcap.get("kind") != "pcap-dns-events":
        raise ValueError("expected a PCAP DNS event file")
    if recursor_log.get("kind") != "powerdns-recursor-log-events":
        raise ValueError("expected a PowerDNS Recursor log event file")
    if pcap["source"]["vantage"] not in ("client", "resolver-downstream"):
        raise ValueError("only client or resolver-downstream PCAP can join client answer logs")
    if window_ms < 0:
        raise ValueError("join window must be nonnegative")
    address = recursor_log["source"]["resolver_address"]
    pcap_uncertainty = pcap["source"].get("clock_uncertainty_ms")
    log_uncertainty = recursor_log["source"].get("clock_uncertainty_ms")
    uncertainty_known = pcap_uncertainty is not None and log_uncertainty is not None
    effective_window = window_ms + (pcap_uncertainty or 0) + (log_uncertainty or 0)
    responses = [
        event
        for event in pcap["events"]
        if event.get("is_response") and event.get("qname") and event["src_ip"] == address
    ]
    links = []
    for log_event in recursor_log["events"]:
        if log_event["message"] not in ANSWER_MESSAGES:
            continue
        link = {
            "log_event_id": log_event["event_id"],
            "log_message": log_event["message"],
            "reported_cache_hit": log_event["message"] in CACHE_HIT_MESSAGES,
            "status": "unmatched",
        }
        if not all(
            log_event.get(field)
            for field in ("qname", "qtype", "transport", "client_ip", "client_port")
        ):
            link["status"] = "insufficient_log_fields"
            links.append(link)
            continue
        candidates = [
            event
            for event in responses
            if event["qname"] == log_event["qname"]
            and event["qtype"] == log_event["qtype"]
            and event["transport"] == log_event["transport"]
            and event["dst_ip"] == log_event["client_ip"]
            and event["dst_port"] == log_event["client_port"]
            and _difference_ms(event["observed_at_utc"], log_event["observed_at_utc"])
            <= effective_window
        ]
        if len(candidates) == 1:
            event = candidates[0]
            link.update(
                status="matched",
                pcap_event_id=event["event_id"],
                clock_delta_ms=_difference_ms(event["observed_at_utc"], log_event["observed_at_utc"]),
                clock_uncertainty_known=uncertainty_known,
            )
            if log_event["rcode"] is not None:
                link["rcode_comparison"] = {
                    "reported": log_event["rcode"],
                    "wire": event["dns_summary"]["rcode"],
                    "same": log_event["rcode"] == event["dns_summary"]["rcode"],
                }
        elif len(candidates) > 1:
            link.update(status="ambiguous", pcap_event_ids=[e["event_id"] for e in candidates])
        links.append(link)
    use_counts = Counter(
        item["pcap_event_id"] for item in links if item["status"] == "matched"
    )
    for item in links:
        if item["status"] == "matched" and use_counts[item["pcap_event_id"]] > 1:
            item["status"] = "ambiguous"
            item["reason"] = "multiple log answers match the same packet response"
            item["pcap_event_ids"] = [item.pop("pcap_event_id")]
    matched_pcap_ids = {
        item["pcap_event_id"] for item in links if item["status"] == "matched"
    }
    timeline = []
    reported_answer_state_changes = []
    previous_states = {}
    for event in pcap["events"]:
        timeline.append(
            {
                "at": event["observed_at_utc"],
                "source_kind": "pcap",
                "event_id": event["event_id"],
                "qname": event.get("qname"),
                "qtype": event.get("qtype"),
                "observation": (
                    event["dns_summary"]["rcode"] if event.get("is_response") else "query"
                ) if "dns_summary" in event else "unparsed_dns",
            }
        )
    for event in recursor_log["events"]:
        timeline.append(
            {
                "at": event["observed_at_utc"],
                "source_kind": "recursor_log",
                "event_id": event["event_id"],
                "qname": event.get("qname"),
                "qtype": event.get("qtype"),
                "observation": event["message"],
                "validation_state_reported": event["validation_state_reported"],
            }
        )
        if event["message"] != "Answer" or not event["qname"] or not event["client_ip"]:
            continue
        key = (event["qname"], event["qtype"], event["client_ip"])
        previous = previous_states.get(key)
        current = event["validation_state_reported"]
        if previous is not None and current is not None and previous[0] != current:
            reported_answer_state_changes.append(
                {
                    "at": event["observed_at_utc"],
                    "qname": event["qname"],
                    "qtype": event["qtype"],
                    "client_ip": event["client_ip"],
                    "before": previous[0],
                    "after": current,
                    "before_event_id": previous[1],
                    "after_event_id": event["event_id"],
                    "before_client_port": previous[2],
                    "after_client_port": event["client_port"],
                }
            )
        if current is not None:
            previous_states[key] = (current, event["event_id"], event["client_port"])
    timeline.sort(key=lambda item: (item["at"], item["source_kind"], item["event_id"]))
    return {
        "kind": "joined-dns-forensics",
        "schema_version": 1,
        "sources": {
            "pcap_sha256": pcap["source"]["sha256"],
            "recursor_log_sha256": recursor_log["source"]["sha256"],
            "resolver_id": recursor_log["source"]["resolver_id"],
        },
        "join_window_ms": window_ms,
        "clock_uncertainty_known": uncertainty_known,
        "links": links,
        "reported_packet_cache_hits": [
            link for link in links if link["reported_cache_hit"]
        ],
        "unmatched_pcap_response_ids": [
            event["event_id"] for event in responses if event["event_id"] not in matched_pcap_ids
        ],
        "reported_answer_state_changes": reported_answer_state_changes,
        "timeline": timeline,
        "limits": [
            "A matched log line is a correlation of two observations, not proof of the resolver's cryptographic path.",
            "PowerDNS may log an underlying NOERROR answer with Bogus validation while emitting SERVFAIL to the client; retain both rcodes.",
            "Packet-cache hit messages are resolver-reported events; corroborate them with counter changes and packet evidence.",
            "Successive per-answer validationState values do not establish a persistent zone state, key rollover, or cache event.",
            "An absent log or upstream packet cannot prove a cache hit or skipped validation.",
            "Clock uncertainty is unknown unless supplied for both sources; event ordering across hosts may be uncertain.",
        ],
    }
