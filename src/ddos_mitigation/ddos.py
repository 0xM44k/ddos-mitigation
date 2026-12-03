"""Volumetric replay checks.

The default control is a per-source rate limit inside the simulator.
An aggregate spike becomes an alert, not a block of every address.
"""

from __future__ import annotations

from typing import Any

from ddos_mitigation.types import Packet, Proposal
from ddos_mitigation.window import RateTable


def detect(packets: list[Packet], config: dict[str, Any]) -> tuple[list[Proposal], dict[str, object]]:
    options = config["ddos"]
    sources = RateTable(options["window_seconds"], options["max_sources"])
    aggregate = RateTable(options["window_seconds"], 1)
    proposals: list[Proposal] = []
    flagged: set[str] = set()
    observed_excess = 0
    aggregate_alerted = False
    syn_packets = 0
    udp_packets = 0
    for packet in packets:
        total = aggregate.add(packet.timestamp, "*")
        if total > options["aggregate_pps"] and not aggregate_alerted:
            aggregate_alerted = True
            proposals.append(
                Proposal(
                    detector="ddos",
                    action="alert",
                    target="aggregate",
                    severity="high",
                    reason="aggregate packet rate exceeded the window threshold",
                    evidence={"packets": total},
                )
            )
        source = packet.src_ip
        if packet.ip_proto == 17:
            udp_packets += 1
        if packet.tcp_flags is not None and packet.tcp_flags & 0x02 and not packet.tcp_flags & 0x10:
            syn_packets += 1
        if source is None or packet.ip_proto is None:
            continue
        rate = sources.add(packet.timestamp, source)
        if rate > options["source_pps"]:
            observed_excess += 1
            if source in flagged:
                continue
            flagged.add(source)
            action = "block_ip" if options["mode"] == "block_ip" else "rate_limit"
            proposals.append(
                Proposal(
                    detector="ddos",
                    action=action,
                    target=source,
                    severity="high",
                    reason="source packet rate exceeded the window threshold",
                    ttl_seconds=float(options["block_ttl_seconds"]),
                    pps=float(options["source_pps"]),
                    evidence={"packets_in_window": rate, "mode": options["mode"], "vector": "syn" if syn_packets else "other"},
                )
            )
    collateral = len(flagged) > int(options.get("collateral_source_limit", 30))
    if collateral:
        for proposal in proposals:
            if proposal.action in {"rate_limit", "block_ip"}:
                proposal.action = "alert"
                proposal.reason = "collateral safeguard: too many sources to enforce automatically"
    return proposals, {
        "tracking_truncated": sources.truncated,
        "observed_excess_including_allowlist": observed_excess,
        "flagged_sources": sorted(flagged),
        "aggregate_alert": aggregate_alerted,
        "syn_packets": syn_packets,
        "udp_packets": udp_packets,
        "collateral_safeguard": collateral,
    }
