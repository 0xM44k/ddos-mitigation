# DDoS mitigation

Replays a PCAP and rate-limits a source that exceeds the configured packet rate. Allowlisted addresses are left alone. If too many sources cross the line together, the tool records an alert instead of a limit. Telemetry is one JSON object per line. Nothing is sent, and the host firewall is not changed.

| Capture | Packets | Rate limits |
| --- | ---: | --- |
| Wireshark `dns.cap` | 38 | none |
| HTTP small-file example | 43 | none |

```text
python -m ddos_mitigation demo.pcap --config configs/lab.json --telemetry telemetry.jsonl --out report.json
python -m pytest
```

Set `PYTHONPATH=src` if the package is not installed.
