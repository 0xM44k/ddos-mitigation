# DDoS mitigation

This replays a capture and watches how fast each source sends.

A source over `source_pps` (50 by default, in a 1 second window) gets a rate-limit proposal. The proposal is text in the report. It is not installed on the host. Addresses on the allowlist are left alone. The lab allowlist is `127.0.0.1/32`. SYN packets are counted from the SYN flag without ACK. UDP is IP protocol 17.

If more sources trip than `collateral_source_limit` (30 when the key is left out), those rate limits are rewritten as alerts. A wide event should not turn into a limit on every talker. An aggregate rate above `aggregate_pps` (5000) is an alert on its own.

Nothing is sent. The host firewall is not changed. A config with `live_capture` set to true is rejected.

Public captures, replayed with the native reader:

| Capture | Packets | Rate limits |
| --- | ---: | --- |
| Wireshark `dns.cap` | 38 | none |
| HTTP small-file example | 43 | none |

`dns.cap` is from the Wireshark sample captures: https://wiki.wireshark.org/SampleCaptures. The HTTP file is "HTTP - Small File.pcap" from the BruteShark examples: https://github.com/odedshimon/BruteShark/tree/master/Pcap_Examples. Where the files came from is also in `data/SOURCES.md`.

```text
python -m ddos_mitigation demo.pcap --config configs/lab.json --telemetry telemetry.jsonl --out report.json
python -m pytest
```

Set `PYTHONPATH=src` if the package is not installed. Telemetry is one JSON object per line, and `executed` is false on every line.
