from pathlib import Path

from ddos_mitigation.config import load_config
from ddos_mitigation.demo import demo_frames
from ddos_mitigation.pcap import write_pcap
from ddos_mitigation.run import inspect


def test_many_sources_become_alerts_instead_of_limits(tmp_path):
    pcap = tmp_path / "demo.pcap"
    write_pcap(pcap, demo_frames())
    config = load_config(Path(__file__).resolve().parents[1] / "configs" / "lab.json")
    config["ddos"]["collateral_source_limit"] = 0
    report = inspect(pcap, config, reader="native")
    assert report["details"]["collateral_safeguard"] is True
    assert report["enforcement"]["active_rates"] == {}
    assert report["details"]["udp_packets"] > 0
