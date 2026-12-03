import json
from pathlib import Path

from ddos_mitigation.cli import main
from ddos_mitigation.config import load_config
from ddos_mitigation.errors import ConfigError
from ddos_mitigation.demo import demo_frames
from ddos_mitigation.pcap import write_pcap
from ddos_mitigation.run import inspect


ROOT = Path(__file__).resolve().parents[1]


def test_flood_is_rate_limited_and_logged(tmp_path):
    pcap = tmp_path / "demo.pcap"
    write_pcap(pcap, demo_frames())
    config = load_config(ROOT / "configs" / "lab.json")
    report = inspect(pcap, config, reader="native")
    assert "203.0.113.20" in report["enforcement"]["active_rates"]
    assert "127.0.0.1" not in report["enforcement"]["active_rates"]
    assert report["enforcement"]["executed"] is False
    telemetry = tmp_path / "ddos.jsonl"
    out = tmp_path / "ddos.json"
    assert main([str(pcap), "--config", str(ROOT / "configs" / "lab.json"), "--reader", "native", "--out", str(out), "--telemetry", str(telemetry)]) == 0
    body = json.loads(out.read_text(encoding="utf-8"))
    lines = [json.loads(line) for line in telemetry.read_text(encoding="utf-8").splitlines()]
    assert any(line["event"] == "simulation" and line["executed"] is False for line in lines)
    assert any(line["target"] == "203.0.113.20" and line["accepted"] for line in lines)
    assert body["tool"] == "ddos_mitigation"


def test_live_capture_is_refused(tmp_path):
    path = tmp_path / "live.json"
    path.write_text('{"live_capture": true}\n', encoding="utf-8")
    try:
        load_config(path)
    except ConfigError as exc:
        assert "not available" in str(exc)
    else:
        raise AssertionError("live capture was accepted")
