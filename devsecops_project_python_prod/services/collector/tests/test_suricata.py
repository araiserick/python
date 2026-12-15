import json

from src.suricata import SuricataParser


def test_parse_valid_line(tmp_path):
    parser = SuricataParser(str(tmp_path))
    line = json.dumps(
        {
            "timestamp": "2026-12-12T10:00:00",
            "src_ip": "1.2.3.4",
            "dest_ip": "5.6.7.8",
            "alert": {"signature": "Test", "category": "Test"},
        }
    )
    log = parser.parse_line(line)
    assert log.src_ip == "1.2.3.4"
    assert log.signature == "Test"


def test_load_logs_generates_mock(tmp_path):
    parser = SuricataParser(str(tmp_path))
    logs = parser.load_logs()
    assert len(logs) == 20
    assert (tmp_path / "suricata.json").exists()
