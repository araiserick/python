import json
import logging
import random
from datetime import datetime
from pathlib import Path

from .models import SuricataLog

logger = logging.getLogger(__name__)


class SuricataParser:
    def __init__(self, logs_path: str):
        self.logs_path = Path(logs_path)
        self.logs_path.mkdir(parents=True, exist_ok=True)

    def parse_line(self, line: str) -> SuricataLog:
        data = json.loads(line)
        return SuricataLog(
            timestamp=datetime.fromisoformat(data["timestamp"]),
            src_ip=data["src_ip"],
            dest_ip=data["dest_ip"],
            src_port=data.get("src_port"),
            dest_port=data.get("dest_port"),
            signature=data.get("alert", {}).get("signature", "Unknown"),
            category=data.get("alert", {}).get("category", "Unknown"),
        )

    def load_logs(self, filename: str = "suricata.json") -> list[SuricataLog]:
        filepath = self.logs_path / filename
        if not filepath.exists():
            self.generate_mock_logs(filename)

        logs = []
        with open(filepath) as f:
            for line in f:
                try:
                    logs.append(self.parse_line(line.strip()))
                except Exception as e:
                    logger.warning(f"Skipping invalid line: {e}")
        return logs

    def generate_mock_logs(self, filename: str = "suricata.json", count: int = 20):
        filepath = self.logs_path / filename
        ips = ["192.168.1.10", "10.0.0.5", "172.16.0.22"]
        sigs = ["ET TROJAN Known Bad IP", "ET SCAN Suspicious DNS", "ET EXPLOIT CVE-2023-1234"]
        cats = ["Trojan Activity", "Attempted Information Leak", "Exploit Attempt"]

        with open(filepath, "w") as f:
            for _ in range(count):
                log = {
                    "timestamp": datetime.now().isoformat(),
                    "src_ip": random.choice(ips),
                    "dest_ip": "10.10.10.10",
                    "src_port": random.randint(1024, 65535),
                    "dest_port": 443,
                    "alert": {"signature": random.choice(sigs), "category": random.choice(cats)},
                }
                f.write(json.dumps(log) + "\n")
