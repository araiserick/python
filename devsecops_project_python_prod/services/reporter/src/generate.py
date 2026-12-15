"""Полный пайплайн. Запуск: python -m src.generate --collector-url http://localhost:8000"""
import argparse
import logging

import httpx

from .analyzer import correlate
from .report import save_report, save_charts

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("reporter")


def _mock_data():
    """Демонстрационные данные, покрывающие все уровни риска (Блок Б: fallback)."""
    profile = [
        ("192.168.1.10", 9.1, 12, 8),   # critical
        ("198.51.100.4", 8.8, 6, 5),    # critical
        ("10.0.0.5", 7.0, 2, 6),        # high
        ("172.16.0.22", 5.0, 1, 5),     # medium
        ("203.0.113.7", 3.0, 0, 4),     # low
    ]
    logs = [{"src_ip": ip} for ip, _, _, n in profile for _ in range(n)]
    intel = {ip: {"cvss": c, "malicious_count": m} for ip, c, m, _ in profile}
    return logs, intel


def fetch_collector(url: str, timeout: int = 10):
    """Блок Б: ошибки источника не роняют скрипт — fallback на mock."""
    try:
        with httpx.Client(timeout=timeout) as c:
            logs = c.get(f"{url}/api/v1/logs").json()
            ips = sorted({x["src_ip"] for x in logs})
            intel = {ip: c.get(f"{url}/api/v1/ip/{ip}").json() for ip in ips}
        log.info("Данные из collector: %d логов, %d IP", len(logs), len(ips))
        return logs, intel
    except Exception as e:
        log.warning("Collector недоступен (%s) — используем demo-данные", e)
        return _mock_data()


def main():
    ap = argparse.ArgumentParser(description="Threat report generator")
    ap.add_argument("--collector-url", default="http://localhost:8000")
    ap.add_argument("--output-dir", default="reports")
    ap.add_argument("--format", choices=["json", "csv"], default="json")
    ap.add_argument("--cvss-threshold", type=float, default=0.0)
    args = ap.parse_args()

    logs, intel = fetch_collector(args.collector_url)
    threats = correlate(logs, intel)
    threats = [t for t in threats if t["cvss"] >= args.cvss_threshold]

    for t in threats:
        a = t["action"]
        if a["block"]:
            log.warning("[BLOCK] IP %s заблокирован (уровень=%s, score=%s)", t["ip"], t["risk_level"], t["risk_score"])
        elif a["notify"]:
            log.info("[NOTIFY] Уведомление по IP %s (уровень=%s)", t["ip"], t["risk_level"])
        else:
            log.info("[LOG] IP %s в журнал (уровень=%s)", t["ip"], t["risk_level"])

    rp = save_report(threats, args.output_dir, args.format)
    charts = save_charts(threats, args.output_dir)
    log.info("Отчёт: %s", rp)
    for ch in charts:
        log.info("График: %s", ch)


if __name__ == "__main__":
    main()
