#!/usr/bin/env python3
import argparse
import asyncio
import logging
import os

# Используем относительные импорты, так как мы внутри пакета src
from .suricata import SuricataParser
from .external import ThreatIntelClient
from .scoring import correlate
from .report import save_report, save_charts

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

async def main():
    parser = argparse.ArgumentParser(description="Мониторинг угроз (DevSecOps)")
    parser.add_argument("--logs", default="src/suricata.json", help="Путь к файлу логов")
    parser.add_argument("--cvss-threshold", type=float, default=0.0, help="Минимальный порог CVSS")
    parser.add_argument("--format", choices=["json", "csv"], default="json", help="Формат отчета")
    parser.add_argument("--output", default="reports", help="Папка для отчетов")
    args = parser.parse_args()

    logging.info("Запуск анализа...")
    
    # 1. Сбор данных
    parser_logs = SuricataParser(os.path.dirname(args.logs) or ".")
    logs = [x.model_dump(mode="json") for x in parser_logs.load_logs(os.path.basename(args.logs))]
    
    # 2. Обогащение (API или мок) - используем await для асинхронного клиента
    client = ThreatIntelClient()
    ips = sorted({x["src_ip"] for x in logs})
    intel = {}
    for ip in ips:
        d = await client.get_ip_reputation(ip)
        if d:
            intel[ip] = d.model_dump(mode="json")
    
    # 3. Анализ и корреляция
    threats = correlate(logs, intel)
    if args.cvss_threshold > 0:
        threats = [t for t in threats if t["cvss"] >= args.cvss_threshold]

    # 4. Реагирование
    for t in threats:
        if t["action"]["block"]:
            logging.warning(f"[BLOCK] IP {t['ip']} заблокирован (score: {t['risk_score']})")
        elif t["action"]["notify"]:
            logging.info(f"[NOTIFY] Уведомление для IP {t['ip']}")

    # 5. Отчетность
    os.makedirs(args.output, exist_ok=True)
    save_report(threats, args.output)
    save_charts(threats, args.output)
    logging.info("✅ Анализ завершен.")

if __name__ == "__main__":
    asyncio.run(main())
