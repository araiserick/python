import json
import logging
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from pathlib import Path

logger = logging.getLogger(__name__)

def save_report(threats: list[dict], output_dir: str) -> str:
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    json_path = Path(output_dir) / "threat_report.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(threats, f, indent=2, ensure_ascii=False)
    
    csv_path = Path(output_dir) / "threat_report.csv"
    if threats:
        pd.DataFrame(threats).to_csv(csv_path, index=False, encoding="utf-8")
    logger.info(f"Отчет сохранен: {json_path}, {csv_path}")
    return str(json_path)

def save_charts(threats: list[dict], output_dir: str) -> list[str]:
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    charts = []
    if not threats: return charts
    df = pd.DataFrame(threats)
    
    # График 1: Распределение по уровням риска (Блок А)
    plt.figure(figsize=(8, 5))
    sns.countplot(data=df, x="risk_level", order=["critical", "high", "medium", "low"], palette="Reds_r")
    plt.title("Распределение угроз по уровням риска")
    plt.savefig(Path(output_dir) / "risk_distribution.png")
    plt.close()
    charts.append("risk_distribution.png")
    
    # График 2: Топ-5 IP (Базовое задание)
    plt.figure(figsize=(8, 5))
    top_ips = df.nlargest(5, "event_count")
    sns.barplot(data=top_ips, x="event_count", y="ip", palette="Blues_r")
    plt.title("Топ-5 подозрительных IP")
    plt.savefig(Path(output_dir) / "top_ips.png")
    plt.close()
    charts.append("top_ips.png")
    
    logger.info(f"Графики сохранены: {charts}")
    return charts
