"""Сохранение report.json/csv + графиков .png (Этап 4 + Блок А)."""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd


def save_report(threats: list[dict], out_dir: str = "reports", fmt: str = "json") -> str:
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    df = pd.DataFrame(threats)
    if fmt == "csv":
        path = Path(out_dir) / "report.csv"
        df.to_csv(path, index=False)
    else:
        path = Path(out_dir) / "report.json"
        path.write_text(json.dumps(threats, indent=2, ensure_ascii=False))
    return str(path)


def save_charts(threats: list[dict], out_dir: str = "reports") -> list[str]:
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    df = pd.DataFrame(threats)
    paths = []

    # График 1: топ-5 IP по risk score
    top = df.nlargest(5, "risk_score")
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.bar(top["ip"], top["risk_score"], color="#d9534f")
    ax.set_title("Top-5 IP by Risk Score")
    ax.set_ylabel("Risk Score")
    ax.tick_params(axis="x", rotation=30)
    fig.tight_layout()
    p1 = Path(out_dir) / "top_ips.png"
    fig.savefig(p1, dpi=120)
    plt.close(fig)
    paths.append(str(p1))

    # График 2: распределение по уровням риска (Блок А)
    order = ["low", "medium", "high", "critical"]
    counts = df["risk_level"].value_counts().reindex(order, fill_value=0)
    colors = ["#5cb85c", "#f0ad4e", "#d9534f", "#8b0000"]
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.bar(counts.index, counts.values, color=colors)
    ax.set_title("Threats by Risk Level")
    ax.set_ylabel("Count")
    fig.tight_layout()
    p2 = Path(out_dir) / "risk_distribution.png"
    fig.savefig(p2, dpi=120)
    plt.close(fig)
    paths.append(str(p2))
    return paths
