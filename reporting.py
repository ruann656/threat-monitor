"""Этап 4. Отчёт и визуализация.

Отчёт сохраняется в JSON и/или CSV, графики — в PNG:
  * top_attackers.png — топ внешних IP по числу событий в логе;
  * risk_levels.png — распределение угроз по уровням риска (блок А);
  * cvss_vulnerabilities.png — CVSS-баллы найденных уязвимостей.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path

import matplotlib
import pandas as pd

# Графики сохраняются в файл, окно не открывается — так скрипт работает
# и на сервере без графической среды.
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

from analysis import RISK_LEVELS, summarize_events  # noqa: E402
from settings import display_path  # noqa: E402

logger = logging.getLogger(__name__)

CSV_COLUMNS = [
    "risk_level", "risk_score", "type", "indicator", "title", "cvss",
    "events_in_logs", "alerts_count", "dns_queries", "vt_malicious",
    "vt_source", "reasons", "response",
]


def build_report(threats: list, ip_stats, log_stats: dict, vt_client,
                 vulners_client, settings, actions: dict,
                 events=None) -> dict:
    """Собирает отчёт в виде словаря (затем сохраняется в JSON/CSV).

    Блок data содержит данные, полученные от каждого источника: краткие
    сведения из лога Suricata, показатели VirusTotal по проверенным
    адресам и сведения Vulners о запрошенных CVE.
    """
    by_level = {level: 0 for level in RISK_LEVELS}
    for threat in threats:
        by_level[threat["risk"]["level"]] += 1
    top_ips = []
    for row in ip_stats.head(settings.chart_top).to_dict("records"):
        top_ips.append({
            "ip": str(row["ip"]),
            "alerts": int(row["alerts"]),
            "dns_queries": int(row["dns_queries"]),
            "total": int(row["total"]),
            "suspicious": bool(row["suspicious"]),
        })
    suricata_stats = dict(log_stats,
                          path=display_path(log_stats["path"]))
    return {
        "report": {
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "threat_monitor.py — автоматизированный мониторинг "
                    "и реагирование на угрозы",
            "description": "Угрозы найдены по логам Suricata и данным "
                           "VirusTotal и Vulners; для каждой рассчитана "
                           "оценка риска от 0 до 100.",
        },
        "sources": {
            "suricata": suricata_stats,
            "virustotal": vt_client.stats(),
            "vulners": vulners_client.stats(),
        },
        "data": {
            "suricata": (summarize_events(events)
                         if events is not None else {}),
            "virustotal": vt_client.collected(),
            "vulners": vulners_client.collected(),
        },
        "settings": settings.public_view(),
        "summary": {
            "threats_total": len(threats),
            "by_level": by_level,
            "blocked_ips": [threat["indicator"] for threat in threats
                            if "имитация блокировки IP"
                            in actions.get(threat["id"], [])],
            "notified": sum(1 for threat in threats
                            if "уведомление" in actions.get(threat["id"], [])),
        },
        "top_external_ips": top_ips,
        "threats": threats,
    }


def threats_to_rows(threats: list, actions: dict) -> list:
    """Разворачивает список угроз в плоские строки — по одной на угрозу
    (так угрозы удобно смотреть в CSV)."""
    rows = []
    for threat in threats:
        vt_data = threat.get("virustotal") or {}
        suricata = threat.get("suricata") or {}
        is_vulnerability = threat["type"] == "vulnerability"
        events_in_logs = alerts_count = dns_queries = ""
        if is_vulnerability:
            events_in_logs = suricata.get("events", "")
        else:
            alerts_count = suricata.get("alerts_count", "")
            dns_queries = suricata.get("dns_queries", "")
        vt_malicious = vt_data.get("malicious", "") if vt_data else ""
        vt_source = vt_data.get("source", "") if vt_data else ""
        rows.append({
            "risk_level": threat["risk"]["level"],
            "risk_score": threat["risk"]["score"],
            "type": "Уязвимость" if is_vulnerability else "IP-адрес",
            "indicator": threat["indicator"],
            "title": threat["title"],
            "cvss": threat.get("cvss", ""),
            "events_in_logs": events_in_logs,
            "alerts_count": alerts_count,
            "dns_queries": dns_queries,
            "vt_malicious": vt_malicious,
            "vt_source": vt_source,
            "reasons": "; ".join(threat["reasons"]),
            "response": ", ".join(actions.get(threat["id"], [])),
        })
    return rows


def save_report(report: dict, actions: dict, output_dir: Path,
                report_format: str) -> list:
    """Сохраняет отчёт в JSON и/или CSV.

    Returns:
        Список созданных файлов.
    """
    files = []
    if report_format in ("json", "both"):
        path = Path(output_dir) / "report.json"
        try:
            with open(path, "w", encoding="utf-8") as file:
                json.dump(report, file, ensure_ascii=False, indent=2)
            files.append(path)
        except OSError as error:
            logger.error("Не удалось сохранить отчёт %s: %s", path, error)
    if report_format in ("csv", "both"):
        path = Path(output_dir) / "report.csv"
        try:
            table = pd.DataFrame(threats_to_rows(report["threats"], actions),
                                 columns=CSV_COLUMNS)
            # utf-8-sig — чтобы Excel на Windows правильно показывал кириллицу
            table.to_csv(path, index=False, encoding="utf-8-sig")
            files.append(path)
        except OSError as error:
            logger.error("Не удалось сохранить отчёт %s: %s", path, error)
    for path in files:
        logger.info("Отчёт сохранён: %s", display_path(path))
    return files


def plot_top_ips(ip_stats, path: Path, risk_levels: dict) -> None:
    """График: топ внешних IP-адресов по числу событий в логе.

    Столбец каждого IP состоит из срабатываний сигнатур Suricata и
    DNS-запросов; в подписи указан уровень риска, если IP признан
    угрозой. Рисуются все IP, которые переданы в ip_stats (их число
    задаёт CHART_TOP при сборке отчёта).
    """
    data = ip_stats.iloc[::-1]  # первый в списке — сверху
    positions = list(range(len(data)))
    figure, axes = plt.subplots(figsize=(10, 5))
    axes.barh(positions, data["alerts"], color="#d62728",
              label="Срабатывания сигнатур Suricata")
    axes.barh(positions, data["dns_queries"], left=data["alerts"],
              color="#1f77b4", label="DNS-запросы")
    labels = []
    for ip in data["ip"]:
        level = risk_levels.get(ip)
        labels.append(f"{ip}  [{level}]" if level
                      else f"{ip}  (ниже порога)")
    axes.set_yticks(positions)
    axes.set_yticklabels(labels)
    if len(data):
        for position, total in zip(positions, data["total"]):
            axes.text(total + 1, position, str(total), va="center",
                      fontsize=10)
        axes.set_xlim(0, max(int(data["total"].max()) * 1.15, 1))
    else:
        axes.text(0.5, 0.5, "В логе нет внешних IP-адресов",
                  ha="center", va="center", transform=axes.transAxes)
    axes.set_xlabel("Число событий в логе Suricata")
    axes.set_title(f"Топ-{len(data)} внешних IP-адресов "
                   "по числу событий")
    axes.legend(loc="lower right")
    axes.grid(axis="x", alpha=0.3)
    figure.tight_layout()
    figure.savefig(path, dpi=120)
    plt.close(figure)


def plot_risk_levels(threats: list, path: Path) -> None:
    """График: распределение угроз по уровням риска (блок А).

    Для каждого уровня показано отдельно число IP-адресов и число
    уязвимостей.
    """
    levels = list(RISK_LEVELS)
    ip_counts = [sum(1 for item in threats
                     if item["risk"]["level"] == level
                     and item["type"] == "ip_address")
                 for level in levels]
    cve_counts = [sum(1 for item in threats
                      if item["risk"]["level"] == level
                      and item["type"] == "vulnerability")
                  for level in levels]
    positions = list(range(len(levels)))
    figure, axes = plt.subplots(figsize=(8, 5))
    bars_ip = axes.bar([p - 0.2 for p in positions], ip_counts, width=0.4,
                       color="#1f77b4", label="IP-адреса")
    bars_cve = axes.bar([p + 0.2 for p in positions], cve_counts, width=0.4,
                        color="#ff7f0e", label="Уязвимости")
    for bars in (bars_ip, bars_cve):
        for bar in bars:
            if bar.get_height() > 0:
                axes.text(bar.get_x() + bar.get_width() / 2,
                          bar.get_height() + 0.05,
                          str(int(bar.get_height())),
                          ha="center", va="bottom")
    axes.set_xticks(positions)
    axes.set_xticklabels([level.capitalize() for level in levels])
    axes.set_ylabel("Число угроз")
    axes.set_title("Распределение угроз по уровням риска")
    axes.yaxis.get_major_locator().set_params(integer=True)
    axes.set_ylim(0, max(ip_counts + cve_counts + [1]) * 1.25)
    axes.legend()
    axes.grid(axis="y", alpha=0.3)
    figure.tight_layout()
    figure.savefig(path, dpi=120)
    plt.close(figure)


def plot_cvss(threats: list, path: Path, threshold: float) -> None:
    """График: CVSS-баллы найденных уязвимостей и линия порога."""
    vulnerabilities = sorted(
        (item for item in threats if item["type"] == "vulnerability"),
        key=lambda item: (item["cvss"], item["indicator"]))
    positions = list(range(len(vulnerabilities)))
    colors = ["#d62728" if item["origin"] == "suricata" else "#1f77b4"
              for item in vulnerabilities]
    figure, axes = plt.subplots(
        figsize=(10, max(3.5, 0.5 * len(vulnerabilities) + 1.5)))
    bars = axes.barh(positions, [item["cvss"] for item in vulnerabilities],
                     color=colors)
    axes.set_yticks(positions)
    axes.set_yticklabels([item["indicator"] for item in vulnerabilities])
    for bar, item in zip(bars, vulnerabilities):
        axes.text(bar.get_width() + 0.1,
                  bar.get_y() + bar.get_height() / 2, str(item["cvss"]),
                  va="center", fontsize=10)
    threshold_line = axes.axvline(threshold, color="gray", linestyle="--",
                                  label=f"Порог CVSS {threshold}")
    axes.set_xlim(0, 10.5)
    axes.set_xlabel("CVSS-балл")
    axes.set_title("Найденные уязвимости и их CVSS-баллы")
    # Легенда вынесена под график, чтобы не перекрывать столбцы.
    axes.legend(handles=[
        Patch(color="#d62728", label="Попытка эксплуатации в логах Suricata"),
        Patch(color="#1f77b4", label="Только бюллетень Vulners"),
        threshold_line,
    ], loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=3)
    axes.grid(axis="x", alpha=0.3)
    figure.tight_layout()
    figure.savefig(path, dpi=120, bbox_inches="tight")
    plt.close(figure)


def build_charts(report: dict, output_dir: Path, settings) -> list:
    """Строит все графики. Возвращает список созданных PNG-файлов."""
    threats = report["threats"]
    ip_stats = pd.DataFrame(report["top_external_ips"],
                            columns=["ip", "alerts", "dns_queries", "total"])
    risk_levels = {item["indicator"]: item["risk"]["level"]
                   for item in threats if item["type"] == "ip_address"}
    charts = [
        ("top_attackers.png",
         lambda path: plot_top_ips(ip_stats, path, risk_levels)),
        ("risk_levels.png", lambda path: plot_risk_levels(threats, path)),
        ("cvss_vulnerabilities.png",
         lambda path: plot_cvss(threats, path, settings.cvss_threshold)),
    ]
    files = []
    for name, draw in charts:
        path = Path(output_dir) / name
        try:
            draw(path)
            files.append(path)
            logger.info("График сохранён: %s", display_path(path))
        except Exception as error:  # график не должен обрывать отчёт
            logger.error("Не удалось построить график %s: %s", name, error)
    return files
