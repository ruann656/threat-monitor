"""Этап 2. Анализ данных и оценка риска (задание повышенной сложности,
блок А).

Логика поиска угроз:
  1. Подозрительный IP-адрес — внешний адрес, от которого в логах
     Suricata много срабатываний сигнатур (сканирование, подбор паролей,
     попытки эксплуатации) или много DNS-запросов (флуд).
  2. Опасная уязвимость — CVE с CVSS-баллом не ниже порога. Номера CVE
     берутся из названий сигнатур Suricata и из свежих бюллетеней
     Vulners, а сведения о них — из API Vulners.

Корреляция источников идёт по общим признакам:
  * IP-адрес — события в логах Suricata + репутация в VirusTotal;
  * номер CVE — события в логах Suricata + CVSS-балл в Vulners.
"""
from __future__ import annotations

import logging
import re
import textwrap

import pandas as pd

from data_sources import EVENT_COLUMNS, is_internal_ip

logger = logging.getLogger(__name__)

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

LEVEL_CRITICAL = "критический"
LEVEL_HIGH = "высокий"
LEVEL_MEDIUM = "средний"
LEVEL_LOW = "низкий"
RISK_LEVELS = (LEVEL_CRITICAL, LEVEL_HIGH, LEVEL_MEDIUM, LEVEL_LOW)


def events_to_dataframe(events) -> pd.DataFrame:
    """Собирает список событий в DataFrame pandas.

    Отсутствующие поля заменяются на None, чтобы колонки всегда были
    на месте — даже если событий нет совсем.
    """
    frame = pd.DataFrame(list(events))
    for column in EVENT_COLUMNS:
        if column not in frame.columns:
            frame[column] = None
    return frame[EVENT_COLUMNS]


def rank_external_ips(events) -> pd.DataFrame:
    """Считает для каждого внешнего IP-адреса число срабатываний
    сигнатур и DNS-запросов в логах.

    Returns:
        DataFrame с колонками ip, alerts, dns_queries, total,
        отсортированный по убыванию числа событий.
    """
    frame = events_to_dataframe(events)
    alerts = frame[frame["event_type"] == "alert"]
    dns_queries = frame[(frame["event_type"] == "dns")
                        & (frame["dns_type"] == "query")]
    alerts_by_ip = alerts["src_ip"].dropna().value_counts().to_dict()
    dns_by_ip = dns_queries["src_ip"].dropna().value_counts().to_dict()
    rows = []
    for ip in sorted(set(alerts_by_ip) | set(dns_by_ip)):
        if not is_internal_ip(ip):
            rows.append({"ip": ip, "alerts": alerts_by_ip.get(ip, 0),
                         "dns_queries": dns_by_ip.get(ip, 0)})
    stats = pd.DataFrame(rows, columns=["ip", "alerts", "dns_queries"])
    stats["total"] = stats["alerts"] + stats["dns_queries"]
    return stats.sort_values(["total", "ip"],
                             ascending=[False, True]).reset_index(drop=True)


def summarize_events(events) -> dict:
    """Краткие сведения о прочитанном логе Suricata.

    Попадает в отчёт как данные источника «Логи Suricata».
    """
    frame = events_to_dataframe(events)
    alerts = frame[frame["event_type"] == "alert"]
    timestamps = frame["timestamp"].dropna().astype(str)
    targets = sorted({str(target) for target in alerts["dest_ip"].dropna()})
    return {
        "events_total": int(len(frame)),
        "alerts_total": int(len(alerts)),
        "by_type": {str(event_type): int(count) for event_type, count in
                    frame["event_type"].value_counts().items()},
        "time_range": ({"first": str(timestamps.min()),
                        "last": str(timestamps.max())}
                       if len(timestamps) else None),
        "external_ips": int(len(rank_external_ips(events))),
        "top_signatures": [{"signature": str(name), "events": int(count)}
                           for name, count in
                           alerts["signature"].dropna().value_counts()
                           .head(5).items()],
        "alert_targets": targets,
    }


def detect_suspicious_ips(events, alert_threshold: int,
                          dns_threshold: int) -> pd.DataFrame:
    """Находит подозрительные внешние IP-адреса в логах Suricata.

    IP считается подозрительным, если число срабатываний сигнатур не
    меньше alert_threshold или число DNS-запросов не меньше
    dns_threshold.

    Returns:
        Статистика по всем внешним IP (см. rank_external_ips) с колонкой
        suspicious — обнаружена ли угроза.
    """
    stats = rank_external_ips(events)
    stats["suspicious"] = ((stats["alerts"] >= alert_threshold)
                           | (stats["dns_queries"] >= dns_threshold))
    return stats


def _as_int(value):
    """Целое число из поля события; если поле испорчено — None."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def describe_ip(events, ip: str) -> dict:
    """Собирает подробности об одном IP-адресе для отчёта."""
    frame = events_to_dataframe(events)
    ip_events = frame[frame["src_ip"] == ip]
    alerts = ip_events[ip_events["event_type"] == "alert"]
    dns_queries = ip_events[(ip_events["event_type"] == "dns")
                            & (ip_events["dns_type"] == "query")]
    signatures = alerts["signature"].dropna()
    severities = [value for value in map(_as_int, alerts["severity"].dropna())
                  if value is not None]
    ports = set(map(_as_int, alerts["dest_port"].dropna()))
    domains = dns_queries["dns_rrname"].dropna()
    return {
        "alerts_count": int(len(alerts)),
        "max_severity": min(severities) if severities else None,
        "top_signatures": [f"{name} — {count}" for name, count in
                           signatures.value_counts().head(3).items()],
        "target_ports": sorted(port for port in ports if port is not None),
        "targets": sorted({str(target)
                           for target in alerts["dest_ip"].dropna()}),
        "http_requests": sorted({str(url)
                                 for url in alerts["http_url"].dropna()})[:3],
        "cves": sorted({cve.upper() for signature in signatures
                        for cve in CVE_PATTERN.findall(str(signature))}),
        "dns_queries": int(len(dns_queries)),
        "unique_domains": int(domains.nunique()),
        "example_domains": [str(name) for name in domains.head(3)],
    }


def extract_cves(events) -> dict:
    """Находит номера CVE в названиях сигнатур Suricata.

    Returns:
        Словарь «CVE → сведения», где events — число срабатываний,
        src_ips — адреса, с которых шли атаки, signatures — сигнатуры.
    """
    frame = events_to_dataframe(events)
    alerts = frame[frame["event_type"] == "alert"]
    found = {}
    for signature, group in alerts.groupby("signature"):
        for cve_id in set(CVE_PATTERN.findall(str(signature).upper())):
            entry = found.setdefault(
                cve_id, {"events": 0, "src_ips": set(), "signatures": []})
            entry["events"] += int(len(group))
            entry["src_ips"].update(str(ip)
                                    for ip in group["src_ip"].dropna())
            entry["signatures"].append(str(signature))
    return found


def filter_dangerous_cves(documents: dict, cvss_threshold: float) -> dict:
    """Оставляет только уязвимости с CVSS-баллом не ниже порога."""
    return {cve_id: document for cve_id, document in documents.items()
            if document["cvss"] is not None
            and document["cvss"] >= cvss_threshold}


def frequency_factor(excess_ratio: float) -> float:
    """Фактор частоты событий.

    excess_ratio — во сколько раз число событий превышает порог:
    0.5 при достижении порога, 1 при двойном превышении, выше не растёт.
    """
    return min(1.0, max(0.0, excess_ratio) / 2)


def vt_factor(malicious: int, malicious_max: int) -> float:
    """Фактор репутации: доля детектов VirusTotal от malicious_max."""
    if malicious_max <= 0:
        return 0.0
    return min(1.0, max(0.0, malicious / malicious_max))


def calculate_risk(factors: dict, weights: dict):
    """Считает итоговую оценку риска по формуле (блок А).

        risk = 100 * сумма(w_i * f_i) / сумма(w_i)

    где f_i — фактор от 0 до 1, w_i — его вес. В сумму входят только
    доступные факторы: если данных нет (например, нет сведений
    VirusTotal), фактор пропускается, а веса пересчитываются.

    Args:
        factors: словарь «фактор → значение от 0 до 1» (или None).
        weights: словарь «фактор → вес».

    Returns:
        Кортеж (оценка от 0 до 100, словарь учтённых факторов).
    """
    used = {name: float(value) for name, value in factors.items()
            if value is not None and weights.get(name, 0) > 0}
    if not used:
        return 0.0, {}
    weight_sum = sum(weights[name] for name in used)
    score = sum(weights[name] * value for name, value in used.items())
    return round(100 * score / weight_sum, 1), used


def risk_level(score: float, critical: float, high: float,
               medium: float) -> str:
    """Переводит оценку риска (0–100) в уровень."""
    if score >= critical:
        return LEVEL_CRITICAL
    if score >= high:
        return LEVEL_HIGH
    if score >= medium:
        return LEVEL_MEDIUM
    return LEVEL_LOW


def assess_risk(factors: dict, settings) -> dict:
    """Оценивает угрозу: возвращает балл, уровень и учтённые факторы.

    Если доступен только один фактор, балл не превышает порога
    критического уровня минус 1: критический уровень требует
    подтверждения хотя бы двух факторов.
    """
    weights = settings.risk_weights()
    score, used = calculate_risk(factors, weights)
    if len(used) == 1:
        score = min(score, round(settings.risk_critical - 1, 1))
    return {
        "score": score,
        "level": risk_level(score, settings.risk_critical,
                            settings.risk_high, settings.risk_medium),
        "factors": {name: round(value, 3) for name, value in used.items()},
        "weights": {name: weights[name] for name in used},
    }


def _ip_excess(details: dict, settings) -> float:
    """Во сколько раз активность IP превышает порог (по худшему признаку)."""
    ratios = []
    if settings.alert_threshold > 0:
        ratios.append(details["alerts_count"] / settings.alert_threshold)
    if settings.dns_threshold > 0:
        ratios.append(details["dns_queries"] / settings.dns_threshold)
    return max(ratios) if ratios else 0.0


def build_ip_threat(details: dict, vt_data, cve_documents: dict,
                    settings) -> dict:
    """Собирает угрозу «подозрительный IP-адрес» и оценивает её риск.

    Факторы: log — частота событий в логах, vt — детекты VirusTotal,
    cvss — самый опасный CVE в сработавших сигнатурах (если есть).
    """
    ip = details["ip"]
    factors = {"log": frequency_factor(_ip_excess(details, settings))}
    if vt_data is not None:
        factors["vt"] = vt_factor(vt_data["malicious"],
                                  settings.vt_malicious_max)
    scores = [cve_documents[cve_id]["cvss"] for cve_id in details["cves"]
              if cve_id in cve_documents
              and cve_documents[cve_id]["cvss"] is not None]
    if scores:
        factors["cvss"] = max(scores) / 10
    reasons = []
    if details["alerts_count"] >= settings.alert_threshold:
        reasons.append(f"срабатываний сигнатур Suricata: "
                       f"{details['alerts_count']} "
                       f"(порог {settings.alert_threshold})")
    if details["dns_queries"] >= settings.dns_threshold:
        reasons.append(f"DNS-запросов: {details['dns_queries']} "
                       f"(порог {settings.dns_threshold})")
    if vt_data is not None:
        reasons.append(f"детектов в VirusTotal: {vt_data['malicious']}")
    dns_only = (details["dns_queries"] >= settings.dns_threshold
                and details["alerts_count"] < settings.alert_threshold)
    if dns_only:
        title = "Подозрительный IP-адрес: флуд DNS-запросами"
    elif details["top_signatures"]:
        title = ("Подозрительный IP-адрес: "
                 f"{details['top_signatures'][0].split(' — ')[0]}")
    else:
        title = "Подозрительный IP-адрес"
    return {
        "id": f"ip:{ip}",
        "type": "ip_address",
        "indicator": ip,
        "title": title,
        "reasons": reasons,
        "suricata": {key: details[key] for key in (
            "alerts_count", "max_severity", "top_signatures",
            "target_ports", "targets", "http_requests", "cves",
            "dns_queries", "unique_domains", "example_domains")},
        "virustotal": vt_data,
        "risk": assess_risk(factors, settings),
    }


def build_cve_threat(document: dict, log_info, settings) -> dict:
    """Собирает угрозу «уязвимость» и оценивает её риск.

    Факторы: cvss — балл по Vulners, log — частота попыток эксплуатации
    в логах (0, если в логах уязвимость не встречалась).
    """
    cve_id = document["id"]
    in_logs = log_info is not None
    events = log_info["events"] if in_logs else 0
    ratio = (events / settings.alert_threshold
             if settings.alert_threshold > 0 else 0)
    factors = {"cvss": document["cvss"] / 10,
               "log": frequency_factor(ratio)}
    suricata = None
    if in_logs:
        title = "Уязвимость, попытка эксплуатации в логах Suricata"
        reasons = [f"попыток эксплуатации в логах: {events}",
                   f"источники: {', '.join(sorted(log_info['src_ips']))}"]
        suricata = {"events": events,
                    "src_ips": sorted(log_info["src_ips"]),
                    "signatures": list(log_info["signatures"])}
    else:
        title = ("Свежая уязвимость из бюллетеня Vulners "
                 "(в логах не встречалась)")
        reasons = ["в логах Suricata попыток эксплуатации не обнаружено"]
    reasons.insert(
        0, f"CVSS {document['cvss']} (порог {settings.cvss_threshold})")
    return {
        "id": f"cve:{cve_id}",
        "type": "vulnerability",
        "indicator": cve_id,
        "origin": "suricata" if in_logs else "vulners",
        "title": title,
        "reasons": reasons,
        "cvss": document["cvss"],
        "cvss_vector": document["cvss_vector"],
        "published": document["published"],
        "description": textwrap.shorten(document["description"], width=300,
                                        placeholder="…"),
        "url": document["url"],
        "suricata": suricata,
        "risk": assess_risk(factors, settings),
    }


def analyze(events, vt_client, vulners_client, settings):
    """Проводит полный анализ и возвращает найденные угрозы.

    Args:
        events: события Suricata (см. data_sources.flatten_event);
        vt_client: клиент VirusTotal;
        vulners_client: клиент Vulners;
        settings: настройки скрипта.

    Returns:
        Кортеж (угрозы, статистика по внешним IP). Угрозы
        отсортированы по убыванию оценки риска.
    """
    ip_stats = detect_suspicious_ips(events, settings.alert_threshold,
                                     settings.dns_threshold)
    suspicious_ips = ip_stats.loc[ip_stats["suspicious"], "ip"].tolist()
    logger.info("Внешних IP в логах: %d, из них подозрительных: %d",
                len(ip_stats), len(suspicious_ips))

    # Уязвимости: номера CVE из сигнатур Suricata -> сведения в Vulners.
    log_cves = extract_cves(events)
    cve_documents = {}
    for cve_id in log_cves:
        document = vulners_client.get_cve(cve_id)
        if document is not None:
            cve_documents[cve_id] = document
        else:
            logger.warning("Vulners: сведения о %s не найдены", cve_id)
    for document in vulners_client.search_top_cves(
            settings.cvss_threshold, settings.vulners_days,
            settings.vulners_top):
        cve_documents.setdefault(document["id"], document)
    dangerous = filter_dangerous_cves(cve_documents, settings.cvss_threshold)
    for cve_id in set(cve_documents) - set(dangerous):
        logger.info("Уязвимость %s не прошла порог CVSS %.1f и в отчёт "
                    "не попадает", cve_id, settings.cvss_threshold)
    logger.info("Опасных уязвимостей с CVSS >= %.1f: %d",
                settings.cvss_threshold, len(dangerous))

    # IP-адреса: события Suricata -> репутация в VirusTotal.
    threats = []
    for index, ip in enumerate(suspicious_ips):
        vt_data = None
        if index < settings.vt_max_ips:
            vt_data = vt_client.check_ip(ip)
        details = dict(describe_ip(events, ip), ip=ip)
        threats.append(
            build_ip_threat(details, vt_data, cve_documents, settings))
    for cve_id, document in dangerous.items():
        threats.append(
            build_cve_threat(document, log_cves.get(cve_id), settings))
    threats.sort(key=lambda threat: (-threat["risk"]["score"],
                                     threat["indicator"]))
    return threats, ip_stats
