"""Этап 1. Сбор данных об угрозах.

Используются три источника:
  * логи Suricata — файл eve.json, одна JSON-запись на строку;
  * API VirusTotal — проверка репутации IP-адресов;
  * API Vulners — поиск уязвимостей (CVE) и их CVSS-баллов.

Если API-ключ не задан или API недоступен, клиенты переходят на
сохранённые примеры ответов из папки data/ — анализ продолжается
с теми данными, которые есть.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import time
from datetime import datetime, timedelta
from pathlib import Path

import requests

logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parent / "data"
VT_EXAMPLES_FILE = DATA_DIR / "virustotal_examples.json"
VULNERS_EXAMPLES_FILE = DATA_DIR / "vulners_examples.json"

# Поля события после «выравнивания»: данные вложенных объектов
# alert, dns и http превращаются в плоские колонки.
EVENT_COLUMNS = [
    "timestamp", "event_type", "src_ip", "src_port", "dest_ip", "dest_port",
    "proto", "signature", "signature_id", "category", "severity",
    "dns_type", "dns_rrname", "dns_rrtype",
    "http_hostname", "http_url", "http_user_agent",
]

# Свои (внутренние) сети: приватные диапазоны RFC 1918, loopback и link-local.
INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                    "127.0.0.0/8", "169.254.0.0/16",
                    "::1/128", "fc00::/7", "fe80::/10")
)


def load_json_file(path: Path) -> dict:
    """Читает JSON-файл. При любой проблеме возвращает пустой словарь,
    чтобы проблема с одним файлом не останавливала работу скрипта."""
    try:
        with open(path, encoding="utf-8") as file:
            data = json.load(file)
    except (OSError, ValueError) as error:
        logger.error("Не удалось прочитать файл %s: %s", path, error)
        return {}
    return data if isinstance(data, dict) else {}


def is_internal_ip(ip) -> bool:
    """Проверяет, относится ли адрес к внутренней сети организации.

    Адреса из зарезервированных учебных диапазонов (например,
    198.51.100.0/24) считаются внешними.
    """
    try:
        address = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return any(
        address.version == network.version and address in network
        for network in INTERNAL_NETWORKS
    )


def flatten_event(event: dict) -> dict:
    """Выравнивает событие eve.json: поля вложенных объектов (alert, dns,
    http) поднимает на верхний уровень — так удобнее работать в pandas."""
    record = {column: None for column in EVENT_COLUMNS}
    for key in ("timestamp", "event_type", "src_ip", "src_port", "dest_ip",
                "dest_port", "proto"):
        record[key] = event.get(key)
    alert = event.get("alert") or {}
    record["signature"] = alert.get("signature")
    record["signature_id"] = alert.get("signature_id")
    record["category"] = alert.get("category")
    record["severity"] = alert.get("severity")
    dns = event.get("dns") or {}
    record["dns_type"] = dns.get("type")
    record["dns_rrname"] = dns.get("rrname")
    record["dns_rrtype"] = dns.get("rrtype")
    http = event.get("http") or {}
    record["http_hostname"] = http.get("hostname")
    record["http_url"] = http.get("url")
    record["http_user_agent"] = http.get("http_user_agent")
    return record


def load_suricata_events(log_path: Path):
    """Читает лог Suricata eve.json.

    Каждая строка файла — отдельное JSON-событие. Повреждённые строки
    пропускаются и учитываются в статистике, чтобы одна «битая» строка
    не останавливала весь анализ.

    Args:
        log_path: путь к файлу лога.

    Returns:
        Кортеж (события, статистика чтения). Если файл отсутствует или
        не читается, события пусты, а причина — в статистике["error"].
    """
    events = []
    stats = {"path": str(log_path), "total": 0, "loaded": 0,
             "skipped": 0, "error": ""}
    try:
        with open(log_path, encoding="utf-8") as log_file:
            for line in log_file:
                stats["total"] += 1
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                    if (not isinstance(event, dict)
                            or "event_type" not in event):
                        raise ValueError("это не событие eve.json")
                    events.append(flatten_event(event))
                except ValueError:
                    stats["skipped"] += 1
    except OSError as error:
        stats["error"] = f"лог не прочитан: {error}"
        logger.error("Suricata: %s", stats["error"])
        return [], stats
    stats["loaded"] = len(events)
    if stats["skipped"]:
        logger.warning("Suricata: пропущено повреждённых строк: %d",
                       stats["skipped"])
    logger.info("Suricata: прочитано событий: %d (строк в файле: %d)",
                len(events), stats["total"])
    return events, stats


def parse_vt_attributes(attributes: dict, source: str) -> dict:
    """Извлекает из ответа VirusTotal главные показатели по IP-адресу."""
    last = attributes.get("last_analysis_stats") or {}
    return {
        "malicious": int(last.get("malicious", 0)),
        "suspicious": int(last.get("suspicious", 0)),
        "harmless": int(last.get("harmless", 0)),
        "undetected": int(last.get("undetected", 0)),
        "country": attributes.get("country") or "",
        "as_owner": attributes.get("as_owner") or "",
        "tags": list(attributes.get("tags") or []),
        "source": source,
    }


class ApiClient:
    """Общая часть работы с внешним API.

    Режимы работы:
      * "api" — ключ задан, выполняются реальные запросы;
      * "examples" — ключа нет или API не ответил, данные берутся из
        сохранённых примеров ответов.
    Ошибка API не прерывает работу: клиент сообщает о проблеме и
    переключается на примеры.
    """

    service = "API"

    def __init__(self, api_key: str, timeout: float, pause: float,
                 retry_delay: float, use_api: bool):
        self.api_key = api_key
        self.timeout = timeout
        self.pause = pause
        self.retry_delay = retry_delay
        self.requests_sent = 0
        self.errors = []
        self.offline_reason = ""
        self.mode = "api" if api_key and use_api else "examples"
        if self.mode == "examples":
            self.offline_reason = ("включён режим --no-api" if api_key
                                   else "API-ключ не задан")

    def stats(self) -> dict:
        """Итоги работы клиента для отчёта."""
        return {"mode": self.mode, "reason": self.offline_reason,
                "requests": self.requests_sent, "errors": list(self.errors)}

    def _report_error(self, message: str) -> None:
        """Запоминает ошибку API и сообщает о ней в журнал."""
        self.errors.append(message)
        logger.warning("%s: %s", self.service, message)

    def _go_offline(self, reason: str) -> None:
        """Переключает клиента на сохранённые примеры ответов."""
        self.mode = "examples"
        self.offline_reason = reason
        logger.warning("%s: %s — дальше используются сохранённые примеры "
                       "ответов", self.service, reason)

    def _request(self, send):
        """Выполняет запрос к API с двумя попытками.

        Между запросами выдерживается пауза pause, а перед повторной
        попыткой после ошибки — retry_delay, чтобы не упереться в лимит
        API (код 429).

        Args:
            send: функция без аргументов, выполняющая HTTP-запрос.

        Returns:
            Данные из ответа API или None, если ответа нет.
        """
        for attempt in (1, 2):
            if self.requests_sent:
                time.sleep(self.retry_delay if attempt == 2 else self.pause)
            self.requests_sent += 1
            try:
                answer = send()
            except requests.exceptions.Timeout:
                self._report_error("превышено время ожидания ответа "
                                   "(timeout)")
                retry = True
            except requests.exceptions.RequestException as error:
                self._report_error(f"API недоступен ({type(error).__name__})")
                retry = True
            else:
                data, retry = self._parse_answer(answer)
                if data is not None or not retry:
                    return data
        return None

    def _parse_answer(self, answer):
        """Разбирает ответ API. Возвращает (данные, нужен ли повтор)."""
        raise NotImplementedError


class VirusTotalClient(ApiClient):
    """Проверка IP-адресов через API VirusTotal (версия v3)."""

    service = "VirusTotal"
    URL = "https://www.virustotal.com/vtapi/v3/ip_addresses/{ip}"

    def __init__(self, api_key: str = "", timeout: float = 20,
                 pause: float = 16, retry_delay: float = 10,
                 use_api: bool = True,
                 examples_file: Path = VT_EXAMPLES_FILE):
        super().__init__(api_key, timeout, pause, retry_delay, use_api)
        self.examples = load_json_file(examples_file).get("ips", {})
        self.checked = 0

    def stats(self) -> dict:
        """Итоги работы клиента для отчёта."""
        return dict(super().stats(), checked=self.checked)

    def check_ip(self, ip: str):
        """Возвращает данные VirusTotal об IP-адресе или None.

        В данных есть поле source: "api" — живой ответ API,
        "example" — сохранённый пример.
        """
        self.checked += 1
        data = None
        if self.mode == "api":
            data = self._request(lambda: requests.get(
                self.URL.format(ip=ip),
                headers={"x-apikey": self.api_key},
                timeout=self.timeout,
            ))
            if data is None:
                # API не ответил — чтобы не терять источник целиком,
                # дальнейшие проверки идут по сохранённым примерам.
                self._go_offline("API не отвечает")
        if data is None:
            example = self.examples.get(ip)
            if example is not None:
                data = dict(example, source="example")
        return data

    def _parse_answer(self, answer):
        """Разбирает ответ API. Возвращает (данные, нужен ли повтор)."""
        if answer.status_code == 200:
            try:
                attributes = answer.json()["data"]["attributes"]
            except (ValueError, KeyError, TypeError):
                self._report_error("неожиданный формат ответа API")
                return None, False
            return parse_vt_attributes(attributes, source="api"), False
        if answer.status_code == 429:
            self._report_error("превышен лимит запросов (HTTP 429)")
            return None, True
        if answer.status_code == 401:
            self._report_error("неверный API-ключ (HTTP 401)")
        else:
            self._report_error(f"неожиданный код ответа "
                               f"HTTP {answer.status_code}")
        return None, False


def normalize_cve(document: dict) -> dict:
    """Приводит документ Vulners к плоскому виду с нужными полями."""
    cve_id = document.get("_id") or document.get("id")
    if isinstance(cve_id, list):
        cve_id = next((item for item in cve_id if item), "")
    cvss = document.get("cvss") or {}
    score = cvss.get("score")
    if score is None:  # старый формат ответа
        score = (document.get("cvss3") or {}).get("score")
    try:
        score = float(score)
    except (TypeError, ValueError):
        score = None
    return {
        "id": str(cve_id),
        "title": str(document.get("title") or ""),
        "description": str(document.get("description") or ""),
        "cvss": score,
        "cvss_vector": cvss.get("vector") or "",
        "published": str(document.get("published") or "")[:10],
        "url": document.get("href") or "",
    }


class VulnersClient(ApiClient):
    """Поиск уязвимостей через API Vulners (версия v3)."""

    service = "Vulners"
    SEARCH_URL = "https://vulners.com/api/v3/search/lucene/"
    ID_URL = "https://vulners.com/api/v3/search/id/"
    # Поля документа, которые нужны для анализа и отчёта.
    FIELDS = ["id", "title", "description", "published", "cvss", "href"]

    def __init__(self, api_key: str = "", timeout: float = 20,
                 pause: float = 1, retry_delay: float = 10,
                 use_api: bool = True,
                 examples_file: Path = VULNERS_EXAMPLES_FILE):
        super().__init__(api_key, timeout, pause, retry_delay, use_api)
        examples = load_json_file(examples_file)
        self.example_top = examples.get("top_cves", [])
        self.example_cves = examples.get("cves", {})
        self.cache = {}
        self.cves_requested = 0

    def _post(self, url: str, payload: dict):
        """POST-запрос к Vulners с ключом в заголовке X-Api-Key."""
        return self._request(lambda: requests.post(
            url, json=payload,
            headers={"X-Api-Key": self.api_key},
            timeout=self.timeout,
        ))

    def search_top_cves(self, cvss_threshold: float, days: int,
                        limit: int) -> list:
        """Ищет свежие CVE с CVSS не ниже порога.

        Args:
            cvss_threshold: минимальный CVSS-балл;
            days: за сколько последних дней публиковались CVE;
            limit: сколько документов вернуть.

        Returns:
            Не более limit документов, отсортированных по убыванию CVSS.
        """
        documents = None
        if self.mode == "api":
            date_to = datetime.now()
            date_from = date_to - timedelta(days=days)
            query = (f"type:cve AND cvss.score:>={cvss_threshold} "
                     f"AND published:[{date_from:%Y-%m-%d} TO "
                     f"{date_to:%Y-%m-%d}]")
            # Запрашиваем с запасом: сортировка по CVSS выполняется здесь.
            payload = {"query": query, "size": 100,
                       "fields": self.FIELDS}
            data = self._post(self.SEARCH_URL, payload)
            if data is not None:
                raw_documents = data.get("documents") or []
                if isinstance(raw_documents, dict):
                    raw_documents = list(raw_documents.values())
                documents = [normalize_cve(item) for item in raw_documents]
            else:
                self._go_offline("API не отвечает")
        if documents is None:  # режим примеров
            documents = [normalize_cve(item) for item in self.example_top]
        scored = [item for item in documents if item["cvss"] is not None]
        if len(scored) < len(documents):
            logger.warning("%s: у %d документов из %d нет поля cvss — "
                           "они пропущены", self.service,
                           len(documents) - len(scored), len(documents))
        documents = [item for item in scored
                     if item["cvss"] >= cvss_threshold]
        documents.sort(key=lambda item: (-item["cvss"], item["published"]))
        return documents[:limit]

    def stats(self) -> dict:
        """Итоги работы клиента для отчёта."""
        return dict(super().stats(), cves_requested=self.cves_requested)

    def get_cve(self, cve_id: str):
        """Возвращает данные уязвимости по номеру CVE или None, если
        уязвимость не найдена."""
        if cve_id in self.cache:
            return self.cache[cve_id]
        self.cves_requested += 1
        document = None
        if self.mode == "api":
            data = self._post(self.ID_URL, {"id": cve_id,
                                            "fields": self.FIELDS})
            if data is not None:
                raw_documents = data.get("documents") or {}
                if isinstance(raw_documents, dict):
                    raw = raw_documents.get(cve_id)
                else:
                    raw = next((item for item in raw_documents
                                if item and item.get("_id") == cve_id), None)
                if raw:
                    document = normalize_cve(raw)
            else:
                self._go_offline("API не отвечает")
        if document is None:
            raw = self.example_cves.get(cve_id)
            if raw:
                document = normalize_cve(raw)
        if document is not None:
            self.cache[cve_id] = document
        return document

    def _parse_answer(self, answer):
        """Разбирает ответ API. Возвращает (data, нужен ли повтор)."""
        try:
            body = answer.json()
        except ValueError:
            self._report_error(f"ответ не является JSON "
                               f"(HTTP {answer.status_code})")
            return None, False
        if answer.status_code == 200 and isinstance(body, dict) \
                and body.get("result") == "OK":
            data = body.get("data")
            return (data if isinstance(data, dict) else {}), False
        detail = ""
        if isinstance(body, dict) and isinstance(body.get("data"), dict):
            detail = str(body["data"].get("error") or "")
        if answer.status_code == 429:
            self._report_error("превышен лимит запросов (HTTP 429)")
            return None, True
        description = f"HTTP {answer.status_code} {detail}".strip()
        if answer.status_code in (401, 403):
            self._report_error(f"отказано в доступе ({description}), "
                               "проверьте API-ключ")
        else:
            self._report_error(description)
        return None, False
