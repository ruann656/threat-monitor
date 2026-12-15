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

from text_files import open_text

logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parent / "data"
VT_EXAMPLES_FILE = DATA_DIR / "virustotal_examples.json"
VULNERS_EXAMPLES_FILE = DATA_DIR / "vulners_examples.json"

# Отметка ответа «объект не найден»: API работает, но данных об адресе нет.
NOT_FOUND = object()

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
        with open_text(path) as file:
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


def _section(event: dict, name: str) -> dict:
    """Вложенный объект события (alert, dns, http) или пустой словарь.

    Если объект испорчен (например, вместо объекта записана строка),
    выбрасывается ValueError: такая строка лога считается повреждённой.
    """
    value = event.get(name)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"поле {name} испорчено")
    return value


def _plain(value):
    """Оставляет в поле события только простое значение — строку или число.

    Всё остальное (список, объект) заменяется на None: одна странная
    строка лога не должна ломать группировку и подсчёты в pandas.
    """
    if isinstance(value, (str, int, float)) and value == value:
        return value
    return None


def flatten_event(event: dict) -> dict:
    """Выравнивает событие eve.json: поля вложенных объектов (alert, dns,
    http) поднимает на верхний уровень — так удобнее работать в pandas."""
    record = {column: None for column in EVENT_COLUMNS}
    for key in ("timestamp", "event_type", "src_ip", "src_port", "dest_ip",
                "dest_port", "proto"):
        record[key] = event.get(key)
    alert = _section(event, "alert")
    record["signature"] = alert.get("signature")
    record["signature_id"] = alert.get("signature_id")
    record["category"] = alert.get("category")
    record["severity"] = alert.get("severity")
    dns = _section(event, "dns")
    record["dns_type"] = dns.get("type")
    record["dns_rrname"] = dns.get("rrname")
    record["dns_rrtype"] = dns.get("rrtype")
    http = _section(event, "http")
    record["http_hostname"] = http.get("hostname")
    record["http_url"] = http.get("url")
    record["http_user_agent"] = http.get("http_user_agent")
    return {key: _plain(value) for key, value in record.items()}


def load_suricata_events(log_path: Path):
    """Читает лог Suricata eve.json.

    Каждая строка файла — отдельное JSON-событие. Повреждённые строки
    (не JSON, без event_type, с испорченным вложенным объектом)
    пропускаются и учитываются в статистике, чтобы одна «битая» строка
    не останавливала весь анализ. Пустые строки считаются отдельно.
    Кодировка файла определяется по метке BOM (см. text_files.py), так
    что лог, сохранённый не в UTF-8, тоже читается.

    Args:
        log_path: путь к файлу лога.

    Returns:
        Кортеж (события, статистика чтения). Если файл отсутствует или
        не читается, события пусты, а причина — в статистике["error"].
    """
    events = []
    stats = {"path": str(log_path), "total": 0, "loaded": 0,
             "skipped": 0, "blank": 0, "error": ""}
    try:
        with open_text(log_path) as log_file:
            for line in log_file:
                stats["total"] += 1
                line = line.strip()
                if not line:
                    stats["blank"] += 1
                    continue
                try:
                    event = json.loads(line)
                    if (not isinstance(event, dict)
                            or "event_type" not in event):
                        raise ValueError("это не событие eve.json")
                    events.append(flatten_event(event))
                except (ValueError, TypeError, AttributeError):
                    stats["skipped"] += 1
    except OSError as error:
        stats["error"] = f"лог не прочитан: {error}"
        logger.error("Suricata: %s", stats["error"])
        return [], stats
    stats["loaded"] = len(events)
    if stats["skipped"]:
        logger.warning("Suricata: пропущено повреждённых строк: %d из %d",
                       stats["skipped"], stats["total"])
    logger.info("Suricata: прочитано событий: %d (строк в файле: %d, "
                "пустых: %d)", len(events), stats["total"], stats["blank"])
    return events, stats


def _to_int(value, default: int = 0) -> int:
    """Целое число из поля ответа API; если поле испорчено — default."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def parse_vt_attributes(attributes, source: str) -> dict:
    """Извлекает из ответа VirusTotal главные показатели по IP-адресу.

    Рассчитана на обычную структуру ответа, но испорченные поля
    (число вместо объекта, текст вместо числа) не вызывают ошибки.
    """
    last = attributes.get("last_analysis_stats")
    if not isinstance(last, dict):
        last = {}
    tags = attributes.get("tags")
    return {
        "malicious": _to_int(last.get("malicious")),
        "suspicious": _to_int(last.get("suspicious")),
        "harmless": _to_int(last.get("harmless")),
        "undetected": _to_int(last.get("undetected")),
        "country": str(attributes.get("country") or ""),
        "as_owner": str(attributes.get("as_owner") or ""),
        "tags": ([str(tag) for tag in tags]
                 if isinstance(tags, (list, tuple)) else []),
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

    def last_error(self) -> str:
        """Текст последней ошибки API — попадает в отчёт как причина
        перехода на сохранённые примеры."""
        return self.errors[-1] if self.errors else "API не отвечает"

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
                delay = self.retry_delay if attempt == 2 else self.pause
                if attempt == 2:
                    logger.info("%s: повторная попытка через %.0f с",
                                self.service, delay)
                time.sleep(delay)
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
    """Проверка IP-адресов через API VirusTotal (версия v3).

    Endpoint: GET https://www.virustotal.com/api/v3/ip_addresses/{ip},
    ключ передаётся в заголовке x-apikey. Проверено живым запросом
    15.12.2026 (путь /vtapi/ относится ко второй версии API и не работает).
    """

    service = "VirusTotal"
    URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"

    def __init__(self, api_key: str = "", timeout: float = 20,
                 pause: float = 16, retry_delay: float = 10,
                 use_api: bool = True,
                 examples_file: Path = VT_EXAMPLES_FILE):
        super().__init__(api_key, timeout, pause, retry_delay, use_api)
        examples = load_json_file(examples_file).get("ips")
        self.examples = examples if isinstance(examples, dict) else {}
        self.checked = 0
        self.results = {}  # «IP-адрес → данные» (None — данных нет)

    def stats(self) -> dict:
        """Итоги работы клиента для отчёта."""
        return dict(super().stats(), checked=self.checked,
                    found=sum(1 for data in self.results.values() if data),
                    not_found=sum(1 for data in self.results.values()
                                  if data is None))

    def collected(self) -> dict:
        """Данные, полученные от VirusTotal: «IP-адрес → показатели».
        Попадает в отчёт как данные источника."""
        return {ip: data for ip, data in self.results.items() if data}

    def check_ip(self, ip: str):
        """Возвращает данные VirusTotal об IP-адресе или None.

        В данных есть поле source: "api" — живой ответ API,
        "example" — сохранённый пример.
        """
        self.checked += 1
        data = None
        if self.mode == "api":
            # Запрос может занять до timeout секунд — сообщение в журнале
            # показывает, что скрипт не завис, а ждёт ответа.
            logger.info("%s: проверка адреса %s (ожидание ответа до %.0f с)",
                        self.service, ip, self.timeout)
            data = self._request(lambda: requests.get(
                self.URL.format(ip=ip),
                headers={"x-apikey": self.api_key},
                timeout=self.timeout,
            ))
            if data is None:
                # API не ответил — чтобы не терять источник целиком,
                # дальнейшие проверки идут по сохранённым примерам.
                self._go_offline(self.last_error())
            elif data is NOT_FOUND:
                # API работает, но адрес ему незнаком (HTTP 404): это не
                # сбой, данных просто нет — остаёмся в режиме API.
                logger.info("%s: адрес %s сервису неизвестен — данных нет",
                            self.service, ip)
                self.results[ip] = None
                return None
        if data is None:
            example = self.examples.get(ip)
            if example is not None:
                data = dict(example, source="example")
        self.results[ip] = data
        return data

    @staticmethod
    def _is_not_found(answer) -> bool:
        """Отличает ответ VirusTotal «объект не найден» (JSON с кодом
        NotFoundError) от посторонней страницы 404 — например, когда
        запрос вообще не дошёл до API."""
        try:
            body = answer.json()
        except ValueError:
            return False
        error = body.get("error") if isinstance(body, dict) else None
        return isinstance(error, dict) and error.get("code") == "NotFoundError"

    def _parse_answer(self, answer):
        """Разбирает ответ API. Возвращает (данные, нужен ли повтор)."""
        if answer.status_code == 200:
            try:
                attributes = answer.json()["data"]["attributes"]
                if not isinstance(attributes, dict):
                    raise TypeError("attributes — не объект")
            except (ValueError, KeyError, TypeError):
                self._report_error("неожиданный формат ответа API")
                return None, False
            return parse_vt_attributes(attributes, source="api"), False
        if answer.status_code == 404 and self._is_not_found(answer):
            return NOT_FOUND, False
        if answer.status_code == 429:
            self._report_error("превышен лимит запросов (HTTP 429)")
            return None, True
        if answer.status_code in (401, 403):
            self._report_error("неверный API-ключ "
                               f"(HTTP {answer.status_code})")
        else:
            self._report_error(f"неожиданный код ответа "
                               f"HTTP {answer.status_code}")
        return None, False


def normalize_cve(document) -> dict:
    """Приводит документ Vulners к плоскому виду с нужными полями.

    Если документ испорчен (это не объект или пустой объект), возвращает None.
    """
    if not isinstance(document, dict) or not document:
        return None
    cve_id = document.get("_id") or document.get("id")
    if isinstance(cve_id, list):
        cve_id = next((item for item in cve_id if item), "")
    cvss = document.get("cvss")
    if not isinstance(cvss, dict):
        cvss = {}
    score = cvss.get("score")
    if score is None:  # старый формат ответа
        cvss3 = document.get("cvss3")
        score = cvss3.get("score") if isinstance(cvss3, dict) else None
    try:
        score = float(score)
    except (TypeError, ValueError):
        score = None
    vector = cvss.get("vector")
    return {
        "id": str(cve_id or ""),
        "title": str(document.get("title") or ""),
        "description": str(document.get("description") or ""),
        "cvss": score,
        "cvss_vector": str(vector) if vector else "",
        "published": str(document.get("published") or "")[:10],
        "url": str(document.get("href") or ""),
    }


def search_documents(data) -> list:
    """Список документов из ответа поиска Vulners.

    В ответе endpoint поиска документы лежат в data["search"] — это
    список находок, где сам документ находится в поле _source, а краткое
    описание — во flatDescription. Вариант ответа с полем documents
    (словарь по id или список) тоже поддерживается.
    """
    if not isinstance(data, dict):
        return []
    if isinstance(data.get("search"), list):
        documents = []
        for hit in data["search"]:
            source = hit.get("_source") if isinstance(hit, dict) else None
            if not isinstance(source, dict):
                continue
            if not source.get("description") and hit.get("flatDescription"):
                source = dict(source, description=hit["flatDescription"])
            documents.append(source)
        return documents
    documents = data.get("documents")
    if isinstance(documents, dict):
        return list(documents.values())
    return documents if isinstance(documents, list) else []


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
        example_top = examples.get("top_cves")
        self.example_top = example_top if isinstance(example_top, list) else []
        example_cves = examples.get("cves")
        self.example_cves = (example_cves if isinstance(example_cves, dict)
                             else {})
        self.cache = {}
        self.cves_requested = 0
        self.search_found = 0  # сколько уязвимостей нашёл поиск
        self.documents = {}  # использованные документы: «CVE → сведения»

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
            # Диапазон CVSS сервис понимает только в виде [от TO до]:
            # запись «>=» молча ломает запрос и возвращает всё подряд.
            query = (f"type:cve AND published:[{date_from:%Y-%m-%d} TO "
                     f"{date_to:%Y-%m-%d}] AND cvss.score:[{cvss_threshold} "
                     f"TO 10.0]")
            # 100 — максимум API. Сервис отдаёт самые свежие документы,
            # поэтому итоговая сортировка по CVSS выполняется здесь.
            payload = {"query": query, "size": 100,
                       "fields": self.FIELDS}
            logger.info("%s: поиск уязвимостей с CVSS >= %.1f за последние "
                        "%d дн.", self.service, cvss_threshold, days)
            data = self._post(self.SEARCH_URL, payload)
            if data is not None:
                documents = [item
                             for item in map(normalize_cve,
                                             search_documents(data))
                             if item and item["id"]]
            else:
                self._go_offline(self.last_error())
        if documents is None:  # режим примеров
            documents = [item for item in map(normalize_cve, self.example_top)
                         if item and item["id"]]
        scored = [item for item in documents if item["cvss"] is not None]
        if len(scored) < len(documents):
            logger.warning("%s: у %d документов из %d нет поля cvss — "
                           "они пропущены", self.service,
                           len(documents) - len(scored), len(documents))
        documents = [item for item in scored
                     if item["cvss"] >= cvss_threshold]
        documents.sort(key=lambda item: (-item["cvss"], item["published"]))
        top = documents[:limit]
        self.search_found = len(documents)
        # В отчёт попадают только те уязвимости, что использовались
        # в анализе; сколько всего нашёл поиск — видно в статистике.
        for item in top:
            self.documents.setdefault(item["id"], item)
        return top

    def stats(self) -> dict:
        """Итоги работы клиента для отчёта."""
        return dict(super().stats(), cves_requested=self.cves_requested,
                    cves_collected=len(self.documents),
                    search_found=self.search_found)

    def collected(self) -> dict:
        """Данные, полученные от Vulners: «CVE → краткие сведения».
        Попадает в отчёт как данные источника."""
        fields = ("cvss", "cvss_vector", "published", "title", "url")
        return {cve_id: {field: document[field] for field in fields}
                for cve_id, document in self.documents.items()}

    def get_cve(self, cve_id: str):
        """Возвращает данные уязвимости по номеру CVE или None, если
        уязвимость не найдена."""
        if cve_id in self.cache:
            return self.cache[cve_id]
        self.cves_requested += 1
        document = None
        if self.mode == "api":
            logger.info("%s: запрос сведений о %s", self.service, cve_id)
            data = self._post(self.ID_URL, {"id": cve_id,
                                            "fields": self.FIELDS})
            if data is not None:
                raw_documents = data.get("documents")
                if isinstance(raw_documents, dict):
                    document = normalize_cve(raw_documents.get(cve_id))
                elif isinstance(raw_documents, list):
                    document = next(
                        (item for item in map(normalize_cve, raw_documents)
                         if item and item["id"] == cve_id), None)
            else:
                self._go_offline(self.last_error())
        if document is None:
            document = normalize_cve(self.example_cves.get(cve_id))
        if document is not None:
            self.cache[cve_id] = document
            self.documents.setdefault(cve_id, document)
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
