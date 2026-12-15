"""Генератор учебного лога Suricata (logs/eve.json).

Лог синтетический: он имитирует атаку на небольшую сеть 192.168.10.0/24
вечером 9 декабря 2026 года. События смоделированы, а внешние адреса
атакующих — настоящие: 15 декабря 2026 года они входили в открытые
списки злоумышленников (abuse.ch Feodo Tracker — командные центры
ботнетов; DShield top-20 — сети, откуда идёт больше всего атак), и по
ним есть репутация в VirusTotal. В реальности эта учебная сеть не
атаковалась — сценарий собран вручную. Адрес обычного сайта, к которому
ходят рабочие станции, взят из зарезервированного учебного диапазона.

Формат записей — eve.json: одна JSON-запись на строку.

Сценарии:
  1. 85.217.149.0   — подбор паролей SSH к серверу 192.168.10.15;
  2. 162.243.103.246 — попытки эксплуатации Apache (CVE-2021-41773 и
                       CVE-2021-42013) на веб-сервере 192.168.10.20;
  3. 50.16.16.211   — попытка эксплуатации SMB «EternalBlue»
                      (CVE-2017-0143) на файловом сервере 192.168.10.30;
  4. 27.133.154.218 — флуд DNS-запросами в адрес резолвера 192.168.10.2;
  5. 64.62.197.0    — сканирование Nmap (число событий равно порогу);
  6. 34.204.119.63  — три проверки Heartbleed (CVE-2014-0160): сам адрес
                      остаётся ниже порога по числу событий и угрозой
                      не становится, а уязвимость CVE-2014-0160 попадает
                      в отчёт по своей сигнатуре.
  Плюс обычный трафик рабочих станций (DNS, HTTP, потоки).

Две строки в логе специально повреждены — как будто запись оборвалась.
Скрипт threat_monitor.py должен их пропустить и сообщить об этом.

Запуск: python generate_sample_log.py
"""
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUTPUT_FILE = Path(__file__).resolve().parent / "logs" / "eve.json"
START_TIME = datetime(2026, 12, 9, 21, 0, 0, tzinfo=timezone.utc)

# Свои хосты
DNS_SERVER = "192.168.10.2"
SSH_SERVER = "192.168.10.15"
WEB_SERVER = "192.168.10.20"
FILE_SERVER = "192.168.10.30"
WORKSTATIONS = [f"192.168.10.{number}" for number in range(101, 111)]

# Внешние адреса атакующих — настоящие, из открытых списков злоумышленников
# на 15.12.2026 (см. начало файла). В скобках — источник списка.
SSH_BRUTEFORCER = "85.217.149.0"     # DShield top-20
EXPLOITER = "162.243.103.246"        # Feodo Tracker
ETERNALBLUE = "50.16.16.211"         # Feodo Tracker
DNS_FLOODER = "27.133.154.218"       # Feodo Tracker
SCANNER = "64.62.197.0"              # DShield top-20
HEARTBLEED = "34.204.119.63"         # Feodo Tracker
PUBLIC_SITE = "198.51.100.200"  # обычный сайт, на который ходят пользователи

# Сигнатуры: имя -> (id, название, категория, severity).
# В Suricata severity 1 — самые опасные события.
SIGNATURES = {
    "ssh_scan": (
        2001219, "ET SCAN Potential SSH Scan",
        "Attempted Information Leak", 2),
    "ssh_brute": (
        2022011, "ET BRUTE_FORCE SSH brute force login attempt",
        "Attempted Administrator Privilege Gain", 2),
    "apache_41773": (
        2034270, "ET EXPLOIT Possible CVE-2021-41773 Apache HTTPD Path "
                 "Traversal Attempt",
        "Attempted Administrator Privilege Gain", 1),
    "apache_42013": (
        2034275, "ET EXPLOIT Possible CVE-2021-42013 Apache HTTPD Path "
                 "Traversal RCE Attempt",
        "Attempted Administrator Privilege Gain", 1),
    "smb_0143": (
        2024297, "ET EXPLOIT Possible EternalBlue MS17-010 SMB RCE "
                 "Attempt (CVE-2017-0143)",
        "Attempted Administrator Privilege Gain", 1),
    "nmap": (
        2018406, "ET SCAN NMAP -sS window 1024",
        "Attempted Information Leak", 3),
    "heartbleed": (
        2018966, "ET POLICY OpenSSL HeartBleed Client Attack Attempt "
                 "INBOUND (CVE-2014-0160)",
        "Attempted Information Leak", 2),
}

USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
              "AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/131.0.0.0 Safari/537.36")
COMMON_DOMAINS = [
    "github.com", "api.github.com", "ya.ru", "portal.example-corp.example",
    "mail.example-corp.example", "repo.example-corp.example",
    "update.microsoft.com", "ubuntu.com", "pypi.org", "files.pythonhosted.org",
    "wiki.example-corp.example", "time.example-corp.example",
]
FLOOD_DOMAINS = [
    "update-check.example", "cdn-mirror.example", "mail-relay.example",
]

rng = random.Random(42)  # фиксированное зерно: лог всегда одинаковый


def iso(moment: datetime) -> str:
    """Время в формате eve.json."""
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def make_event(moment, event_type, src_ip, dest_ip, dest_port=0,
               proto="TCP", **details) -> dict:
    """Собирает запись eve.json. Вложенные объекты (alert, dns, ...)
    передаются именованными аргументами."""
    event = {
        "timestamp": iso(moment),
        "flow_id": rng.getrandbits(62),
        "in_iface": "eth0",
        "event_type": event_type,
        "src_ip": src_ip,
        "src_port": rng.randint(40000, 60000),
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "proto": proto,
    }
    event.update(details)
    return event


def alert(moment, signature, src_ip, dest_ip, dest_port, http=None) -> dict:
    """Срабатывание сигнатуры."""
    signature_id, name, category, severity = SIGNATURES[signature]
    details = {
        "alert": {
            "action": "allowed", "gid": 1, "signature_id": signature_id,
            "rev": 3, "signature": name, "category": category,
            "severity": severity,
        },
        "flow": {
            "pkts_toserver": rng.randint(4, 12),
            "pkts_toclient": rng.randint(3, 10),
            "bytes_toserver": rng.randint(300, 900),
            "bytes_toclient": rng.randint(200, 1500),
            "start": iso(moment),
        },
    }
    if http:
        details["http"] = http
    return make_event(moment, "alert", src_ip, dest_ip, dest_port,
                      **details)


def dns_query(moment, src_ip, dest_ip, name) -> dict:
    """DNS-запрос типа A."""
    return make_event(
        moment, "dns", src_ip, dest_ip, dest_port=53, proto="UDP",
        dns={"type": "query", "rrname": name, "rrtype": "A",
             "tx_id": rng.randint(1, 65535)})


def http_request(moment, src_ip, dest_ip, hostname, url) -> dict:
    """Обычный HTTP-запрос (как в eve.json: сведения о запросе лежат
    во вложенном объекте http)."""
    return make_event(
        moment, "http", src_ip, dest_ip, dest_port=80, tx_id=0,
        http={"hostname": hostname, "url": url,
              "http_user_agent": USER_AGENT, "http_method": "GET",
              "protocol": "HTTP/1.1",
              "status": rng.choice([200, 200, 200, 304]),
              "length": rng.randint(500, 20000)})


def flow(moment, src_ip, dest_ip, dest_port) -> dict:
    """Завершённый сетевой поток (для анализа не используется,
    но в настоящем eve.json такие записи есть)."""
    return make_event(
        moment, "flow", src_ip, dest_ip, dest_port=dest_port, proto="TCP",
        app_proto="tls",
        flow={
            "pkts_toserver": rng.randint(10, 60),
            "pkts_toclient": rng.randint(20, 120),
            "bytes_toserver": rng.randint(1000, 8000),
            "bytes_toclient": rng.randint(5000, 90000),
            "start": iso(moment),
            "end": iso(moment + timedelta(seconds=rng.randint(1, 30))),
        })


def random_label(length: int) -> str:
    """Случайная метка вида k3x9q2 — как при DNS-туннелировании."""
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(rng.choice(alphabet) for _ in range(length))


def scenario_ssh_bruteforce() -> list:
    """1. Подбор паролей SSH: 15 сканирований и 11 попыток входа."""
    events = []
    moment = START_TIME + timedelta(minutes=3)
    for index in range(26):
        moment += timedelta(seconds=rng.randint(20, 40))
        signature = "ssh_scan" if index < 15 else "ssh_brute"
        events.append(
            alert(moment, signature, SSH_BRUTEFORCER, SSH_SERVER, 22))
    return events


def scenario_apache_exploit() -> list:
    """2. Попытки эксплуатации Apache: CVE-2021-41773 и CVE-2021-42013."""
    paths = {
        "apache_41773": "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd",
        "apache_42013": "/cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh",
    }
    events = []
    moment = START_TIME + timedelta(minutes=10)
    for index in range(20):
        moment += timedelta(seconds=rng.randint(45, 90))
        signature = "apache_41773" if index < 12 else "apache_42013"
        http = {
            "hostname": "www.example-corp.example",
            "url": paths[signature],
            "http_user_agent": "curl/7.81.0",
            "http_method": "GET" if signature == "apache_41773" else "POST",
            "http_protocol": "HTTP/1.1",
            "status": 200 if rng.random() < 0.3 else 404,
            "length": rng.randint(0, 1500),
        }
        events.append(
            alert(moment, signature, EXPLOITER, WEB_SERVER, 80, http))
    return events


def scenario_eternalblue() -> list:
    """3. Попытка эксплуатации SMB (EternalBlue) на файловом сервере."""
    events = []
    moment = START_TIME + timedelta(minutes=15)
    for _ in range(10):
        moment += timedelta(seconds=rng.randint(60, 150))
        events.append(
            alert(moment, "smb_0143", ETERNALBLUE, FILE_SERVER, 445))
    return events


def scenario_dns_flood() -> list:
    """4. Флуд DNS-запросами: 80 запросов со случайными поддоменами."""
    events = []
    moment = START_TIME + timedelta(minutes=12)
    for _ in range(80):
        moment += timedelta(seconds=rng.randint(1, 3))
        label = random_label(rng.randint(6, 12))
        name = f"{label}.{rng.choice(FLOOD_DOMAINS)}"
        events.append(dns_query(moment, DNS_FLOODER, DNS_SERVER, name))
    return events


def scenario_nmap_scan() -> list:
    """5. Сканирование Nmap: 10 событий — ровно порог ALERT_THRESHOLD."""
    events = []
    targets = [SSH_SERVER, WEB_SERVER, FILE_SERVER] + WORKSTATIONS[:7]
    ports = [22, 80, 443, 445, 3389]
    moment = START_TIME + timedelta(minutes=25)
    for target in targets:
        moment += timedelta(seconds=rng.randint(90, 120))
        events.append(
            alert(moment, "nmap", SCANNER, target, rng.choice(ports)))
    return events


def scenario_heartbleed() -> list:
    """6. Три проверки Heartbleed: ниже порога по числу событий."""
    events = []
    moment = START_TIME + timedelta(minutes=30)
    for _ in range(3):
        moment += timedelta(minutes=rng.randint(6, 9))
        events.append(alert(moment, "heartbleed", HEARTBLEED, WEB_SERVER,
                            443))
    return events


def scenario_normal_traffic() -> list:
    """Обычный трафик рабочих станций за час."""
    events = []
    for _ in range(45):
        moment = START_TIME + timedelta(seconds=rng.randint(0, 3550))
        events.append(dns_query(moment, rng.choice(WORKSTATIONS),
                                DNS_SERVER, rng.choice(COMMON_DOMAINS)))
    for _ in range(20):
        moment = START_TIME + timedelta(seconds=rng.randint(0, 3550))
        events.append(http_request(
            moment, rng.choice(WORKSTATIONS), PUBLIC_SITE,
            "www.example-site.example",
            rng.choice(["/", "/index.html", "/about.html", "/catalog/310",
                        "/images/banner.png", "/api/v2/news"])))
    for _ in range(10):
        moment = START_TIME + timedelta(seconds=rng.randint(0, 3550))
        events.append(flow(moment, rng.choice(WORKSTATIONS), PUBLIC_SITE,
                           443))
    return events


# Строки, которые выглядят как оборванные записи в логе.
BROKEN_LINES = [
    '{"timestamp":"2026-12-09T21:21:05.113420+0000","flow_id":7120593842'
    '10673,"event_type":"dns","src_ip":"192.168.10.104","src_port',
    '{"timestamp":"2026-12-09T21:44:18.005211+0000","event_type":"alert",'
    '"src_ip":"85.217.149.0","alert":{"signature":"ET SCAN Potential '
    'SSH Scan","severity":2}',
]


def main() -> None:
    """Собирает все сценарии, сортирует по времени и записывает лог."""
    events = (
        scenario_ssh_bruteforce() + scenario_apache_exploit()
        + scenario_eternalblue() + scenario_dns_flood()
        + scenario_nmap_scan() + scenario_heartbleed()
        + scenario_normal_traffic()
    )
    events.sort(key=lambda event: event["timestamp"])
    lines = [json.dumps(event, ensure_ascii=False) for event in events]
    # Повреждённые строки вставляем в середину лога.
    lines.insert(len(lines) // 3, BROKEN_LINES[0])
    lines.insert(2 * len(lines) // 3, BROKEN_LINES[1])
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_FILE, "w", encoding="utf-8", newline="\n") as file:
        file.write("\n".join(lines) + "\n")

    counts = {}
    for event in events:
        counts[event["event_type"]] = counts.get(event["event_type"], 0) + 1
    print(f"Лог записан: {OUTPUT_FILE}")
    print(f"Событий: {len(events)}, повреждённых строк: {len(BROKEN_LINES)}")
    for event_type in sorted(counts):
        print(f"  {event_type}: {counts[event_type]}")


if __name__ == "__main__":
    main()
