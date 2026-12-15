#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Инвентаризация и управляемое обновление ViPNet Client на рабочих станциях.

Требуется: paramiko (в виртуальном окружении uv или через пакет ALT)
Запускать на управляющем ПК от обычного администратора, НЕ от root.
Сначала проверяйте на одном АРМ. Сеть должна быть вашей/администрируемой.
"""

import argparse
import configparser
import json
import base64
import concurrent.futures
import csv
import getpass
import hashlib
import ipaddress
import os
import stat
from pathlib import Path
import posixpath
import re
import shlex
import socket
import sys
import time
from datetime import datetime, date
from contextlib import contextmanager

try:
    import paramiko
except ImportError:
    sys.exit("Нет paramiko. Установи в uv-окружение: uv pip install --python .venv/bin/python paramiko")

DST_DIR = Path("dst")
RPM_NAME = "vipnetclient-gui_gost_x86-64_5.0.0-7877.rpm"
PASSWORD_CSV_NAME = "vipnet_dst_credentials.csv"
CONFIG_DIR = None
DST_PREFIX = "EXAMPLE_Client_"
SSH_USER = "user"
SSH_PORT = 22
# Каждый запуск создаёт уникальную директорию во временной папке АРМ.
# Старые ~/.vipnet-fleet могут принадлежать root; их не трогаем.
REMOTE_DIRNAME = "vipnet-fleet.XXXXXXXX"
REMOTE_TMP_PREFIX = "/tmp/vipnet-fleet."
CONNECTION_TIMEOUT = 7
COMMAND_TIMEOUT = 35
ROOT_TIMEOUT = 420
KEYS_TIMEOUT = 180
# Повторяем только безопасные операции ЧТЕНИЯ/подключения до любых изменений.
PREFLIGHT_ATTEMPTS = 3
PREFLIGHT_RETRY_DELAY = 2
# Обновляем только ключи, выпущенные СТРОГО РАНЬШЕ пороговой даты.
# Ключи от пороговой даты и позднее, а также с неизвестной датой, не трогаем.
KEY_ISSUED_CUTOFF = date(2000, 1, 1)

# Контрольная связь ViPNet после установки DST.
CONTROL_NODE_ID = ""
CONTROL_NODE_NAME = ""
CONTROL_NODE_ACCESS_IP = ""
NODE_VERIFY_ATTEMPTS = 3
NODE_VERIFY_DELAY = 2

# Дополнительный диагностический сервис. Проверка выполняется с АРМ.
SERVICE_HOST = ""
SERVICE_DNS_TIMEOUT = 10
SERVICE_PING_TIMEOUT = 12


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def find_files(require_rpm=True):
    if not DST_DIR.is_dir():
        sys.exit(f"Не найдена папка DST:\n{DST_DIR}")
    mapping = {}
    pat = re.compile(r"^" + re.escape(DST_PREFIX) + r"(\d+)\.dst$", re.I)
    for f in DST_DIR.rglob("*"):
        if not f.is_file():
            continue
        m = pat.fullmatch(f.name)
        if not m:
            continue
        no = str(int(m.group(1)))
        if no in mapping:
            sys.exit(f"Повторный DST для клиента {no}: {mapping[no]} и {f}")
        mapping[no] = f
    # Рядом со скриптом, в стандартной local/ (даже при внешнем DST_DIR),
    # затем в текущем каталоге запуска и у файлов DST.
    script_dir = Path(__file__).resolve().parent
    rpm_candidates = list(dict.fromkeys([
        script_dir / RPM_NAME,
        script_dir / "local" / RPM_NAME,
        Path.cwd() / RPM_NAME,
        DST_DIR / RPM_NAME,
        DST_DIR.parent / RPM_NAME,
    ]))
    rpm = next((x for x in rpm_candidates if x.is_file()), None)
    if not mapping:
        sys.exit(f"В {DST_DIR} не найдены файлы {DST_PREFIX}<номер>.dst")
    if rpm is None and require_rpm:
        places = "\n".join(f"  - {x}" for x in rpm_candidates)
        sys.exit(f"Не найден нужный RPM: {RPM_NAME}. Проверены пути:\n{places}")
    return mapping, rpm



def load_passwords(mapping):
    """Читает подготовленную локальную таблицу. Пароли не печатает; передаёт по SSH при установке.
    В CSV ключом служит client_id; не IP и не предполагаемый порядковый номер АРМ.
    """
    candidates = ([CONFIG_DIR / PASSWORD_CSV_NAME] if CONFIG_DIR is not None else [])
    candidates += [Path(__file__).resolve().parent / PASSWORD_CSV_NAME, DST_DIR / PASSWORD_CSV_NAME]
    existing = list(dict.fromkeys(f.resolve() for f in candidates if f.is_file()))
    if len(existing) > 1 and len({sha256_file(f) for f in existing}) > 1:
        sys.exit("НАЙДЕНЫ РАЗНЫЕ таблицы паролей!\n" + "\n".join(str(f) for f in existing)
                 + "\nОставь одну исправленную CSV, иначе можно взять старый пароль.")
    path = existing[0] if existing else None
    if path is None:
        print("ВНИМАНИЕ: таблица паролей не найдена. Инвентаризация доступна, обновление отключено.")
        print("Положи " + PASSWORD_CSV_NAME + " рядом с локальной конфигурацией или в папку DST.")
        return {}, None
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        sys.exit(f"НЕБЕЗОПАСНЫЕ права на таблицу паролей: {path} ({oct(mode)}). Выполни chmod 600 на файле.")
    creds = {}
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle, delimiter=";")
        simple_fields = {"client_id", "password"}
        legacy_fields = {"client_id", "dst_file", "password", "source_pdf", "review_status"}
        fieldnames = reader.fieldnames or []
        fields = set(fieldnames)
        simple = fields == simple_fields and len(fieldnames) == len(simple_fields)
        legacy = legacy_fields.issubset(fields) and len(fieldnames) == len(fields)
        if not (simple or legacy):
            sys.exit("Некорректные заголовки CSV таблицы паролей. Используйте client_id;password "
                     "или прежний формат из пяти колонок.")
        required = simple_fields if simple else legacy_fields
        for line, row in enumerate(reader, 2):
            if None in row or any(row.get(key) is None for key in required):
                sys.exit(f"В строке {line} CSV неверное число столбцов")
            raw_no = row["client_id"].strip()
            if not re.fullmatch(r"[0-9]+", raw_no) or int(raw_no) == 0:
                sys.exit(f"Неверный client_id в CSV, строка {line}; нужен номер из имени DST")
            no = str(int(raw_no))
            if no in creds:
                sys.exit(f"Дублирующийся client_id {no} в CSV")
            if legacy:
                dst_file = mapping[no].name if no in mapping else f"{DST_PREFIX}{no}.dst"
                if row["dst_file"].strip().lower() != dst_file.lower():
                    sys.exit(f"ID и имя DST не совпадают в CSV, строка {line}")
            password = row["password"]
            if not password or not re.fullmatch(r"[a-zA-Z0-9]{14}", password):
                sys.exit(f"Пароль в строке {line} не отвечает ожидаемому формату (14 латинских букв/цифр)")
            # Короткий CSV предназначен исключительно для уже сверенных
            # паролей. В старом формате отметка проверки сохраняет значение.
            creds[no] = {
                "password": password,
                "source_pdf": "двухколоночная таблица паролей" if simple else row["source_pdf"].strip(),
                "review_status": "ПРОВЕРЕНО" if simple else row["review_status"].strip(),
            }
    if simple:
        print("Формат два столбца: внесённые пароли считаются сверенными администратором. "
              "Не используйте здесь непроверенные результаты распознавания PDF.")
    print(f"Таблица паролей: {len(creds)} записей ({path}). Значения скрыты.")
    unknown = set(creds) - set(mapping)
    if unknown:
        print(f"В таблице есть {len(unknown)} клиентов без соответствующего DST; они игнорируются.")
    return creds, path


# Реальная топология и параметры организации задаются только локально.
DEFAULT_NETWORKS = ()
ALLOW_NEW_HOST_KEYS = False
ALLOW_UNVERIFIED_PASSWORDS = False
ALLOW_CHANGED_PREFIX = False


def resolve_config_path(explicit=None, directory=None):
    """Новая INI по умолчанию, старый JSON — без обязательной миграции."""
    if explicit is not None:
        return Path(explicit).expanduser().resolve()
    root = Path.cwd() if directory is None else Path(directory)
    current, legacy = root / "conf/settings.ini", root / "config.local.json"
    if current.exists() and legacy.exists():
        raise ValueError("Найдены conf/settings.ini и config.local.json. Укажите нужный файл через --config, чтобы не смешать настройки.")
    if current.exists():
        return current.resolve()
    if legacy.exists():
        return legacy.resolve()
    raise ValueError("Настройки ещё не созданы. Выполните ./setup.sh и заполните conf/settings.ini.")


def read_config_data(path):
    """INI с комментариями или прежний JSON; далее общая строгая проверка."""
    if path.suffix.lower() == ".json":
        return json.loads(path.read_text(encoding="utf-8-sig"))
    if path.suffix.lower() != ".ini":
        raise ValueError("Формат настроек должен быть .ini или .json")
    parser = configparser.ConfigParser(interpolation=None, delimiters=("=",), strict=True)
    parser.read_string(path.read_text(encoding="utf-8-sig"))
    if parser.defaults():
        raise ValueError("Секция DEFAULT не поддерживается")
    sections = {
        "files": {"dst_dir", "dst_prefix", "rpm_name", "password_csv_name"},
        "network": {"networks", "ssh_user", "ssh_port"},
        "verification": {"key_issued_cutoff", "control_node_id", "control_node_name", "control_node_ip", "service_host"},
        "safety": {"allow_new_host_keys", "allow_unverified_passwords", "allow_changed_prefix"},
    }
    result = {}
    for section in parser.sections():
        if section not in sections:
            raise ValueError(f"Неизвестный раздел [{section}]")
        for key, value in parser.items(section, raw=True):
            if key not in sections[section]:
                raise ValueError(f"Неизвестное поле [{section}] {key}")
            if key == "networks":
                result[key] = [part.strip() for part in re.split(r"[,\n]", value) if part.strip()]
            elif key == "ssh_port":
                result[key] = int(value)
            elif key.startswith("allow_"):
                result[key] = parser.getboolean(section, key)
            else:
                result[key] = value
    return result


def load_config(path):
    """Загрузить обязательную локальную конфигурацию без секретов."""
    global DST_DIR, RPM_NAME, PASSWORD_CSV_NAME, DST_PREFIX, SSH_USER, SSH_PORT, CONFIG_DIR
    global KEY_ISSUED_CUTOFF, CONTROL_NODE_ID, CONTROL_NODE_NAME, CONTROL_NODE_ACCESS_IP, SERVICE_HOST
    global DEFAULT_NETWORKS, ALLOW_NEW_HOST_KEYS, ALLOW_UNVERIFIED_PASSWORDS, ALLOW_CHANGED_PREFIX
    path = Path(path).expanduser().resolve()
    try:
        data = read_config_data(path)
        if not isinstance(data, dict):
            raise ValueError("ожидается JSON-объект")
        required_hints = {
            "dst_dir": "каталог с полученными DST-файлами (обычно local/dst/)",
            "dst_prefix": "общая часть имени DST до номера; TEST_Client_123.dst → TEST_Client_",
            "networks": "утверждённые частные подсети от сетевого администратора (CIDR)",
            "key_issued_cutoff": "согласованный порог даты выпуска ключей, поле Keys issued on в vipnetclient info (ГГГГ-ММ-ДД)",
            "control_node_id": "столбец ID нужного узла из vipnetclient list --nodes",
            "control_node_name": "столбец Name той же строки из vipnetclient list --nodes",
            "control_node_ip": "столбец Access IP той же строки из vipnetclient list --nodes",
            "service_host": "доменное имя реально используемого внутреннего сервиса, без https:// и пути",
        }
        required = set(required_hints)
        allowed = required | {"rpm_name", "password_csv_name", "ssh_user", "ssh_port",
                              "allow_new_host_keys", "allow_unverified_passwords", "allow_changed_prefix"}
        missing = [key for key in required_hints if key not in data or data[key] is None
                   or (isinstance(data[key], str) and not data[key].strip())
                   or (key == "networks" and data[key] == [])]
        if missing:
            details = "\n".join(f"  {key}: {required_hints[key]}" for key in missing)
            raise ValueError("Заполните обязательные поля:\n" + details
                             + "\nПодробные примеры: conf/settings.example.ini и conf/README.md")
        unknown = data.keys() - allowed
        if unknown:
            raise ValueError("неизвестные поля: " + ", ".join(sorted(unknown)))
        def nonempty(key, default=None):
            value = data.get(key, default)
            if not isinstance(value, str) or not value.strip() or any(c in value for c in "\r\n\0"):
                raise ValueError(f"{key}: нужна непустая строка")
            return value
        def basename(key, default):
            value = nonempty(key, default)
            if Path(value).name != value or value in {".", ".."}:
                raise ValueError(f"{key}: нужно только имя файла")
            return value
        def flag(key):
            value = data.get(key, False)
            if type(value) is not bool:
                raise ValueError(f"{key}: ожидается true/false")
            return value
        dst_dir = Path(nonempty("dst_dir")).expanduser()
        dst_dir = (path.parent / dst_dir).resolve()
        prefix = nonempty("dst_prefix")
        if not re.fullmatch(r"[A-Za-z0-9_-]*Client_", prefix):
            raise ValueError("dst_prefix должен завершаться на Client_")
        raw_nets = data["networks"]
        if not isinstance(raw_nets, list) or not raw_nets:
            raise ValueError("networks: нужен непустой список управляемых подсетей")
        networks = tuple(str(validate_network(raw)) for raw in raw_nets)
        cutoff = date.fromisoformat(nonempty("key_issued_cutoff"))
        node_id = nonempty("control_node_id").upper()
        if not re.fullmatch(r"[A-F0-9]{8}", node_id):
            raise ValueError("control_node_id: ожидается 8 hex-символов")
        node_name = nonempty("control_node_name")
        access_ip = str(ipaddress.IPv4Address(nonempty("control_node_ip")))
        host = nonempty("service_host")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", host):
            raise ValueError("service_host: некорректное имя")
        user = nonempty("ssh_user", "user")
        port = data.get("ssh_port", 22)
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("ssh_port: ожидается 1..65535")
        rpm_name = basename("rpm_name", "vipnetclient-gui_gost_x86-64_5.0.0-7877.rpm")
        csv_name = basename("password_csv_name", "vipnet_dst_credentials.csv")
        allow_new = flag("allow_new_host_keys")
        allow_unverified = flag("allow_unverified_passwords")
        allow_prefix = flag("allow_changed_prefix")
    except (OSError, ValueError, TypeError, configparser.Error) as exc:
        raise ValueError(f"Ошибка конфигурации {path}: {exc}") from exc
    CONFIG_DIR = path.parent
    DST_DIR, DST_PREFIX, DEFAULT_NETWORKS = dst_dir, prefix, networks
    RPM_NAME, PASSWORD_CSV_NAME, SSH_USER, SSH_PORT = rpm_name, csv_name, user, port
    KEY_ISSUED_CUTOFF = cutoff
    CONTROL_NODE_ID, CONTROL_NODE_NAME, CONTROL_NODE_ACCESS_IP, SERVICE_HOST = node_id, node_name, access_ip, host
    ALLOW_NEW_HOST_KEYS, ALLOW_UNVERIFIED_PASSWORDS, ALLOW_CHANGED_PREFIX = allow_new, allow_unverified, allow_prefix


def validate_network(raw):
    if not isinstance(raw, str):
        raise ValueError("подсеть должна быть строкой CIDR")
    network = ipaddress.ip_network(raw, strict=False)
    private = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    if network.version != 4 or network.num_addresses > 4096 or not any(network.subnet_of(n) for n in private):
        raise ValueError(f"Разрешены только частные IPv4 RFC1918 не больше /20: {raw}")
    return network


def require_authorized_ip(ip):
    addr = ipaddress.IPv4Address(ip)
    if not any(addr in ipaddress.ip_network(n) for n in DEFAULT_NETWORKS):
        raise ValueError(f"IP {addr} вне разрешённых локальных подсетей")
    return str(addr)


def credential_allowed(credential):
    return credential.get("review_status") == "ПРОВЕРЕНО" or ALLOW_UNVERIFIED_PASSWORDS


class C:
    """ANSI-цвета только для терминалов; отчёты остаются обычным текстом."""
    enabled = sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
    RESET = "\033[0m"
    BOLD = "\033[1m"
    CYAN = "\033[96m"
    BLUE = "\033[94m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    MAGENTA = "\033[95m"
    GRAY = "\033[90m"

    @classmethod
    def paint(cls, value, code):
        value = str(value)
        return (code + value + cls.RESET) if cls.enabled else value


def title(value):
    print("\n" + C.paint("━" * 78, C.BLUE))
    print(C.paint("  " + value, C.BOLD + C.CYAN))
    print(C.paint("━" * 78, C.BLUE))


def colored_status(status):
    text = str(status)
    if "КОНФЛИКТ VIPNET ID" in text.upper():
        return C.paint(text, C.BOLD + C.MAGENTA)
    if any(x in text.upper() for x in ("СТАРЫЕ КЛЮЧИ УДАЛЕНЫ", "КРИТИЧ", "ВОССТАНОВ", "КЛЮЧИ НЕ УСТАНОВЛЕНЫ")):
        return C.paint(text, C.BOLD + C.MAGENTA)
    if any(x in text.upper() for x in ("ОШИБКА", "НЕ УСТАНОВЛЕН", "AUTHENTICATION FAILED", "НЕ ПРОЙДЕН", "SSH/", "НЕТ ДОСТУПА")):
        return C.paint(text, C.RED)
    if any(x in text.upper() for x in ("ПРОПУСК", "ПРОПУЩЕНО", "ПРОВЕР", "НЕТ DST", "НЕ ПОДОШЁЛ")):
        return C.paint(text, C.YELLOW)
    if text == "OK" or "УСПЕХ" in text.upper() or "ОБНОВЛЕНО" in text.upper():
        return C.paint(text, C.GREEN)
    return text


def can_connect(ip):
    try:
        with socket.create_connection((str(ip), SSH_PORT), timeout=1.2):
            return True
    except (OSError, TimeoutError):
        return False


def scan_networks(network_strings):
    """Сканирует одну/несколько сетей, без дубликатов IP, с индикацией диапазона."""
    all_hosts = set()
    for raw in network_strings:
        try:
            network = validate_network(raw)
        except ValueError as exc:
            raise ValueError(f"Неверная подсеть {raw}: {exc}")
        if not any(network.subnet_of(ipaddress.ip_network(n)) for n in DEFAULT_NETWORKS):
            raise ValueError(f"Подсеть {raw} вне разрешённых локальных подсетей")
        first = str(network.network_address)
        last = str(network.broadcast_address)
        print(C.paint(f"\n  Сеть: {raw} → {network} ({first} — {last})", C.CYAN), flush=True)
        address_list = [str(ip) for ip in network.hosts()]
        with concurrent.futures.ThreadPoolExecutor(max_workers=96) as pool:
            available = list(pool.map(can_connect, address_list))
        found = {ip for ip, ok in zip(address_list, available) if ok}
        all_hosts.update(found)
        print(C.paint(f"  SSH доступен: {len(found)}; всего уникальных: {len(all_hosts)}", C.GRAY), flush=True)
    return sorted(all_hosts, key=ipaddress.ip_address)


def choose_operation():
    print("\nВыберите действие:")
    print("1 — Обновление одного АРМ (IP вручную)")
    print("2 — Массовое обновление: " + ", ".join(DEFAULT_NETWORKS))
    print("3 — Восстановление DST на одном АРМ (IP + номер Client_N, без RPM и deletekeys)")
    print("4 — Обновление выбранной подсети (CIDR)")
    print("5 — Повторить только ошибки из последнего итогового CSV")
    print("6 — Назначить конкретный DST одному IP (исправить дубликат ViPNet)")
    print("7 — Аудит всех настроенных сетей (ViPNet, контрольный узел, сервис; без установки)")
    print("0 — Выход")
    while True:
        try:
            choice = input("Выбор: ").strip()
        except EOFError:
            sys.exit("Для меню нужен ввод. Для аудита без выбора пункта используйте --audit.")
        if choice in {"0", "1", "2", "3", "4", "5", "6", "7"}:
            return choice
        print("Неверный выбор. Введите номер от 0 до 7.")


def choose_hosts(c):
    if c == "3":
        return None, False
    if c == "6":
        return "manual_assign", False
    if c == "1":
        try:
            ip = require_authorized_ip(input("IP компьютера: ").strip())
        except ValueError:
            sys.exit("Неверный IP-адрес")
        return [ip], False
    if c == "2":
        title("СКАНИРОВАНИЕ НАСТРОЕННЫХ СЕТЕЙ")
        hosts = scan_networks(DEFAULT_NETWORKS)
        print(C.paint(f"\nУникальных IP с открытым SSH: {len(hosts)}", C.BOLD + C.CYAN))
        return hosts, True
    if c == "7":
        title("АУДИТ НАСТРОЕННЫХ СЕТЕЙ — ТОЛЬКО ПРОВЕРКИ")
        hosts = scan_networks(DEFAULT_NETWORKS)
        print(C.paint(f"\nУникальных IP с открытым SSH: {len(hosts)}", C.BOLD + C.CYAN))
        return hosts, "audit"
    if c == "4":
        raw = input("Подсеть (например 192.168.56.0/24): ").strip()
        try:
            hosts = scan_networks((raw,))
        except ValueError as exc:
            sys.exit(str(exc))
        print(C.paint(f"\nIP с открытым SSH: {len(hosts)}", C.BOLD + C.CYAN))
        return hosts, True
    if c == "5":
        reports = list(Path.cwd().glob('vipnet_fleet_final_*.csv'))
        reports.extend(Path.cwd().glob('vipnet_2026_final_*.csv'))
        if not reports:
            sys.exit('В текущей папке нет итогового CSV обновления (vipnet_fleet_final_*.csv или vipnet_2026_final_*.csv). '
                     'Выбери режим 1 или 2.')
        report = max(reports, key=lambda p: (p.stat().st_mtime, p.name))
        # Нельзя выполнять штатное обновление на узле, где ключи удалены!
        # Его восстанавливают отдельно через режим 3 (IP + Client_N).
        retry_statuses = {'ОШИБКА', 'ОШИБКА ROOT', 'ОШИБКА ЗАВИСИМОСТЕЙ'}
        ips = set()
        critical = []
        with report.open('r', encoding='utf-8-sig', newline='') as fh:
            reader = csv.DictReader(fh, delimiter=';')
            if not reader.fieldnames or not {'ip', 'outcome'}.issubset(reader.fieldnames):
                sys.exit('Некорректный итоговый CSV: нет колонок ip / outcome')
            for row in reader:
                try:
                    ip = require_authorized_ip((row.get('ip') or '').strip())
                except ValueError:
                    continue
                status = (row.get('outcome') or '').strip()
                if status in retry_statuses:
                    ips.add(ip)
                if status in {'КЛЮЧИ НЕ УСТАНОВЛЕНЫ', 'ПРОВЕРИТЬ КЛЮЧИ/VPN'}:
                    critical.append((ip, row.get('client_id') or '?'))
        if critical:
            ips.difference_update(ip for ip, _ in critical)
            print(C.paint('ВНИМАНИЕ: АРМ с возможным отсутствием ключей '
                          'не добавлены в повторное обновление:', C.BOLD + C.MAGENTA))
            for ip, number in critical:
                print(f'  {ip}: Client_{number} — проверь и используй режим 3')
        if not ips:
            sys.exit(f'В отчёте {report.name} нет ошибок, допустимых для повторного обновления.')
        hosts = sorted(ips, key=ipaddress.ip_address)
        print(C.paint(f'Повторяю {len(hosts)} проблемных IP из {report.name} '
                      '(без полного сканирования сетей):', C.CYAN))
        for ip in hosts:
            print(f'  {ip}')
        return hosts, True
    raise ValueError(f"Неизвестный режим: {c}")


def ssh_fingerprint(key):
    """OpenSSH-style fingerprint for comparing host keys across ARMs."""
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


class AcceptNewHostKey(paramiko.MissingHostKeyPolicy):
    """Trust on first use: save NEW host keys without a prompt.

    Key changes for KNOWN IPs remain blocked by Paramiko's normal verification.
    There is no cryptographic verification of an IP's identity the first time it
    appears: run on a trusted admin network and verify fingerprints out of band.
    """

    def missing_host_key(self, client, hostname, key):
        file = Path.home() / ".ssh" / "known_hosts"
        file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        file.parent.chmod(0o700)
        client.get_host_keys().add(hostname, key.get_name(), key)
        client.save_host_keys(str(file))
        file.chmod(0o600)


def connect(ip, password):
    ip = require_authorized_ip(ip)
    ssh = paramiko.SSHClient()
    ssh.load_system_host_keys()
    known_hosts = Path.home() / ".ssh" / "known_hosts"
    if known_hosts.is_file():
        ssh.load_host_keys(str(known_hosts))
    # No per-IP prompts. Existing hosts MUST still match their saved keys.
    ssh.set_missing_host_key_policy(AcceptNewHostKey() if ALLOW_NEW_HOST_KEYS else paramiko.RejectPolicy())
    try:
        ssh.connect(ip, port=SSH_PORT, username=SSH_USER, password=password or None,
                    timeout=CONNECTION_TIMEOUT, auth_timeout=CONNECTION_TIMEOUT,
                    banner_timeout=CONNECTION_TIMEOUT, look_for_keys=True, allow_agent=True)
    except Exception:
        ssh.close()
        raise
    return ssh



def run(ssh, command, timeout=COMMAND_TIMEOUT):
    # Используется для коротких команд без запросов пароля.
    stdin, stdout, stderr = ssh.exec_command(command, timeout=timeout)
    stdin.close()
    chan = stdout.channel
    end = time.monotonic() + timeout
    output, errors = [], []
    while time.monotonic() < end:
        while chan.recv_ready():
            output.append(chan.recv(65536))
        while chan.recv_stderr_ready():
            errors.append(chan.recv_stderr(65536))
        if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
            rc = chan.recv_exit_status()
            return rc, b"".join(output).decode("utf-8", "replace") + b"".join(errors).decode("utf-8", "replace")
        time.sleep(0.05)
    chan.close()
    raise TimeoutError(f"Истекло время команды: {command[:80]}")


def run_tty(ssh, command, password, timeout, label):
    """Выполнить команду в PTY, однократно ответив на парольный запрос.
    Секрет не записывается в argv/скрипт на целевом ПК.
    """
    chan = ssh.get_transport().open_session()
    chan.get_pty(term="vt100", width=130, height=30)
    chan.exec_command(command)
    text = ""
    sent = False
    ended = time.monotonic() + timeout
    pattern = re.compile(r"(?i)(?:password|пароль|passwort|парольная фраза)[^\r\n:]{0,55}:\s*$")
    while time.monotonic() < ended:
        if chan.recv_ready():
            chunk = chan.recv(65536).decode("utf-8", "replace")
            text += chunk
            if not sent and pattern.search(text[-500:]):
                if password is None:
                    chan.close()
                    return 2, f"{label}: требуется пароль, но он не указан"
                chan.send(password + "\n")
                sent = True
        if chan.exit_status_ready() and not chan.recv_ready():
            rc = chan.recv_exit_status()
            chan.close()
            if password:
                text = text.replace(password, "[СКРЫТО]")
            return rc, text
        time.sleep(0.07)
    chan.close()
    raise TimeoutError(f"Таймаут ({label}) — проверь АРМ вручную")



def install_dst_with_password(ssh, remote_dst, password, timeout=KEYS_TIMEOUT):
    """Устанавливает DST с паролем через SSH stdin.

    Официальный интерфейс ViPNet 5: `installkeys path --psw password`.
    Пароль НЕ появляется в SSH-команде, журнале или истории shell; shell читает
    его из stdin и подставляет только в argv процесса vipnetclient.
    ВАЖНО: пока работает vipnetclient, привилегированные пользователи АРМ
    потенциально могут увидеть пароль через /proc/<PID>/cmdline.
    """
    if not password or "\n" in password or "\r" in password:
        return 2, "Нет безопасно передаваемого пароля DST"
    inner = (
        "IFS= read -r __VIPNET_DST_PSW || exit 97; "
        "exec vipnetclient installkeys " + shlex.quote(remote_dst) +
        ' --psw "$__VIPNET_DST_PSW"'
    )
    command = "sh -c " + shlex.quote(inner)
    stdin, stdout, stderr = ssh.exec_command(command, timeout=timeout)
    stdin.write(password + "\n")
    stdin.flush()
    stdin.channel.shutdown_write()
    channel = stdout.channel
    end = time.monotonic() + timeout
    out, err = [], []
    while time.monotonic() < end:
        while channel.recv_ready():
            out.append(channel.recv(65536))
        while channel.recv_stderr_ready():
            err.append(channel.recv_stderr(65536))
        if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
            rc = channel.recv_exit_status()
            result = (b"".join(out) + b"".join(err)).decode("utf-8", "replace")
            return rc, result.replace(password, "[СКРЫТО]")
        time.sleep(0.07)
    channel.close()
    raise TimeoutError("Таймаут установки DST; проверь состояние ключей на АРМ")



def install_dst_with_o0_retry(ssh, remote_dst, password):
    """Одна повторная попытка после `Wrong password` с O -> 0.

    Используется только при явной ошибке пароля. DST и RPM не передаются
    повторно, `deletekeys` не вызывается, секреты не печатаются.
    Если в пароле несколько заглавных O, заменяются все сразу —
    это ровно одна альтернативная попытка, не перебор комбинаций.
    """
    rc, output = install_dst_with_password(ssh, remote_dst, password)
    if rc == 0:
        return rc, output, False
    bad_password = re.search(
        r"wrong\s+password|неверн\w*\s+парол\w*|неправильн\w*\s+парол\w*",
        output, flags=re.IGNORECASE,
    )
    alternate = password.replace("O", "0")
    if not bad_password or alternate == password:
        return rc, output, False
    print("ViPNet отклонил пароль. Повторяю установку этого DST, заменив O на 0 (одна попытка)...")
    retry_rc, retry_output = install_dst_with_password(ssh, remote_dst, alternate)
    return retry_rc, retry_output, True


def get_vipnet_field(info, field):
    """Читаем значение конкретного поля, а не ищем Client_N по всему выводу."""
    m = re.search(r"(?im)^[ \t]*" + re.escape(field) + r"(?:[ \t]*:[ \t]*|[ \t]+)([^\r\n]*?)[ \t]*\r?$", info)
    return m.group(1).strip() if m else ""


def parse_keys_issued_on(info):
    """Дата выпуска текущего набора по `vipnetclient info`.

    Нам нужен однозначный формат YYYY-MM-DD. Если поле отсутствует,
    невалидно или встречается неоднократно — обновление запрещено.
    """
    matches = re.findall(r"(?im)^[ \t]*Keys issued on(?:[ \t]*:[ \t]*|[ \t]+)([^\r\n]*?)[ \t]*\r?$", info)
    if len(matches) != 1:
        return None
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2})(?:[ T]\d{2}:\d{2}:\d{2})?", matches[0].strip())
    if not match:
        return None
    try:
        return date.fromisoformat(match.group(1))
    except ValueError:
        return None


def parse_vipnet_nodes(output):
    """Разбирает `vipnetclient list --nodes` по колонкам ID Type Access IP Name.

    `server*` тоже допустимый тип; имена содержат пробелы. Заголовок
    и диагностические строки не превращаются в сетевые узлы.
    """
    nodes = {}
    for line in output.splitlines():
        match = re.match(
            r"^\s*([0-9a-fA-F]{8})\s+((?:client|server)\*?)\s+"
            r"(\S+)\s+(.+?)\s*$", line, flags=re.I,
        )
        if match:
            node_id, kind, access_ip, name = match.groups()
            nodes[node_id.upper()] = {"type": kind, "access_ip": access_ip, "name": name}
    return nodes


def read_vipnet_nodes(ssh):
    """Только чтение: не изменяет ключи, правила и конфигурацию ViPNet."""
    rc, output = run(ssh, "LC_ALL=C vipnetclient list --nodes", timeout=55)
    if rc != 0:
        raise RuntimeError("vipnetclient list --nodes завершился с кодом "
                           + str(rc) + ": " + output[-350:])
    nodes = parse_vipnet_nodes(output)
    if not nodes:
        raise RuntimeError("vipnetclient list --nodes не вернул ни одной распознанной строки")
    return nodes


def describe_nodes(nodes):
    return ", ".join(f"{key} ({value['name']})" for key, value in sorted(nodes.items()))


def verify_control_node(ssh, item, before_nodes=None, attempts=NODE_VERIFY_ATTEMPTS):
    """Проверка контрольного узла только по READ-ONLY list --nodes, без каких-либо повторных установок.

    Возвращает (успех, причина). При неудаче сохраняет честный статус в CSV.
    Список добавленных узлов вычисляем только при доступном снимке ДО замены DST.
    """
    last_error = ""
    for attempt in range(attempts):
        try:
            nodes = read_vipnet_nodes(ssh)
            item["nodes_after"] = describe_nodes(nodes)
            if before_nodes is not None:
                added = {k: v for k, v in nodes.items() if k not in before_nodes}
                item["nodes_added"] = describe_nodes(added) or "нет новых узлов"
            else:
                item["nodes_added"] = "сравнение недоступно (нет снимка ДО)"
            control = nodes.get(CONTROL_NODE_ID)
            if control:
                item["control_node_ip"] = control["access_ip"]
                if control["name"] == CONTROL_NODE_NAME and control["access_ip"] == CONTROL_NODE_ACCESS_IP:
                    item["control_node_status"] = "НАЙДЕН"
                    return True, (f"Контрольный узел найден: {CONTROL_NODE_NAME}, ID {CONTROL_NODE_ID}, "
                                  f"IP {CONTROL_NODE_ACCESS_IP}")
                last_error = (f"Контрольный узел ID {CONTROL_NODE_ID} присутствует, но параметры отличаются: "
                              f"имя={control['name']}, Access IP={control['access_ip']}")
                item["control_node_status"] = "НЕ СОВПАДАЕТ"
            else:
                last_error = f"контрольный узел (ID {CONTROL_NODE_ID}) отсутствует в списке сетевых узлов"
                item["control_node_status"] = "ОТСУТСТВУЕТ"
        except Exception as exc:
            last_error = f"Не удалось прочитать список узлов: {type(exc).__name__}: {exc}"
            item["control_node_status"] = "НЕ ПРОВЕРЕН"
        if attempt < attempts - 1:
            time.sleep(NODE_VERIFY_DELAY)
    return False, last_error


def check_service(ssh, item, phase="before"):
    """Диагностика внутреннего DNS и ICMP с удалённого АРМ, БЕЗ изменений.

    Сохраняет результат в отдельных полях отчёта. Ошибка не влияет на
    допуск к обновлению ViPNet: ICMP может быть заблокирован политикой сети.
    phase="before" — инвентаризация, phase="after" — после установки DST.
    """
    if phase not in {"before", "after"}:
        raise ValueError("Неправильный этап диагностики Сервис")
    prefix = "service_" + phase + "_"
    item[prefix + "status"] = "НЕ ПРОВЕРЕН"
    item[prefix + "ip"] = ""
    item[prefix + "rtt_ms"] = ""
    item[prefix + "detail"] = ""
    # Проверяем имя отдельно, чтобы отличить неполадки внутреннего DNS
    # от отсутствия ответа ICMP при работающем разрешении имени.
    try:
        rc, dns_out = run(ssh, "LC_ALL=C getent ahostsv4 " + shlex.quote(SERVICE_HOST),
                          timeout=SERVICE_DNS_TIMEOUT)
    except (TimeoutError, OSError, EOFError) as exc:
        item[prefix + "status"] = "ТАЙМАУТ DNS"
        item[prefix + "detail"] = f"{type(exc).__name__}: {str(exc)[:160]}"
        return False
    except Exception as exc:
        item[prefix + "status"] = "ОШИБКА DNS"
        item[prefix + "detail"] = f"{type(exc).__name__}: {str(exc)[:160]}"
        return False
    ip_found = ""
    if rc == 0:
        for line in dns_out.splitlines():
            parts = line.split()
            if not parts:
                continue
            try:
                ip_found = str(ipaddress.IPv4Address(parts[0]))
                break
            except ValueError:
                continue
    if not ip_found:
        item[prefix + "status"] = "DNS ОШИБКА"
        item[prefix + "detail"] = "Имя не разрешено через getent ahostsv4" + (
            ": " + dns_out.strip()[-180:] if dns_out.strip() else "")
        return False
    item[prefix + "ip"] = ip_found
    # Пингуем полученный IP, чтобы не запускать второе DNS-разрешение.
    # -n убирает обратный DNS, -c 2 ограничивает число пакетов, -W 2 — ожидание.
    cmd = "LC_ALL=C ping -n -c 2 -W 2 " + shlex.quote(ip_found)
    try:
        ping_rc, ping_out = run(ssh, cmd, timeout=SERVICE_PING_TIMEOUT)
    except (TimeoutError, OSError, EOFError) as exc:
        item[prefix + "status"] = "ТАЙМАУТ PING"
        item[prefix + "detail"] = f"{type(exc).__name__}: {str(exc)[:160]}"
        return False
    except Exception as exc:
        item[prefix + "status"] = "ОШИБКА PING"
        item[prefix + "detail"] = f"{type(exc).__name__}: {str(exc)[:160]}"
        return False

    # Нормальный пример: rtt min/avg/max/mdev = 2.0/4.3/6.7/...
    avg = re.search(r"(?im)^(?:rtt|round-trip)\s+min/avg/max/(?:mdev|stddev)\s*=\s*"
                    r"[0-9.,]+/([0-9.,]+)/", ping_out)
    if avg:
        item[prefix + "rtt_ms"] = avg.group(1).replace(",", ".")
    else:
        single = re.search(r"\btime[=<]\s*([0-9.,]+)\s*ms", ping_out, flags=re.I)
        if single:
            item[prefix + "rtt_ms"] = single.group(1).replace(",", ".")

    if ping_rc == 0:
        item[prefix + "status"] = "ОТВЕЧАЕТ"
        item[prefix + "detail"] = "ICMP-ответ получен"
        return True
    if ping_rc == 127 or re.search(r"(?i)ping:.*(?:not found|command not found)", ping_out):
        item[prefix + "status"] = "PING НЕ НАЙДЕН"
    elif re.search(r"(?i)(operation not permitted|permission denied|socket:.*not permitted)", ping_out):
        item[prefix + "status"] = "PING ЗАПРЕЩЁН"
    else:
        item[prefix + "status"] = "НЕТ ОТВЕТА"
    # Не выводим многострочные логи в общий отчёт.
    item[prefix + "detail"] = ping_out.strip().replace("\r", " ").replace("\n", " ")[-220:]
    return False


def describe_service(item, phase="before"):
    prefix = "service_" + phase + "_"
    status = item.get(prefix + "status") or "НЕ ПРОВЕРЕН"
    ip = item.get(prefix + "ip")
    rtt = item.get(prefix + "rtt_ms")
    return f"{status}" + (f" ({ip}" + (f", {rtt} мс" if rtt else "") + ")" if ip else "")


def key_date_status(info):
    """Возвращает дату и статус; OK только для ключей ДО порога."""
    issued = parse_keys_issued_on(info)
    if issued is None:
        return "", "ПРОПУСК: дата выпуска ключей не определена"
    if issued >= KEY_ISSUED_CUTOFF:
        return issued.isoformat(), f"ПРОПУСК: ключи от {issued:%Y-%m-%d} (порог {KEY_ISSUED_CUTOFF:%Y-%m-%d})"
    return issued.isoformat(), "OK"


def extract_node_name(info, mapping):
    """Номер берём из конца поля Host name, например Client_123."""
    host_name = get_vipnet_field(info, "Host name")
    if not host_name:
        return "", "Поле Host name не найдено в vipnetclient info"
    match = re.search(r"(?i)(?:^|[_\s])Client_(\d+)\s*$", host_name)
    if not match:
        return "", "В Host name не найден номер в конце Client_<номер>"
    number = str(int(match.group(1)))
    if number not in mapping:
        return number, "Соответствующего DST нет в папке"
    return number, "OK"


def inspect(ip, ssh_password, mapping, audit=False):
    item = {"ip": ip, "hostname": "", "os": "", "version": "", "node": "", "host_id": "",
            "client_id": "", "dst": "", "name_changed": False, "status": "", "info": "",
            "ssh_fingerprint": "", "keys_issued_on": "", "new_keys_issued_on": "", "outcome": "", "error_detail": "",
            "control_node_status": "", "control_node_ip": "", "nodes_before": "", "nodes_after": "", "nodes_added": "",
            "duplicate_host_id_ips": "", "duplicate_client_id_ips": "",
            "service_before_status": "", "service_before_ip": "", "service_before_rtt_ms": "",
            "service_before_detail": "", "service_after_status": "", "service_after_ip": "",
            "service_after_rtt_ms": "", "service_after_detail": ""}
    try:
        with connect(ip, ssh_password) as ssh:
            item["ssh_fingerprint"] = ssh_fingerprint(ssh.get_transport().get_remote_server_key())
            # Проверяем закрытый ресурс даже если ViPNet отсутствует/не подходит.
            # Проблемы Сервис — отдельная диагностика, не отменяющая SSH/ViPNet-статус.
            check_service(ssh, item, phase="before")
            rc, output = run(ssh, 'hostname; . /etc/os-release 2>/dev/null; printf "OS=%s %s\\n" "$ID" "$VERSION_ID"; uname -m; command -v vipnetclient || :')
            lines = output.splitlines()
            item["hostname"] = lines[0] if lines else "?"
            item["os"] = next((s[3:] for s in lines if s.startswith("OS=")), "?")
            arch = next((s for s in lines if s.strip() in ("x86_64", "aarch64", "i686")), "?")
            if arch != "x86_64":
                item["status"] = f"Неподходящая архитектура: {arch}"
                return item
            if not re.search(r"\b(altlinux|redos|redsoft)\b", item["os"], re.I):
                item["status"] = f"ОС требует отдельной проверки: {item['os']}"
                return item
            if not any("/vipnetclient" in s for s in lines):
                item["status"] = "ViPNet Client не установлен (или нет в PATH)"
                return item
            rc, info = run(ssh, "LC_ALL=C vipnetclient info", timeout=50)
            item["info"] = info
            if rc != 0:
                item["status"] = f"Ошибка vipnetclient info ({rc})"
                return item
            item["version"] = get_vipnet_field(info, "Version") or "не определена"
            number, status = extract_node_name(info, mapping)
            item["node"] = get_vipnet_field(info, "Host name") or "не определён"
            item["host_id"] = get_vipnet_field(info, "Host ID")
            if status == "OK" and not re.fullmatch(r"[0-9a-fA-F]{8}", item["host_id"]):
                status = "Не удалось надёжно определить Host ID ViPNet"
            item["client_id"] = number
            item["dst"] = mapping[number].name if status == "OK" else ""
            item["name_changed"] = status == "OK" and item["node"].lower() != (DST_PREFIX + number).lower()
            # Не начинаем обновление, если дата неизвестна или ключи от пороговой даты и новее.
            key_date, date_status = key_date_status(info)
            item["keys_issued_on"] = key_date
            item["status"] = date_status if status == "OK" else status
            # На АРМ с актуальными ключами проверяем контрольный узел без переустановки.
            current_keys = status == "OK" and key_date and date_status.startswith("ПРОПУСК: ключи от")
            if current_keys or (audit and re.fullmatch(r"[0-9a-fA-F]{8}", item["host_id"])):
                control_ok, reason = verify_control_node(ssh, item, attempts=2)
                if not control_ok and current_keys:
                    item["outcome"] = "ПРОВЕРИТЬ УЗЛЫ"
                    item["error_detail"] = reason
                    item["status"] = date_status + "; " + reason
            return item
    except Exception as e:
        item["status"] = f"SSH/проверка: {str(e)[:130]}"
        return item


REPORT_FIELDS = [
    "ip", "hostname", "os", "version", "node", "host_id", "client_id", "dst",
    "keys_issued_on", "new_keys_issued_on", "outcome", "status", "error_detail",
    "name_changed", "ssh_fingerprint", "control_node_status", "control_node_ip",
    "nodes_before", "nodes_after", "nodes_added",
    "duplicate_host_id_ips", "duplicate_client_id_ips",
    "previous_client_id", "previous_host_id", "previous_node", "operation_mode",
    "service_before_status", "service_before_ip", "service_before_rtt_ms", "service_before_detail",
    "service_after_status", "service_after_ip", "service_after_rtt_ms", "service_after_detail",
]


def detect_vipnet_duplicates(rows):
    """По данным vipnetclient info на ВСЕХ доступных АРМ (включая уже обновлённые).

    SSH host key здесь намеренно НЕ участвует: общий образ ALT мог содержать
    одинаковые SSH-ключи. Один ViPNet Host ID или Client_N на разных IP
    — повод для проверки, но не доказательство, что это две разные машины:
    у одного компьютера могут быть два сетевых интерфейса.

    Во избежание установки DST не на тот узел блокируем автообновление
    всех записей, участвующих в конфликте.
    """
    by_host_id = {}
    by_client = {}
    for item in rows:
        ip = item.get("ip", "")
        host_id = (item.get("host_id") or "").strip().upper()
        number = (item.get("client_id") or "").strip()
        if re.fullmatch(r"[A-F0-9]{8}", host_id):
            by_host_id.setdefault(host_id, []).append(item)
        if re.fullmatch(r"\d+", number) and host_id:
            by_client.setdefault(str(int(number)), []).append(item)

    host_conflicts = {key: items for key, items in by_host_id.items()
                      if len({r["ip"] for r in items}) > 1}
    client_conflicts = {key: items for key, items in by_client.items()
                        if len({r["ip"] for r in items}) > 1}

    for item in rows:
        problems = []
        host_id = (item.get("host_id") or "").strip().upper()
        number = (item.get("client_id") or "").strip()
        if host_id in host_conflicts:
            peers = sorted({r["ip"] for r in host_conflicts[host_id]}, key=ipaddress.ip_address)
            item["duplicate_host_id_ips"] = ", ".join(peers)
            problems.append(f"Один ViPNet Host ID {host_id} на IP: {', '.join(peers)}")
        if re.fullmatch(r"\d+", number) and str(int(number)) in client_conflicts:
            norm_no = str(int(number))
            peers = sorted({r["ip"] for r in client_conflicts[norm_no]}, key=ipaddress.ip_address)
            item["duplicate_client_id_ips"] = ", ".join(peers)
            problems.append(f"Один Client_{norm_no} на IP: {', '.join(peers)}")
        if problems:
            previous_error = item.get("error_detail") or ""
            item["error_detail"] = "; ".join(problems + ([previous_error] if previous_error else []))
            item["outcome"] = "КОНФЛИКТ VIPNET ID"
    return host_conflicts, client_conflicts


def print_vipnet_duplicates(host_conflicts, client_conflicts):
    """Показываем конфликтующие IP, имена и даты ключей без разглашения паролей."""
    if not host_conflicts and not client_conflicts:
        print(C.paint("ViPNet: дубликатов Host ID и Client_N среди обследованных IP не найдено.", C.GREEN))
        return
    title("ВНИМАНИЕ: КОНФЛИКТЫ ИДЕНТИФИКАТОРОВ VIPNET")
    for host_id, items in sorted(host_conflicts.items()):
        print(C.paint(f"  Повторяется Host ID: {host_id}", C.BOLD + C.MAGENTA))
        for item in sorted(items, key=lambda r: ipaddress.ip_address(r["ip"])):
            print(f"    {item['ip']:<16} Client_{item.get('client_id') or '?':<5} "
                  f"ключи: {item.get('keys_issued_on') or 'неизвестно':<12} "
                  f"{item.get('node') or 'имя неизвестно'}")
    for number, items in sorted(client_conflicts.items(), key=lambda it: int(it[0])):
        print(C.paint(f"  Повторяется номер Client_{number}:", C.BOLD + C.MAGENTA))
        for item in sorted(items, key=lambda r: ipaddress.ip_address(r["ip"])):
            print(f"    {item['ip']:<16} Host ID: {item.get('host_id') or 'неизвестен':<9} "
                  f"ключи: {item.get('keys_issued_on') or 'неизвестно'}")
    print(C.paint("  Автообновление конфликтующих IP запрещено. SSH-ключи не изменяются.", C.YELLOW))
    print("  Возможны дубли ключей ViPNet либо два IP одного физического АРМ — нужна сверка.")


def private_text_file(path, encoding, newline=None):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        return os.fdopen(fd, "w", encoding=encoding, newline=newline)
    except BaseException:
        os.close(fd)
        raise


def export_report(items, name):
    out = Path.cwd() / f"vipnet_fleet_{name}_{datetime.now():%Y%m%d_%H%M%S}.csv"
    with private_text_file(out, "utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=REPORT_FIELDS, delimiter=";")
        w.writeheader()
        for item in items:
            w.writerow({k: (classify_outcome(item) if k == "outcome" else item.get(k, "")) for k in w.fieldnames})
    os.chmod(out, 0o600)
    print(C.paint(f"\nCSV-отчёт: {out}", C.CYAN))
    return out


def classify_outcome(row):
    """Только учётный статус; в удалённой системе ничего не меняет."""
    if row.get("outcome"):
        return row["outcome"]
    status = row.get("status", "")
    if status.startswith("ПРОПУСК"):
        return "ПРОПУЩЕНО"
    if status == "OK":
        return "НЕ ЗАПУЩЕНО"
    if status.startswith("SSH/"):
        return "НЕТ ДОСТУПА"
    return "НЕ ПОДОШЁЛ"


def write_progress_checkpoint(rows):
    """Постоянный CSV-чекпоинт, обновляется после каждого обработанного хоста."""
    path = Path.cwd() / "vipnet_fleet_progress_latest.csv"
    temporary = path.with_suffix(".csv.tmp")
    with private_text_file(temporary, "utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=REPORT_FIELDS, delimiter=";")
        writer.writeheader()
        for r in rows:
            writer.writerow({k: (classify_outcome(r) if k == "outcome" else r.get(k, "")) for k in REPORT_FIELDS})
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def final_report(rows, report_name="final"):
    """Один итог по ВСЕМ обследованным IP, включая SSH-ошибки и пропущенные."""
    title("ИТОГОВЫЙ ОТЧЁТ ПО ВСЕМ АРМ")
    counts = {}
    for row in rows:
        outcome = classify_outcome(row)
        counts[outcome] = counts.get(outcome, 0) + 1
    order = ["ОБНОВЛЕНО", "ПРОПУЩЕНО", "ПРОВЕРИТЬ УЗЛЫ", "КОНФЛИКТ VIPNET ID", "НЕТ ДОСТУПА", "НЕ ПОДОШЁЛ",
             "ОШИБКА", "ОШИБКА ROOT", "ОШИБКА ЗАВИСИМОСТЕЙ", "КЛЮЧИ НЕ УСТАНОВЛЕНЫ",
             "ПРОВЕРИТЬ КЛЮЧИ/VPN", "НЕ ЗАПУЩЕНО", "КЛЮЧИ СТАРШЕ ПОРОГА"]
    for name in order:
        count = counts.get(name, 0)
        if count:
            print("  " + colored_status(f"{name}: {count}"))
    print(f"  Всего обследовано IP: {len(rows)}")
    print()
    print(C.paint(f"{'IP':<16} {'Клиент':<9} {'Дата ДО':<12} {'Дата ПОСЛЕ':<12} {'контрольный узел':<13} {'Сервис':<17} Результат", C.BOLD + C.CYAN))
    print(C.paint("─" * 110, C.GRAY))
    for row in rows:
        old = row.get("keys_issued_on") or "—"
        new = row.get("new_keys_issued_on") or "—"
        number = row.get("client_id") or "—"
        result = classify_outcome(row)
        control = row.get("control_node_status") or "—"
        ev = row.get("service_after_status") or row.get("service_before_status") or "—"
        ev_color = C.GREEN if ev == "ОТВЕЧАЕТ" else (C.YELLOW if ev != "—" else C.GRAY)
        print(f"{row['ip']:<16} {number:<9} {old:<12} {new:<12} {control:<13} "
              f"{C.paint(f'{ev:<17}', ev_color)} {colored_status(result)}")

    problems = [r for r in rows if classify_outcome(r) in
                {"НЕТ ДОСТУПА", "НЕ ПОДОШЁЛ", "ОШИБКА", "ОШИБКА ROOT", "ОШИБКА ЗАВИСИМОСТЕЙ", "КЛЮЧИ НЕ УСТАНОВЛЕНЫ", "ПРОВЕРИТЬ КЛЮЧИ/VPN", "ПРОВЕРИТЬ УЗЛЫ", "КОНФЛИКТ VIPNET ID"}]
    if problems:
        print(C.paint(f"\nПРОБЛЕМНЫЕ АРМ ({len(problems)}):", C.BOLD + C.RED))
        for row in problems:
            reason = (row.get("error_detail") or row.get("status") or "Неизвестно").replace("\r", " ").replace("\n", " ")
            print(f"  {row['ip']} | ключи ДО: {row.get('keys_issued_on') or 'неизвестно'} | "
                  f"{colored_status(classify_outcome(row))} | {reason[:260]}")
    service_problem = [r for r in rows if (
        r.get("service_after_status") or r.get("service_before_status")) not in
        {"", "ОТВЕЧАЕТ", "НЕ ПРОВЕРЕН"}]
    service_ok = sum(1 for r in rows if
                    (r.get("service_after_status") or r.get("service_before_status")) == "ОТВЕЧАЕТ")
    print(C.paint(f"\nСервис ({SERVICE_HOST}): отвечает на {service_ok} АРМ, "
                  f"не отвечает/ошибка на {len(service_problem)} АРМ.", C.BOLD + C.CYAN))
    if service_problem:
        print(C.paint("ПРОБЛЕМЫ Сервис (отдельная диагностика, не ошибка установки DST):", C.BOLD + C.YELLOW))
        for r in service_problem:
            phase = "after" if r.get("service_after_status") else "before"
            prefix = "service_" + phase + "_"
            detail = (r.get(prefix + "detail") or "").replace("\n", " ")
            print(f"  {r['ip']:<16} Client_{r.get('client_id') or '?':<5} "
                  f"ключи: {r.get('new_keys_issued_on') or r.get('keys_issued_on') or '—':<12} "
                  f"{describe_service(r, phase)}" + (f" | {detail[:140]}" if detail else ""))
    identity_conflicts = [r for r in rows if classify_outcome(r) == "КОНФЛИКТ VIPNET ID"]
    if identity_conflicts:
        print(C.paint(f"\nВОЗМОЖНЫЕ ДУБЛИКАТЫ VIPNET ({len(identity_conflicts)} IP):", C.BOLD + C.MAGENTA))
        print(C.paint(f"  {'IP':<16} {'Host ID':<10} {'Клиент':<9} {'Дата ключей':<12} Имя узла", C.BOLD + C.CYAN))
        for r in sorted(identity_conflicts, key=lambda r: ipaddress.ip_address(r["ip"])):
            print(f"  {r['ip']:<16} {r.get('host_id') or '—':<10} "
                  f"{r.get('client_id') or '—':<9} {r.get('keys_issued_on') or '—':<12} "
                  f"{r.get('node') or '—'}")
        print("  Связанные IP каждого дубликата смотри в полях duplicate_host_id_ips / duplicate_client_id_ips CSV.")
        print("  Один физический АРМ с несколькими IP тоже может попасть в список — автоматическое обновление заблокировано.")

    critical = [r for r in rows if classify_outcome(r) == "КЛЮЧИ НЕ УСТАНОВЛЕНЫ"]
    if critical:
        print(C.paint("\nВНИМАНИЕ: на этих АРМ удаление ключей уже запускалось,", C.BOLD + C.MAGENTA))
        print(C.paint("но новые ключи НЕ подтверждены. Нужна проверка и, возможно, восстановление (пункт 3).", C.BOLD + C.MAGENTA))
        for r in critical:
            print(C.paint(f"  {r['ip']} — Client_{r.get('client_id') or '?'}", C.BOLD + C.MAGENTA))

    csv_path = export_report(rows, report_name)
    txt_path = csv_path.with_suffix(".txt")
    with private_text_file(txt_path, "utf-8") as fp:
        fp.write("ViPNet Fleet — итог обработки АРМ\n")
        fp.write(f"Порог обновления (Keys issued on): до {KEY_ISSUED_CUTOFF.isoformat()}\n")
        fp.write("Всего обследовано: " + str(len(rows)) + "\n")
        for name in order:
            if counts.get(name):
                fp.write(f"{name}: {counts[name]}\n")
        fp.write("\nIP;Клиент;Host ID;Дата ключей ДО;Дата ключей ПОСЛЕ;контрольный узел;"
                 "Сервис ДО;IP Сервис ДО;мс ДО;Сервис ПОСЛЕ;IP Сервис ПОСЛЕ;мс ПОСЛЕ;"
                 "Дубликат Host ID (IP);Дубликат Client_N (IP);Новые узлы;Результат;Причина\n")
        for row in rows:
            detail = (row.get("error_detail") or row.get("status") or "").replace("\r", " ").replace("\n", " ")
            fp.write(";".join([row["ip"], row.get("client_id") or "", row.get("host_id") or "",
                               row.get("keys_issued_on") or "", row.get("new_keys_issued_on") or "",
                               row.get("control_node_status") or "",
                               row.get("service_before_status") or "", row.get("service_before_ip") or "",
                               row.get("service_before_rtt_ms") or "",
                               row.get("service_after_status") or "", row.get("service_after_ip") or "",
                               row.get("service_after_rtt_ms") or "",
                               row.get("duplicate_host_id_ips") or "",
                               row.get("duplicate_client_id_ips") or "", row.get("nodes_added") or "",
                               classify_outcome(row), detail]) + "\n")
    os.chmod(txt_path, 0o600)
    print(C.paint(f"Текстовый отчёт: {txt_path}", C.CYAN))


def is_transient_ssh_error(exc):
    """Ошибки транспорта, которые допустимо повторять только до изменений на АРМ."""
    if isinstance(exc, (TimeoutError, socket.timeout, ConnectionResetError,
                        ConnectionAbortedError, BrokenPipeError, EOFError,
                        paramiko.ssh_exception.NoValidConnectionsError)):
        return True
    # Исключаем AuthenticationException и BadHostKeyException: повторять их нельзя.
    if isinstance(exc, paramiko.ssh_exception.SSHException) and not isinstance(
            exc, (paramiko.AuthenticationException, paramiko.BadHostKeyException)):
        return any(word in str(exc).lower() for word in
                   ('timed out', 'timeout', 'not active', 'connection reset',
                    'connection closed', 'socket is closed', 'error reading ssh'))
    return False


@contextmanager
def connect_for_update(ip, ssh_password):
    """Переподключение и повтор vipnetclient info ДО загрузки RPM и DST.

    Не повторяет установку RPM, deletekeys или installkeys. С этого момента
    дальше используется та же SSH-сессия; любая ошибка там фиксируется в отчёте.
    """
    ssh = None
    initial_rc = None
    initial_info = None
    for attempt in range(1, PREFLIGHT_ATTEMPTS + 1):
        try:
            ssh = connect(ip, ssh_password)
            initial_rc, initial_info = run(ssh, 'LC_ALL=C vipnetclient info', timeout=60)
            break
        except Exception as exc:
            if ssh is not None:
                ssh.close()
                ssh = None
            if not is_transient_ssh_error(exc) or attempt == PREFLIGHT_ATTEMPTS:
                raise
            print(C.paint(f'  {ip}: сбой SSH/чтения ({type(exc).__name__}); '
                          f'повтор {attempt + 1}/{PREFLIGHT_ATTEMPTS}...', C.YELLOW), flush=True)
            time.sleep(PREFLIGHT_RETRY_DELAY * attempt)
    try:
        yield ssh, initial_rc, initial_info
    finally:
        if ssh is not None:
            ssh.close()


def stage_files(ssh, *files):
    """Передать RPM/DST в отдельный временный каталог, созданный от user.

    Старая домашняя папка .vipnet-fleet может быть root-owned из
    предыдущих запусков. Не используем её, не меняем её владельца и права.
    Только проверенные файлы с совпадающими SHA256 идут на установку.
    """
    for local in files:
        if not local.is_file():
            raise FileNotFoundError(
                f'Локальный файл исчез или недоступен: {local} '
                '(возможно, файл ещё не синхронизирован)')

    # mktemp -d атомарно создаёт уникальную директорию с правами 0700.
    # Запускается от SSH_USER, без su и без использования старого каталога.
    rc, output = run(ssh, 'LC_ALL=C mktemp -d /tmp/vipnet-fleet.XXXXXXXX', timeout=25)
    remote_dir = output.strip()
    if rc != 0 or not re.fullmatch(r'/tmp/vipnet-fleet\.[a-zA-Z0-9]{8}', remote_dir):
        raise RuntimeError('Не удалось создать защищённый временный каталог на АРМ: '
                           + output[-400:])
    try:
        sftp = ssh.open_sftp()
    except Exception as exc:
        # Новый каталог был создан, но SFTP не открылся; папка пустая.
        raise RuntimeError(f'Не удалось открыть SFTP для {remote_dir}: {type(exc).__name__}: {exc}') from exc
    paths = []
    try:
        try:
            attributes = sftp.stat(remote_dir)
            if not stat.S_ISDIR(attributes.st_mode):
                raise RuntimeError('Созданный временный путь не является каталогом')
            if stat.S_IMODE(attributes.st_mode) & 0o077:
                raise RuntimeError('Права временного каталога слишком широкие; установка запрещена')
        except OSError as exc:
            raise RuntimeError(f'SFTP: не удалось проверить временный каталог {remote_dir}: {exc}') from exc

        for local in files:
            remote = posixpath.join(remote_dir, local.name)
            for attempt in range(1, 3):
                try:
                    if not local.is_file():
                        raise FileNotFoundError(f'Локальный файл не найден: {local}')
                    sftp.put(str(local), remote)
                    sftp.chmod(remote, 0o600)
                    break
                except (OSError, TimeoutError, EOFError) as exc:
                    if not local.is_file():
                        raise FileNotFoundError(f'Локальный файл исчез во время передачи: {local}') from exc
                    if attempt == 2 or not ssh.get_transport() or not ssh.get_transport().is_active():
                        raise RuntimeError(f'SFTP: не удалось передать {local.name} '
                                           f'в {remote}: {type(exc).__name__}: {exc}') from exc
                    print(C.paint(f'  Передача {local.name} прервалась; повторяю один раз...',
                                  C.YELLOW), flush=True)
                    time.sleep(2)
            try:
                local_sha = sha256_file(local)
            except FileNotFoundError as exc:
                raise RuntimeError(f'Локальный файл исчез при проверке SHA256: {local}') from exc
            try:
                rc, result = run(ssh, 'sha256sum ' + shlex.quote(remote), timeout=120)
            except Exception as exc:
                raise RuntimeError(f'Не удалось вычислить SHA256 на АРМ для {remote}: {exc}') from exc
            if rc != 0 or not result.lower().startswith(local_sha.lower()):
                raise RuntimeError(f'Не совпал SHA256 для {local.name} на АРМ. '
                                   f'Удалённый файл: {remote}. Вывод: {result[-300:]}')
            paths.append(remote)
        print(C.paint(f'  Файлы переданы в отдельный временный каталог {remote_dir}', C.GRAY))
        return paths
    finally:
        sftp.close()


def cleanup_staged_files(ssh, *remote_paths):
    """Удалить загруженные файлы и их уникальную директорию после успеха.

    При ошибке установки файлы остаются для диагностики/восстановления.
    Используем только пути из нашего защищённого /tmp каталога.
    """
    paths = [p for p in remote_paths if p]
    if not paths:
        return
    dirs = {posixpath.dirname(p) for p in paths}
    if len(dirs) != 1:
        raise ValueError('Разные временные каталоги; автоматическая очистка запрещена')
    directory = dirs.pop()
    if not re.fullmatch(r'/tmp/vipnet-fleet\.[a-zA-Z0-9]{8}', directory):
        raise ValueError('Недопустимый путь временного каталога; очистка запрещена')
    sftp = ssh.open_sftp()
    try:
        for remote in paths:
            sftp.remove(remote)
        sftp.rmdir(directory)
    finally:
        sftp.close()


def check_su_root(ssh, root_password):
    """Безопасная проверка su до передачи файлов и любых изменений."""
    command = "su - root -c " + shlex.quote('printf __VIPNET_SU_ROOT_OK__')
    try:
        rc, output = run_tty(ssh, command, root_password, ROOT_TIMEOUT,
                             'su / предварительная проверка root')
    except TimeoutError:
        return False, 'Проверка доступа su истекла по таймауту; изменений не было'
    if rc == 0 and '__VIPNET_SU_ROOT_OK__' in output:
        return True, ''
    if re.search(r'(?i)authentication failure|неверн.*парол|ошибк.*аутентиф', output):
        return False, 'su: Authentication failure — пароль root не принят на этом АРМ'
    return False, 'su недоступен (проверка до изменений): ' + output[-350:]


def apt_dependency_problem(output):
    """APT сообщает именно об ошибке зависимостей, а не о сбое su/репозиториев.

    В некоторых ALT 9 сторонние RPM (Pantum, Google Chrome) нарушают
    согласованность зависимостей APT и мешают ставить любой другой RPM.
    Это НЕ повод отключать RPM-проверки: используем отдельное `rpm --test`.
    """
    lower = output.lower()
    if not any(term in lower for term in (
        "unmet dependencies", "not installable", "failed dependencies",
        "неудовлетвор", "не может быть установлен", "не может быть установлена",
    )):
        return False
    # WARNING о закрытии PAM-сессии иногда идёт ПОСЛЕ полноценного вывода APT.
    # Это не повод считать команду невыполненной: фактическая ошибка APT видна выше.
    # Отдельные сбои файла/репозитория/блокировки обходить не допускается.
    if any(term in lower for term in (
        "permission denied", "failed to fetch", "could not get lock",
        "could not open lock", "no such file or directory",
    )):
        return False
    return True


def update_one(item, ssh_password, root_password, dst_password, rpm, mapping):
    ip = item["ip"]
    number, status = extract_node_name(item["info"], mapping)
    if status != "OK":
        return False, "Не удалось определить номер клиента и подобрать DST"
    print(C.paint(f"\n━━━ {ip} | {item['hostname']} | {item['node']} ━━━", C.BOLD + C.CYAN))
    print(f"Текущее имя: {item['node']}; Host ID: {item['host_id']}; новый DST: {mapping[number].name}")
    try:
        with connect_for_update(ip, ssh_password) as (ssh, rc, fresh_info):
            # Сначала проверяем дату: за время очереди другой администратор мог
            # уже поставить новый DST. В этом случае ничего не меняем.
            if rc != 0:
                return False, f"Повторная проверка vipnetclient info завершилась с кодом {rc}: {fresh_info[-500:]}"
            newest_date = parse_keys_issued_on(fresh_info)
            latest_node = get_vipnet_field(fresh_info, "Host name")
            latest_host_id = get_vipnet_field(fresh_info, "Host ID")
            latest_no, latest_status = extract_node_name(fresh_info, mapping)
            if newest_date is not None and newest_date >= KEY_ISSUED_CUTOFF:
                item["new_keys_issued_on"] = newest_date.isoformat()
                check_service(ssh, item, phase="after")
                control_node_ok, control_node_reason = verify_control_node(ssh, item, attempts=2)
                if not control_node_ok:
                    return "nodes", ("Ключи уже актуальны, но " + control_node_reason + "; ключи не изменялись")
                return "skip", (f"ПРОПУСК: ключи уже обновлены к моменту установки "
                                f"({newest_date:%Y-%m-%d}). Текущий узел: {latest_node}; "
                                f"Host ID: {latest_host_id}")
            if latest_status != "OK" or latest_no != number:
                return False, (f"Данные клиента изменились/не определились: было Client_{number}, "
                               f"стало {latest_node or '(нет Host name)'}; Host ID: {latest_host_id or 'нет'}")
            if latest_host_id != item["host_id"] or latest_node != item["node"]:
                return False, ("Host name / Host ID изменились с момента инвентаризации; "
                               f"было: {item['node']} / {item['host_id']}; "
                               f"стало: {latest_node} / {latest_host_id}; "
                               "автоматическая установка запрещена")
            current_date, date_status = key_date_status(fresh_info)
            if date_status != "OK":
                return False, "Обновление запрещено при повторной проверке: " + date_status
            if current_date != item.get("keys_issued_on"):
                return False, "Дата ключей изменилась после инвентаризации; обновление остановлено"
            dst = mapping[number]
            before_nodes = None
            try:
                before_nodes = read_vipnet_nodes(ssh)
                item["nodes_before"] = describe_nodes(before_nodes)
            except Exception as exc:
                # На старых ViPNet 4U список может быть недоступен. Это не
                # препятствует установке; окончательная проверка обязательна.
                item["nodes_before"] = "недоступен: " + str(exc)[:180]
            print(C.paint('Проверяю доступ root через su (без изменений)...', C.BLUE))
            root_ok, root_error = check_su_root(ssh, root_password)
            if not root_ok:
                return 'root-auth', root_error + '; RPM и DST не изменены'
            print(C.paint("Передаю RPM и DST, сверяю SHA256...", C.BLUE))
            remote_rpm, remote_dst = stage_files(ssh, rpm, dst)
            # rpm -qp - проверка файла пакета до обновления.
            rc, rpm_info = run(ssh, "rpm -qp --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\\n' " + shlex.quote(remote_rpm))
            print(C.paint("RPM: " + rpm_info.strip(), C.CYAN))
            if rc != 0 or "5.0.0-7877" not in rpm_info or "x86_64" not in rpm_info:
                return False, "RPM не прошёл проверку метаданных (ожидается 5.0.0-7877 x86_64)"
            # Только ALT: apt-rpm. Для РЕД ОС надо использовать dnf, автоматически не меняем метод.
            if not item["os"].lower().startswith("altlinux"):
                return False, "Установка RPM автоматизирована только для ALT Linux"
            print(C.paint("Проверяю зависимости RPM без установки (apt-get -s)...", C.BLUE))
            simulation = "env DEBIAN_FRONTEND=noninteractive apt-get -s install " + shlex.quote(remote_rpm)
            sim_cmd = "su - root -c " + shlex.quote(simulation)
            sim_rc, sim_result = run_tty(ssh, sim_cmd, root_password, ROOT_TIMEOUT, "su / проверка зависимостей")
            if sim_rc != 0:
                if not apt_dependency_problem(sim_result):
                    return False, ("APT: предпроверка не завершилась штатно; RPM и DST не изменены: "
                                   + sim_result[-1300:])
                # Даже если APT сломан из-за Chrome/Pantum, сам RPM можно
                # независимо проверить без установки. НЕ используем --nodeps.
                print(C.paint(
                    "APT обнаружил проблемы зависимостей. Проверяю ViPNet "
                    "через rpm -Uvh --test (без установки)...", C.YELLOW))
                rpm_test = "rpm -Uvh --test " + shlex.quote(remote_rpm)
                test_cmd = "su - root -c " + shlex.quote(rpm_test)
                test_rc, test_result = run_tty(
                    ssh, test_cmd, root_password, ROOT_TIMEOUT,
                    "su / проверка RPM --test")
                if test_rc != 0:
                    return None, (
                        "APT не смог разрешить зависимости; rpm --test также "
                        "не прошёл. RPM и ключи НЕ изменены. "
                        "APT: " + sim_result[-750:] + "\nRPM: " + test_result[-1100:])
                print(C.paint(
                    "RPM --test прошёл. Устанавливаю исходный GUI RPM напрямую "
                    "через rpm -Uvh (без --nodeps); сторонние пакеты не меняю...",
                    C.YELLOW))
                root_action = "rpm -Uvh " + shlex.quote(remote_rpm)
                su_cmd = "su - root -c " + shlex.quote(root_action)
                rc, result = run_tty(
                    ssh, su_cmd, root_password, ROOT_TIMEOUT,
                    "su / установка RPM после успешного --test")
            else:
                # Не разрешаем apt незаметно удалить уже установленные пакеты.
                removals = re.findall(r"(?m)^Remv\s+(\S+)", sim_result)
                if removals:
                    return False, ("Предпроверка предлагает удаление пакетов: " + ", ".join(removals)
                                   + ". RPM и DST НЕ изменены — проверь план вручную")
                print(C.paint("Устанавливаю RPM через su - root -> apt-get install...", C.YELLOW))
                root_action = "env DEBIAN_FRONTEND=noninteractive apt-get install -y " + shlex.quote(remote_rpm)
                su_cmd = "su - root -c " + shlex.quote(root_action)
                rc, result = run_tty(ssh, su_cmd, root_password, ROOT_TIMEOUT, "su / установка RPM")
            if rc != 0:
                # На этом этапе RPM-установка уже запускалась, поэтому в отличие от
                # ошибки предпроверки безопасно продолжать на других АРМ нельзя.
                # Старые ключи этим скриптом ещё не удалялись.
                return False, "Не удалось установить RPM; старые ключи скриптом НЕ удалялись: " + result[-1300:]
            print(C.paint("RPM установлен. Проверяю vipnetclient...", C.GREEN))
            rc, ver = run(ssh, "vipnetclient --version", timeout=40)
            print(ver.strip()[:250])
            if rc != 0 or "5.0.0" not in ver or "7877" not in ver:
                return False, "Версия после RPM не подтверждена. Ключи НЕ тронуты"
            # Если этот пункт не сработает, ключи не будут удалены.
            rc, before = run(ssh, "LC_ALL=C vipnetclient info", timeout=45)
            before_no, before_status = extract_node_name(before, mapping)
            if rc != 0 or before_status != "OK" or before_no != number:
                return False, "После обновления RPM узел не определяется. Ключи НЕ тронуты"
            before_date, before_date_status = key_date_status(before)
            if (get_vipnet_field(before, "Host name") != item["node"] or
                    get_vipnet_field(before, "Host ID") != item["host_id"]):
                return False, "После RPM идентичность узла изменилась; ключи НЕ тронуты"
            if before_date_status != "OK" or before_date != item.get("keys_issued_on"):
                return False, "После установки RPM дата ключей изменилась/не определяется; ключи НЕ тронуты"
            print(C.paint("Удаляю старые ключи под user...", C.YELLOW))
            item["keys_deletion_started"] = True
            rc, deletion = run(ssh, "vipnetclient deletekeys --skip-accept", timeout=75)
            if rc != 0:
                return False, "Удаление ключей не подтверждено: " + deletion[-1200:]
            print(C.paint("Устанавливаю DST под user...", C.CYAN))
            rc, result, retried_o0 = install_dst_with_o0_retry(ssh, remote_dst, dst_password)
            if rc != 0:
                return False, ("СТАРЫЕ КЛЮЧИ УДАЛЕНЫ, НОВЫЕ НЕ УСТАНОВЛЕНЫ"
                               + (" (попытка O -> 0 тоже не помогла)" if retried_o0 else "")
                               + ": " + result[-1500:])
            item["keys_install_command_ok"] = True
            rc, after = run(ssh, "LC_ALL=C vipnetclient info", timeout=60)
            after_no, after_status = extract_node_name(after, mapping)
            if (rc != 0 or after_status != "OK" or after_no != number or
                    not re.fullmatch(r"[0-9a-fA-F]{8}", get_vipnet_field(after, "Host ID"))):
                return False, "DST установлен, но финальная проверка имени/Host ID не пройдена: " + after[-1000:]
            if "Keys have been installed and verified" not in after:
                return False, "DST установлен, но проверка Keys не подтверждена: " + after[-900:]
            new_issued = parse_keys_issued_on(after)
            if new_issued is not None:
                item["new_keys_issued_on"] = new_issued.isoformat()
            if new_issued is None or new_issued < KEY_ISSUED_CUTOFF:
                return False, "Новые ключи не подтверждены по дате Keys issued on: " + str(new_issued)
            vpn_line = re.search(r"(?im)^\s*VPN status\s*:?\s*(.+)$", after)
            if not vpn_line:
                return False, "DST установлен, но поле VPN status в итоговой проверке отсутствует"
            if not re.match(r"(?i)^On(?:\s|$)", vpn_line.group(1).strip()):
                return False, "DST и имя узла проверены, но VPN status не On: " + vpn_line.group(1).strip()
            item["keys_fully_verified"] = True
            item["previous_client_id"] = number
            item["previous_host_id"] = item["host_id"]
            item["previous_node"] = item["node"]
            item["host_id"] = get_vipnet_field(after, "Host ID")
            item["node"] = get_vipnet_field(after, "Host name")
            print(C.paint(f"Проверяю контрольный узел (ID {CONTROL_NODE_ID}) через vipnetclient list --nodes...", C.BLUE))
            control_node_ok, control_node_reason = verify_control_node(ssh, item, before_nodes=before_nodes)
            print(colored_status("УСПЕХ: " + control_node_reason if control_node_ok else "ПРОВЕРИТЬ УЗЛЫ: " + control_node_reason))
            if before_nodes is not None:
                print(C.paint("Новые узлы после установки DST: " + item["nodes_added"], C.CYAN))
            # Дополнительная диагностика закрытого ресурса уже с НОВЫМИ ключами.
            # Отрицательный ICMP не приводит к удалению/повторной установке DST.
            check_service(ssh, item, phase="after")
            print(colored_status("Сервис после DST: " + describe_service(item, "after")))
            # Ключевые дистрибутивы не должны оставаться на АРМ после успешной установки.
            try:
                cleanup_staged_files(ssh, remote_dst, remote_rpm)
            except Exception:
                print("ВНИМАНИЕ: не удалось удалить временные RPM/DST из /tmp/vipnet-fleet.*")
            if not control_node_ok:
                return "nodes", ("Ключи и VPN проверены, но " + control_node_reason
                                 + "; автоматически переустанавливать DST не будем")
            return True, ("УСПЕХ: версия 5.0.0-7877, DST, имя узла, Keys и контрольный узел проверены"
                          + ("; пароль принят после замены O -> 0" if retried_o0 else ""))
    except Exception as e:
        phase = "после начала удаления ключей" if item.get("keys_deletion_started") else "до удаления ключей"
        return False, (f"ОШИБКА ({phase}): {type(e).__name__}: {e}")




def last_report_matches_for_client(number, current_ip):
    """Предупреждение: выбранный Client_N уже встречался на других IP.

    Данные из последнего общего отчёта могут устареть, поэтому это НЕ
    блокировка и НЕ доказательство актуального состояния сети.
    """
    files = list(Path.cwd().glob('vipnet_fleet_inventory_*.csv'))
    for pattern in ('vipnet_fleet_final_*.csv', 'vipnet_fleet_audit_*.csv',
                    'vipnet_2026_inventory_*.csv', 'vipnet_2026_final_*.csv'):
        files.extend(Path.cwd().glob(pattern))
    if not files:
        return []
    last = max(files, key=lambda f: (f.stat().st_mtime, f.name))
    try:
        with last.open('r', encoding='utf-8-sig', newline='') as fh:
            rows = csv.DictReader(fh, delimiter=';')
            if not rows.fieldnames or not {'ip', 'client_id'}.issubset(rows.fieldnames):
                return []
            return sorted({row['ip'] for row in rows
                           if (row.get('client_id') or '').strip() == number
                           and (row.get('ip') or '').strip() != current_ip},
                          key=ipaddress.ip_address)
    except (OSError, ValueError, KeyError):
        return []


def manual_assign_dst_mode(mapping, credentials):
    """Адресная замена дублирующегося/неверного ViPNet DST.

    Единственный источник нового номера — ввод администратора, НЕ прежний
    Client_N. Не вызываем массовое обновление и не ограничиваемся датой старых
    ключей: дубликат вполне может иметь актуальные ключи.

    Требует УЖЕ установленный ViPNet 5.0.0-7877. RPM/root в этом режиме не
    затрагиваются. Старый ключ удаляется только после проверки версии,
    доступности DST, SHA256 и явного одноразового согласия оператора.
    """
    title("РУЧНАЯ ПРИВЯЗКА DST К IP | ИСПРАВЛЕНИЕ ДУБЛИКАТА")
    try:
        ip = require_authorized_ip(input("IP компьютера: ").strip())
    except ValueError:
        print(C.paint("Неверный IPv4-адрес", C.RED))
        return
    value = input("Номер НОВОГО клиента (например 123): ").strip()
    if not re.fullmatch(r"\d{1,5}", value) or int(value) == 0:
        print(C.paint("Неверный номер клиента", C.RED))
        return
    number = str(int(value))
    dst = mapping.get(number)
    cred = credentials.get(number)
    if dst is None or not dst.is_file():
        print(C.paint(f"DST клиента №{number} не найден", C.RED))
        return
    if cred is None or not credential_allowed(cred):
        print(C.paint(f"Пароль клиента №{number} отсутствует или не проверен", C.RED))
        return

    row = {key: "" for key in REPORT_FIELDS}
    row.update({"ip": ip, "client_id": number, "dst": dst.name,
                "operation_mode": "Ручное назначение DST по IP"})
    remote_dst = None
    keys_deleted = False
    install_started = False
    keys_installed = False
    ssh_password = getpass.getpass(f"SSH-пароль {SSH_USER} (Enter — SSH-ключ): ")
    try:
        with connect(ip, ssh_password) as ssh:
            row['ssh_fingerprint'] = ssh_fingerprint(ssh.get_transport().get_remote_server_key())
            rc, hostname = run(ssh, 'hostname', timeout=15)
            if rc == 0 and hostname.strip():
                row['hostname'] = hostname.strip().splitlines()[0]
            rc, version_out = run(ssh, 'LC_ALL=C vipnetclient --version', timeout=45)
            if rc != 0 or not re.search(r'5\.0\.0[-.]7877\b', version_out):
                row['outcome'] = 'НЕ ПОДОШЁЛ'
                row['status'] = ('Нужна установленная версия ViPNet 5.0.0-7877. '
                                 'В этом режиме RPM не устанавливается. ' + version_out.strip()[:220])
                print(colored_status(row['status']))
                return
            row['version'] = '5.0.0-7877'
            rc, info = run(ssh, 'LC_ALL=C vipnetclient info', timeout=60)
            if rc != 0:
                row['outcome'] = 'НЕ ПОДОШЁЛ'
                row['status'] = f'Не удалось прочитать vipnetclient info (код {rc}); никаких изменений'
                print(colored_status(row['status']))
                return

            old_name = get_vipnet_field(info, 'Host name')
            old_id = get_vipnet_field(info, 'Host ID')
            has_keys = 'Keys have been installed and verified' in info
            if (old_name or old_id) and not has_keys:
                row['outcome'] = 'НЕ ПОДОШЁЛ'
                row['status'] = ('Состояние старых ключей неоднозначно; '
                                 'автоматическое удаление запрещено')
                print(colored_status(row['status']))
                return
            old_date = parse_keys_issued_on(info)
            old_number_match = re.search(r'(?i)Client_(\d+)\s*$', old_name)
            old_number = str(int(old_number_match.group(1))) if old_number_match else ''
            if has_keys and (not old_id or not re.fullmatch(r'[A-Fa-f0-9]{8}', old_id)
                             or not old_name or old_date is None):
                row['outcome'] = 'НЕ ПОДОШЁЛ'
                row['status'] = ('Не удалось однозначно определить текущие Host ID, '
                                 'Host name и дату ключей; ключи не изменены')
                print(colored_status(row['status']))
                return
            row.update({"previous_client_id": old_number, "previous_host_id": old_id,
                        "previous_node": old_name,
                        "keys_issued_on": old_date.isoformat() if old_date else ''})
            print(C.paint(f'\nАРМ: {ip} | {row["hostname"]}', C.BOLD + C.CYAN))
            print(f'Сейчас: {old_name or "нет ключей"} | Host ID: {old_id or "—"} | '
                  f'ключи: {row["keys_issued_on"] or "—"}')
            print(C.paint(f'Назначить: Client_{number} | {dst.name}', C.BOLD + C.YELLOW))
            print('Пароль найден: ' + cred['source_pdf'] + ' (значение скрыто)')
            # Последний отчёт — только ориентир, а не подтверждение реального
            # владения этим DST: с момента инвентаризации ключи могли смениться.
            other_ips = last_report_matches_for_client(number, ip)
            if other_ips:
                print(C.paint('ВНИМАНИЕ: в последнем отчёте Client_' + number +
                              ' обнаружен и на других IP: ' + ', '.join(other_ips) +
                              '. Проверь, что новый DST не создаст ещё один дубликат.', C.BOLD + C.RED))
            if cred.get('review_status') != 'ПРОВЕРЕНО':
                print(C.paint('Внимание: пароль из PDF НЕ имеет отметки проверки. '
                              'Неправильный пароль после удаления оставит АРМ без ключей.', C.YELLOW))
            if has_keys and old_number == number and old_date >= KEY_ISSUED_CUTOFF:
                row['outcome'] = 'ПРОПУЩЕНО'
                row['new_keys_issued_on'] = old_date.isoformat()
                row['host_id'] = old_id
                row['node'] = old_name
                row['status'] = ('Выбранный Client_N уже установлен, дата ключей актуальна. '
                                 'Повторная замена не нужна')
                control_node_ok, reason = verify_control_node(ssh, row, attempts=2)
                if not control_node_ok:
                    row['outcome'] = 'ПРОВЕРИТЬ УЗЛЫ'
                    row['status'] += '; ' + reason
                print(colored_status(row['status']))
                return

            print(C.paint('Будут заменены ТОЛЬКО ключи на указанном IP. '
                          'RPM, root и другие компьютеры не затрагиваются.', C.YELLOW))
            print(C.paint('Старый комплект будет удалён БЕЗ резервной копии. '
                          'При неверном пароле понадобится повторная установка DST.', C.BOLD + C.RED))
            if input(f'Назначить Client_{number} на {ip}? [д/Н]: ').strip().casefold() not in {'д', 'да', 'y', 'yes'}:
                row['outcome'] = 'НЕ ЗАПУЩЕНО'
                row['status'] = 'Отменено пользователем, без изменений'
                print(row['status'])
                return

            # Снимок до изменений — не обязательный, но поможет показать новые узлы.
            before_nodes = None
            try:
                before_nodes = read_vipnet_nodes(ssh)
                row['nodes_before'] = describe_nodes(before_nodes)
            except Exception as exc:
                row['nodes_before'] = 'не удалось получить: ' + str(exc)[:160]

            # Идентичность АРМ проверяем ЕЩЁ РАЗ непосредственно до deletekeys.
            rc, check = run(ssh, 'LC_ALL=C vipnetclient info', timeout=60)
            if rc != 0 or (get_vipnet_field(check, 'Host ID') != old_id or
                           get_vipnet_field(check, 'Host name') != old_name or
                           ('Keys have been installed and verified' in check) != has_keys or
                           parse_keys_issued_on(check) != old_date):
                row['outcome'] = 'ОШИБКА'
                row['status'] = 'Состояние ViPNet изменилось до установки; операция отменена без удаления ключей'
                print(colored_status(row['status']))
                return

            print(C.paint('Передаю указанный DST, проверяю SHA256...', C.BLUE))
            remote_dst, = stage_files(ssh, dst)
            if has_keys:
                print(C.paint('Удаляю прежний DST на этом IP...', C.YELLOW))
                keys_deleted = True
                rc, out = run(ssh, 'LC_ALL=C vipnetclient deletekeys --skip-accept', timeout=75)
                if rc != 0:
                    row['outcome'] = 'КЛЮЧИ НЕ УСТАНОВЛЕНЫ'
                    row['status'] = 'Удаление старого комплекта не подтверждено: ' + out[-900:]
                    print(colored_status(row['status']))
                    return
            else:
                print('Ключи отсутствуют; повторное удаление не выполняется.')

            print(C.paint('Устанавливаю выбранный DST под user...', C.BLUE))
            install_started = True
            rc, out, retried = install_dst_with_o0_retry(ssh, remote_dst, cred['password'])
            if rc != 0:
                row['outcome'] = 'КЛЮЧИ НЕ УСТАНОВЛЕНЫ'
                row['status'] = ('Новый DST не установился; исправь пароль и повтори этот режим. '
                                 + out[-900:])
                print(colored_status(row['status']))
                return
            keys_installed = True
            rc, after = run(ssh, 'LC_ALL=C vipnetclient info', timeout=60)
            after_name = get_vipnet_field(after, 'Host name')
            after_id = get_vipnet_field(after, 'Host ID')
            issued = parse_keys_issued_on(after)
            row['node'] = after_name
            row['host_id'] = after_id
            row['new_keys_issued_on'] = issued.isoformat() if issued else ''
            found = re.search(r'(?i)Client_(\d+)\s*$', after_name)
            found_no = str(int(found.group(1))) if found else ''
            if (rc != 0 or found_no != number or
                    not re.fullmatch(r'[A-Fa-f0-9]{8}', after_id) or
                    'Keys have been installed and verified' not in after or
                    issued is None or issued < KEY_ISSUED_CUTOFF):
                row['outcome'] = 'ПРОВЕРИТЬ КЛЮЧИ/VPN'
                row['status'] = ('Установка завершилась, но не подтверждён новый Client_N, '
                                 'Host ID, статус Keys или дата. Проверь вручную: ' + after[-650:])
                print(colored_status(row['status']))
                return
            vpn = get_vipnet_field(after, 'VPN status')
            if not re.match(r'(?i)^On(?:\s|$)', vpn):
                row['outcome'] = 'ПРОВЕРИТЬ КЛЮЧИ/VPN'
                row['status'] = 'Новые ключи подтверждены, но VPN не подключён: ' + (vpn or 'нет статуса')
                print(colored_status(row['status']))
                return
            control_node_ok, reason = verify_control_node(ssh, row, before_nodes=before_nodes)
            check_service(ssh, row, phase="after")
            print(C.paint('Сервис после DST: ' + describe_service(row, 'after'),
                          C.GREEN if row.get('service_after_status') == 'ОТВЕЧАЕТ' else C.YELLOW))
            if control_node_ok:
                row['outcome'] = 'НАЗНАЧЕНО'
                row['status'] = (f'УСПЕХ: Client_{old_number or "—"} -> Client_{number}; '
                                 f'Host ID {old_id or "—"} -> {after_id}; '
                                 f'ключи {row["new_keys_issued_on"]}; Контрольный узел найден'
                                 + ('; пароль O -> 0' if retried else ''))
            else:
                row['outcome'] = 'ПРОВЕРИТЬ УЗЛЫ'
                row['status'] = 'Ключи заменены и VPN подключён, но ' + reason
            print(colored_status(row['status']))
            print(C.paint('До: ' + (old_name or 'нет ключей') + ' / ' + (old_id or '—'), C.GRAY))
            print(C.paint('После: ' + after_name + ' / ' + after_id, C.GREEN))
            print('Узлы после замены: ' + (row.get('nodes_after') or 'не удалось получить'))
            try:
                cleanup_staged_files(ssh, remote_dst)
            except Exception:
                print(C.paint('Не удалось очистить временный DST на АРМ.', C.YELLOW))
    except KeyboardInterrupt:
        row['outcome'] = ('ПРОВЕРИТЬ КЛЮЧИ/VPN' if keys_installed else
                          'КЛЮЧИ НЕ УСТАНОВЛЕНЫ' if keys_deleted or install_started else 'НЕ ЗАПУЩЕНО')
        row['status'] = 'Прервано пользователем; проверьте состояние АРМ.'
        raise
    except Exception as exc:
        row['outcome'] = ('ПРОВЕРИТЬ КЛЮЧИ/VPN' if keys_installed
                          else 'КЛЮЧИ НЕ УСТАНОВЛЕНЫ' if keys_deleted or install_started else 'ОШИБКА')
        row['status'] = type(exc).__name__ + ': ' + str(exc)[:600]
        print(colored_status('ОШИБКА: ' + row['status']))
    finally:
        row['error_detail'] = '' if row['outcome'] == 'НАЗНАЧЕНО' else row['status']
        export_report([row], 'manual_assign')


def repair_dst_mode(mapping, credentials):
    """Восстановить DST, когда старые ключи удалены и `Host name` больше нет.

    Номер клиента вводится оператором вручную: мы НЕ пытаемся угадать его по
    пустому `vipnetclient info`, имени ОС или IP-адресу. RPM и deletekeys
    здесь вообще не вызываются. Пароль берётся из уже исправленной CSV.
    """
    print("\n=== ВОССТАНОВЛЕНИЕ DST ПО IP И НОМЕРУ КЛИЕНТА ===")
    try:
        ip = require_authorized_ip(input("IP компьютера: ").strip())
    except ValueError:
        print("Ошибка: неверный IP-адрес")
        return
    raw_no = input("Номер клиента (например 123): ").strip()
    if not re.fullmatch(r"\d{1,5}", raw_no) or int(raw_no) == 0:
        print("Ошибка: номер Client_N должен быть положительным числом")
        return
    number = str(int(raw_no))
    dst = mapping.get(number)
    cred = credentials.get(number)
    if dst is None:
        print(f"Отмена: DST для клиента №{number} не найден в {DST_DIR}")
        return
    if not cred or not credential_allowed(cred):
        print(f"Отмена: пароль для клиента №{number} отсутствует или не проверен")
        return
    print(f"\nIP: {ip} | клиент №{number}")
    print(f"DST: {dst.name}")
    print(f"Источник пароля: {cred['source_pdf']} (сам пароль скрыт)")
    print("Операция: ТОЛЬКО установка DST и контроль; без RPM, без deletekeys, без root.")
    if input(f"Установить DST клиента №{number} на {ip}? [д/Н]: ").strip().casefold() not in {"д", "да", "y", "yes"}:
        print("Без изменений.")
        return
    ssh_password = getpass.getpass(f"SSH-пароль {SSH_USER} (Enter — SSH-ключ): ")
    result = {"ip": ip, "hostname": "", "os": "", "version": "", "node": "",
              "host_id": "", "client_id": number, "dst": dst.name,
              "keys_issued_on": "", "new_keys_issued_on": "", "name_changed": False,
              "operation_mode": "Восстановление DST", "outcome": "",
              "ssh_fingerprint": "", "status": "", "control_node_status": "",
              "control_node_ip": "", "nodes_before": "", "nodes_after": "", "nodes_added": ""}
    remote_dst = None
    install_started = False
    install_ok = False
    try:
        with connect(ip, ssh_password) as ssh:
            result['ssh_fingerprint'] = ssh_fingerprint(ssh.get_transport().get_remote_server_key())
            rc, hostname = run(ssh, 'hostname', timeout=15)
            if rc == 0:
                result['hostname'] = hostname.strip().splitlines()[0] if hostname.strip() else ''
            rc, ver = run(ssh, 'vipnetclient --version', timeout=40)
            result['version'] = ver.strip().replace('\n', ' ')[:150]
            if rc != 0 or '5.0.0' not in ver or '7877' not in ver:
                result['status'] = 'ПРЕРВАНО: версия ViPNet 5.0.0-7877 не подтверждена; ничего не меняли'
                print(result['status'])
                return
            # Info нужен ТОЛЬКО для защиты от перезаписи существующих ключей,
            # НЕ для выбора DST. При отсутствии ключей поле Host name бывает пустым.
            rc, before = run(ssh, 'LC_ALL=C vipnetclient info', timeout=50)
            host_id = get_vipnet_field(before, 'Host ID')
            node = get_vipnet_field(before, 'Host name')
            result['host_id'] = host_id
            result['node'] = node
            if ('Keys have been installed and verified' in before or
                    host_id or node):
                old_issued = parse_keys_issued_on(before)
                result['keys_issued_on'] = old_issued.isoformat() if old_issued else ''
                result['status'] = ('ПРЕРВАНО: на АРМ уже обнаружен установленный набор ключей; '
                                    'режим восстановления не перезаписывает его')
                print(result['status'])
                return
            if rc != 0 or not before.strip():
                result['status'] = (f'ПРЕРВАНО: нет надёжного результата vipnetclient info (код {rc}); '
                                    'отсутствие ключей не подтверждено. Проверьте АРМ вручную.')
                result['outcome'] = 'НЕ ПОДОШЁЛ'
                print(result['status'])
                return
            print('Текущие ключи не обнаружены. Передаю только DST и проверяю SHA256...')
            remote_dst, = stage_files(ssh, dst)
            print('Устанавливаю DST под user с паролем из CSV...')
            install_started = True
            rc, out, retried_o0 = install_dst_with_o0_retry(ssh, remote_dst, cred['password'])
            if rc != 0:
                result['outcome'] = 'КЛЮЧИ НЕ УСТАНОВЛЕНЫ'
                result['status'] = ('ОШИБКА установки DST'
                                    + (' (попытка O -> 0 тоже не помогла)' if retried_o0 else '')
                                    + ': ' + out[-1200:])
                print(result['status'])
                return
            install_ok = True
            result['outcome'] = 'ПРОВЕРИТЬ КЛЮЧИ/VPN'
            rc, info = run(ssh, 'LC_ALL=C vipnetclient info', timeout=60)
            got_no, got_status = extract_node_name(info, mapping)
            result['host_id'] = get_vipnet_field(info, 'Host ID')
            result['node'] = get_vipnet_field(info, 'Host name')
            issued = parse_keys_issued_on(info)
            result['new_keys_issued_on'] = issued.isoformat() if issued else ''
            if (rc != 0 or got_status != 'OK' or got_no != number or
                    not re.fullmatch(r'[0-9a-fA-F]{8}', result['host_id']) or
                    'Keys have been installed and verified' not in info):
                result['status'] = ('DST установлен командой, но проверка имени/ключей не прошла: ' + info[-800:])
                print(result['status'])
                return
            if issued is None or issued < KEY_ISSUED_CUTOFF:
                result['status'] = f'Новые ключи установлены, но дата выпуска не соответствует ожидаемой (>= {KEY_ISSUED_CUTOFF.isoformat()})'
                print(result['status'])
                return
            vpn = get_vipnet_field(info, 'VPN status')
            if not re.match(r'(?i)^On(?:\s|$)', vpn):
                result['status'] = 'КЛЮЧИ УСТАНОВЛЕНЫ И ПРОВЕРЕНЫ, но VPN пока не подключён: ' + (vpn or 'нет статуса')
                print(result['status'])
                return
            control_node_ok, control_node_reason = verify_control_node(ssh, result)
            check_service(ssh, result, phase="after")
            print(C.paint('Сервис после DST: ' + describe_service(result, 'after'),
                          C.GREEN if result.get('service_after_status') == 'ОТВЕЧАЕТ' else C.YELLOW))
            if not control_node_ok:
                result['status'] = ('Ключи и VPN восстановлены, но контрольный узел не подтверждён: ' + control_node_reason)
                result['outcome'] = 'ПРОВЕРИТЬ УЗЛЫ'
            else:
                result['status'] = (f'УСПЕХ: DST клиента №{number}, ключи {issued}, VPN {vpn}; '
                                    + control_node_reason
                                    + ('; пароль принят после замены O -> 0' if retried_o0 else ''))
                result['outcome'] = 'ВОССТАНОВЛЕНО'
            print(colored_status(result['status']))
            # Удаляем загруженный DST только после подтверждённой установки.
            try:
                cleanup_staged_files(ssh, remote_dst)
            except Exception:
                print('Внимание: временный DST остался на АРМ в /tmp/vipnet-fleet.*')
    except KeyboardInterrupt:
        result['outcome'] = ('ПРОВЕРИТЬ КЛЮЧИ/VPN' if install_ok else
                             'КЛЮЧИ НЕ УСТАНОВЛЕНЫ' if install_started else 'НЕ ЗАПУЩЕНО')
        result['status'] = 'Прервано пользователем; проверьте состояние АРМ.'
        raise
    except Exception as exc:
        result['outcome'] = ('ПРОВЕРИТЬ КЛЮЧИ/VPN' if install_ok else 'КЛЮЧИ НЕ УСТАНОВЛЕНЫ' if install_started else 'ОШИБКА')
        result['status'] = 'ОШИБКА / ПРОВЕРИТЬ ВРУЧНУЮ: ' + repr(exc)
        print(result['status'])
    finally:
        export_report([result], 'repair')

def main():
    parser = argparse.ArgumentParser(description="Аудит и управляемое обновление ViPNet DST")
    parser.add_argument("--config", help="локальные настройки: по умолчанию conf/settings.ini (или прежний config.local.json)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="открыть меню (совместимость со старой версией; меню и так по умолчанию)")
    mode.add_argument("--audit", action="store_true", help="сразу начать аудит всех настроенных сетей без установки")
    mode.add_argument("--check-config", action="store_true", help="проверить локальные настройки и файлы без подключения к АРМ")
    args = parser.parse_args()
    if os.geteuid() == 0:
        sys.exit("Запуск от root запрещён; используйте обычного администратора.")
    os.umask(0o077)
    try:
        config_path = resolve_config_path(args.config)
        load_config(config_path)
    except ValueError as exc:
        sys.exit(str(exc))
    title("ViPNet Fleet | ИНВЕНТАРИЗАЦИЯ И ОБНОВЛЕНИЕ")
    print(f"Настройки: {config_path}")
    if args.check_config:
        mapping, rpm = find_files(require_rpm=False)
        credentials, _ = load_passwords(mapping)
        eligible = sum(1 for number in mapping if number in credentials and credential_allowed(credentials[number]))
        print(f"Подсетей: {len(DEFAULT_NETWORKS)}; найдено DST: {len(mapping)}; допущено по паролям: {eligible}")
        print(f"RPM: {rpm if rpm is not None else 'не найден (для аудита не нужен)'}")
        print("Локальная проверка завершена. Подключений к АРМ и изменений не выполнялось.")
        if not rpm or eligible != len(mapping):
            print("ВНИМАНИЕ: не все локальные файлы готовы для обновления. Проверьте RPM и таблицу паролей.")
        return
    choice = "7" if args.audit else choose_operation()
    if choice == "0":
        print("Выход.")
        return
    # Проверяем локальные файлы только после выбора операции, до любых подключений.
    needs_rpm = choice in {"1", "2", "4", "5"}
    mapping, rpm = find_files(require_rpm=needs_rpm)
    credentials, _ = load_passwords(mapping) if choice != "7" else ({}, None)
    print(f"DST: {len(mapping)} файлов из {DST_DIR}")
    if needs_rpm:
        print(f"RPM: {rpm}")
    else:
        print("RPM для выбранной операции не нужен.")
    hosts, bulk = choose_hosts(choice)
    if hosts is None:
        repair_dst_mode(mapping, credentials)
        return
    if hosts == "manual_assign":
        manual_assign_dst_mode(mapping, credentials)
        return
    if not hosts:
        sys.exit(f"SSH-порт не найден. Проверь подсеть, порт {SSH_PORT} и настройки сети")
    title("ИНВЕНТАРИЗАЦИЯ SSH И ViPNet")
    if ALLOW_NEW_HOST_KEYS:
        print("SSH: включён TOFU; новые ключи сохраняются без независимой проверки.")
    else:
        print("SSH: неизвестные и изменившиеся host keys блокируются; подготовь known_hosts.")
    ssh_password = getpass.getpass(f"SSH-пароль {SSH_USER} (Enter — только SSH-ключ): ")
    rows = []
    for index, ip in enumerate(hosts, 1):
        item = inspect(ip, ssh_password, mapping, audit=(bulk == "audit"))
        rows.append(item)
        print(f"{C.paint(f'[{index}/{len(hosts)}]', C.BLUE)} {ip:<15} {item['hostname']:<22} "
              f"{item['node']:<43} {colored_status(item['status'])}")
        if item["service_before_status"]:
            ev_ok = item["service_before_status"] == "ОТВЕЧАЕТ"
            print(C.paint("    Сервис: " + describe_service(item, "before"), C.GREEN if ev_ok else C.YELLOW))
        if item["status"] == "OK":
            print(f"    Host ID: {item['host_id']} | клиент №{item['client_id']} | DST: {item['dst']} | ключи от {item['keys_issued_on']}")
            if item["name_changed"]:
                print("    Имя отличается от имени нового DST; подбор сделан по номеру Client_N.")
        if not bulk and item["status"] != "OK" and item["info"]:
            print("\n--- Полный вывод vipnetclient info для диагностики ---\n" + item["info"][:4000])
    # Проверяем совпадения среди ВСЕХ считанных ViPNet, включая уже обновлённые,
    # ДО планирования установки и записи отчёта. Никаких изменений на АРМ.
    host_conflicts, client_conflicts = detect_vipnet_duplicates(rows)
    print_vipnet_duplicates(host_conflicts, client_conflicts)
    export_report(rows, "inventory")
    # Same SSH host key on distinct IPs often means cloned /etc/ssh/ssh_host_* keys,
    # but can also indicate a shared SSH endpoint or an interception of traffic.
    fingerprints = {}
    for item in rows:
        fp = item["ssh_fingerprint"]
        if fp:
            fingerprints.setdefault(fp, []).append(item["ip"])
    shared = {fp: ips for fp, ips in fingerprints.items() if len(ips) > 1}
    if shared:
        print("\nВНИМАНИЕ: у разных IP обнаружены ОДИНАКОВЫЕ SSH host keys!")
        for fp, ips in sorted(shared.items(), key=lambda x: -len(x[1])):
            preview = ", ".join(ips[:5])
            if len(ips) > 5:
                preview += f", ... (+{len(ips)-5})"
            print(f"  {fp}: {len(ips)} IP ({preview})")
        print("Возможная причина — развёртывание ALT Linux из общего образа.")
        print("SSH-ключи на компьютерах скрипт не изменяет.")
    if bulk == "audit":
        # Аудит не заменяет итоговый отчёт обновления для пункта 5.
        for item in rows:
            if item["status"] == "OK" and not item.get("outcome"):
                item["outcome"] = "КЛЮЧИ СТАРШЕ ПОРОГА"
        final_report(rows, "audit")
        print(C.paint("\nАУДИТ ЗАВЕРШЁН: ни один АРМ не изменён.", C.BOLD + C.GREEN))
        return
    ready = [item for item in rows if item["status"] == "OK"
             and item.get("outcome") != "КОНФЛИКТ VIPNET ID"]
    # Один номер DST не должен соответствовать двум обнаруженным рабочим станциям.
    counts = {}
    for item in ready:
        counts[item["client_id"]] = counts.get(item["client_id"], 0) + 1
    duplicates = {number for number, count in counts.items() if count > 1}
    if duplicates:
        print("\nВНИМАНИЕ: повторяются номера клиентов:", ", ".join(sorted(duplicates, key=int)))
        for item in ready:
            if item["client_id"] in duplicates:
                item["outcome"] = "НЕ ПОДОШЁЛ"
                item["error_detail"] = "Повторяется номер Client_N на нескольких IP, обновление заблокировано"
        ready = [item for item in ready if item["client_id"] not in duplicates]
    print(f"\nПодходящих по номеру для предварительной проверки: {len(ready)} из {len(rows)}")
    if not ready:
        final_report(rows)
        return
    missing = [item for item in ready if item["client_id"] not in credentials]
    if missing:
        print("\nПропущены: отсутствует пароль DST для " + ", ".join(i["node"] for i in missing))
        for item in missing:
            item["outcome"] = "НЕ ПОДОШЁЛ"
            item["error_detail"] = "Нет пароля DST в таблице"
        ready = [item for item in ready if item["client_id"] in credentials]
        if not ready:
            print("Обновлять нечего.")
            final_report(rows)
            return

    for item in ready[:]:
        if not credential_allowed(credentials[item["client_id"]]):
            reason = "Пароль DST не проверен"
        elif item["name_changed"] and not ALLOW_CHANGED_PREFIX:
            reason = "Префикс имени DST отличается от имени узла"
        else:
            continue
        item["outcome"] = "НЕ ПОДОШЁЛ"
        item["error_detail"] = reason
        ready.remove(item)
        print(f"{item['ip']}: {reason}; обновление заблокировано")
    if not ready:
        final_report(rows)
        return
    renamed = [item for item in ready if item["name_changed"]]
    unconfirmed = [item for item in ready if credentials[item["client_id"]]["review_status"] != "ПРОВЕРЕНО"]
    title("ПЛАН ОБНОВЛЕНИЯ")
    print(f"АРМ к обновлению: {len(ready)} (только ключи до {KEY_ISSUED_CUTOFF:%d.%m.%Y})")
    if len(ready) == 1:
        item = ready[0]
        print(f"IP: {item['ip']} | текущий узел: {item['node']}")
        print(f"Host ID: {item['host_id']} | DST: {item['dst']} | текущие ключи: {item['keys_issued_on']}")
    if renamed:
        print(f"ВНИМАНИЕ: на {len(renamed)} АРМ префикс имени изменился. Номер Client_N совпал, но сам по себе не подтверждает назначение DST.")
    if unconfirmed:
        print(f"ВНИМАНИЕ: {len(unconfirmed)} пароль(ей) из распознанных PDF не имеют отметки 'ПРОВЕРЕНО'. Ошибочный пароль может оставить АРМ без рабочих ключей.")
        if len(ready) == 1:
            no = ready[0]["client_id"]
            print(f"Исходный документ: {credentials[no]['source_pdf']}")
    print("RPM:", rpm.name)
    print("Для ALT используем исходный GUI RPM ViPNet 5.0.0-7877 без замены на консольный пакет.")
    print("Перед установкой проверяется доступ root (su), затем зависимости apt-get -s.")
    print("RPM и DST передаются в уникальную защищённую папку /tmp, а не ~/.vipnet-fleet.")
    print("Если APT сообщает об ошибках зависимостей (Pantum, Chrome или ViPNet), запускается проверка rpm -Uvh --test. Только при успехе — установка через rpm -Uvh без --nodeps.")
    print("Если зависимости на отдельном АРМ недоступны, он будет пропущен БЕЗ замены RPM и DST; остальные продолжат проверку.")
    print(f"Для каждого АРМ: RPM через su -> DST под {SSH_USER} -> контроль, включая контрольный узел {CONTROL_NODE_ID}.")
    print("Если контрольный узел не найден, не повторяем deletekeys: отмечаем АРМ для проверки в отчёте.")
    print("Резервная копия старых ключей НЕ создаётся.")
    print(C.paint("При ошибке отдельный АРМ помечается в отчёте; обработка остальных продолжается.", C.YELLOW))
    print("Если SSH работает через ViPNet, соединение может прерваться при замене ключей.")
    print("ВНИМАНИЕ: старые ключи удаляются без резервной копии. Если новый DST не установится, потребуется ручное восстановление.")
    if bulk:
        prompt = f"\nОбновить {len(ready)} АРМ? [д/Н]: "
    else:
        prompt = f"\nОбновить {ready[0]['ip']}? [д/Н]: "
    if input(prompt).strip().casefold() not in {"д", "да", "y", "yes"}:
        print("Без изменений.")
        final_report(rows)
        return
    # Далее больше нет интерактивных подтверждений соответствия и паролей.
    # Единственный дополнительный секрет — пароль su, запрашиваемый отдельно.
    root_password = getpass.getpass("Пароль su (root): ")
    title("МАССОВОЕ ОБНОВЛЕНИЕ")
    for i, item in enumerate(ready, 1):
        number = item["client_id"]
        dst_password = credentials[number]["password"]
        print(C.paint(f"\n[{i}/{len(ready)}] Обрабатываю {item['ip']} (Client_{number})", C.BOLD + C.BLUE), flush=True)
        # Отдельный обработчик ошибок на каждом хосте. Даже если узел оказался
        # без ключей, сохраняем исходный IP/Client_N и идём к следующему.
        interrupted = False
        try:
            ok, message = update_one(item, ssh_password, root_password,
                                     dst_password, rpm, mapping)
        except KeyboardInterrupt:
            interrupted = True
            ok = False
            message = "Прервано пользователем; состояние АРМ требует проверки."
        except Exception as exc:
            ok = False
            message = "Необработанная ошибка на АРМ: " + repr(exc)
        item["error_detail"] = "" if ok is True else message
        item["status"] = message
        if ok is True:
            item["outcome"] = "ОБНОВЛЕНО"
        elif ok == "skip":
            item["outcome"] = "ПРОПУЩЕНО"
            item["error_detail"] = ""
        elif ok == "nodes":
            item["outcome"] = "ПРОВЕРИТЬ УЗЛЫ"
        elif ok == "root-auth":
            item["outcome"] = "ОШИБКА ROOT"
        elif ok is None:
            item["outcome"] = "ОШИБКА ЗАВИСИМОСТЕЙ"
        elif item.get("keys_deletion_started") and not item.get("keys_fully_verified"):
            # Отдельный критический статус: на этом АРМ могла прерваться
            # замена ключей, даже если команда установки вернула 0.
            item["outcome"] = "КЛЮЧИ НЕ УСТАНОВЛЕНЫ" if not item.get("keys_install_command_ok") else "ПРОВЕРИТЬ КЛЮЧИ/VPN"
        else:
            item["outcome"] = "ОШИБКА"
        print(f"{item['ip']}: {colored_status(item['outcome'])} — {message}", flush=True)
        if item["outcome"] == "КЛЮЧИ НЕ УСТАНОВЛЕНЫ":
            print(C.paint("  КРИТИЧНО: для этого IP может понадобиться восстановление DST (пункт 3).", C.BOLD + C.MAGENTA), flush=True)
        # Зафиксировать результат после КАЖДОГО АРМ — даже при падении
        # программы предыдущие итоги сохранятся.
        try:
            write_progress_checkpoint(rows)
        except OSError as exc:
            print(C.paint(f"ВНИМАНИЕ: не удалось записать промежуточный CSV: {exc}", C.RED), flush=True)
        if interrupted:
            final_report(rows)
            raise KeyboardInterrupt
    final_report(rows)
    print(C.paint("\nЗавершено: все доступные кандидаты обработаны. Проверь проблемные IP по отчёту.", C.BOLD + C.CYAN))



if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nПрервано пользователем. Если идёт установка ключей, проверь текущий АРМ вручную.")
        sys.exit(130)
