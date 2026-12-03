#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetTray 3.1 — портативный индикатор интернета в системном трее Windows.
Три файла рядом: run.bat, nettray.py, config.json. Лог — nettray.log рядом.
"""
import argparse
import json
import logging
import math
import os
import queue
import random
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.request import Request, urlopen

APP_NAME = "NetTray"
APP_VERSION = "3.1"
CONFIG_VERSION = 3
IS_WINDOWS = os.name == "nt"
MUTEX_NAME = "NetTray_SingleInstance_Mutex_v2"

log = logging.getLogger("nettray")

SCRIPT_DIR = Path(__file__).resolve().parent
CONFIG_PATH = SCRIPT_DIR / "config.json"
LOG_PATH = SCRIPT_DIR / "nettray.log"


class ActorFilter(logging.Filter):
    def filter(self, record):
        if not hasattr(record, "actor"):
            record.actor = APP_NAME
        return True


def log_event(actor, message, level=logging.INFO):
    log.log(level, str(message), extra={"actor": actor})


DEFAULT_SETTINGS = {
    "config_version": CONFIG_VERSION,
    "fail_threshold": 2,
    "success_threshold": 1,
    "retry_sec": 5,
    "latency_warn_ms": 0,
    "heartbeat_sec": 300,
    "sound_enabled": True,
    "notify_enabled": True,
    "alert_on_recovery": True,
    "log_enabled": True,
    "log_all_checks": True,
}

FALLBACK_CHECKS = [
    {"name": "Интернет (8.8.8.8)", "type": "ping", "target": "8.8.8.8",
     "interval_sec": 5, "timeout_sec": 2, "critical": True, "enabled": True},
    {"name": "Роутер (192.168.1.1)", "type": "ping", "target": "192.168.1.1",
     "interval_sec": 5, "timeout_sec": 2, "critical": False, "enabled": True},
]

CONFIG_CATALOG = []


class CheckResult:
    __slots__ = ("ok", "latency_ms", "detail")

    def __init__(self, ok, latency_ms=None, detail=""):
        self.ok = ok
        self.latency_ms = latency_ms
        self.detail = detail


def _no_window_kwargs():
    if IS_WINDOWS:
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


_gateway_cache = {"ts": 0.0, "value": None}


def detect_gateway():
    now = time.monotonic()
    if now - _gateway_cache["ts"] < 30:
        return _gateway_cache["value"]

    gw = None
    try:
        if IS_WINDOWS:
            out = subprocess.run(
                ["route", "print", "-4"],
                capture_output=True, text=True, encoding="oem", errors="replace",
                timeout=5, **_no_window_kwargs(),
            ).stdout
            best_metric = None
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    try:
                        metric = int(parts[4])
                    except ValueError:
                        continue
                    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", parts[2]) and (
                        best_metric is None or metric < best_metric
                    ):
                        best_metric, gw = metric, parts[2]
        else:
            out = subprocess.run(
                ["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5,
            ).stdout
            m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
            if m:
                gw = m.group(1)
    except Exception as e:
        log_event(APP_NAME, f"Не удалось определить шлюз: {e}", logging.WARNING)

    _gateway_cache.update(ts=now, value=gw)
    return gw


def check_ping(cfg):
    target = str(cfg["target"])
    if target == "auto:gateway":
        gw = detect_gateway()
        if not gw:
            return CheckResult(False, None, "шлюз не найден")
        target = gw

    timeout = float(cfg["timeout_sec"])
    if IS_WINDOWS:
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), target]
        enc = "oem"
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), target]
        enc = "utf-8"

    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding=enc, errors="replace",
            timeout=timeout + 2, **_no_window_kwargs(),
        )
    except subprocess.TimeoutExpired:
        return CheckResult(False, None, f"{target}: таймаут")
    except FileNotFoundError:
        return CheckResult(False, None, "утилита ping недоступна")

    elapsed_ms = (time.perf_counter() - t0) * 1000
    out = proc.stdout or ""
    ok = proc.returncode == 0 and "ttl=" in out.lower()
    if not ok:
        return CheckResult(False, None, f"{target}: нет ответа")

    m = re.search(r"(?:time|время)[=<]\s*([\d.,]+)", out, re.IGNORECASE)
    latency = float(m.group(1).replace(",", ".")) if m else elapsed_ms
    return CheckResult(True, latency, f"{target}: {latency:.0f} мс")


def _call_with_timeout(fn, timeout):
    box = {}

    def worker():
        try:
            box["ok"] = fn()
        except Exception as e:
            box["err"] = e

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise TimeoutError("таймаут")
    if "err" in box:
        raise box["err"]
    return box["ok"]


def _dns_query(server, host, timeout):
    tid = random.randint(0, 0xFFFF)
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in host.split(".")) + b"\x00"
    question = qname + struct.pack(">HH", 1, 1)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(header + question, (server, 53))
        data, _ = s.recvfrom(2048)

    if len(data) < 12 or struct.unpack(">H", data[0:2])[0] != tid:
        return False
    rcode = data[3] & 0x0F
    ancount = struct.unpack(">H", data[6:8])[0]
    return rcode == 0 and ancount > 0


def check_dns(cfg):
    host = str(cfg["target"])
    timeout = float(cfg["timeout_sec"])
    server = cfg.get("server")
    t0 = time.perf_counter()

    if server:
        try:
            ok = _dns_query(str(server), host, timeout)
        except (socket.timeout, TimeoutError):
            return CheckResult(False, None, f"{host}: таймаут DNS {server}")
        except Exception as e:
            return CheckResult(False, None, f"{host}: {type(e).__name__} ({server})")
        ms = (time.perf_counter() - t0) * 1000
        if not ok:
            return CheckResult(False, ms, f"{host}: нет ответа от {server}")
        return CheckResult(True, ms, f"{host} через {server} ({ms:.0f} мс)")

    try:
        infos = _call_with_timeout(lambda: socket.getaddrinfo(host, None), timeout)
    except (TimeoutError, socket.timeout):
        return CheckResult(False, None, f"{host}: таймаут DNS")
    except Exception as e:
        return CheckResult(False, None, f"{host}: {type(e).__name__}")

    ms = (time.perf_counter() - t0) * 1000
    ip = infos[0][4][0] if infos else "?"
    return CheckResult(True, ms, f"{host} -> {ip} ({ms:.0f} мс)")


def check_http(cfg):
    url = str(cfg["target"])
    timeout = float(cfg["timeout_sec"])
    expect_status = int(cfg.get("expect_status", 200))
    expect_body = cfg.get("expect_body")

    req = Request(url, headers={"User-Agent": f"{APP_NAME}/{APP_VERSION}"})
    t0 = time.perf_counter()
    try:
        with urlopen(req, timeout=timeout) as resp:
            status = resp.status
            body = resp.read(512).decode("utf-8", errors="replace") if expect_body else ""
    except Exception as e:
        return CheckResult(False, None, f"{type(e).__name__}: {str(e)[:60]}")

    ms = (time.perf_counter() - t0) * 1000
    if status != expect_status:
        return CheckResult(False, ms, f"HTTP {status}, ожидался {expect_status}")
    if expect_body and expect_body not in body:
        return CheckResult(False, ms, "HTTP 200, но содержимое другое (captive-портал?)")
    return CheckResult(True, ms, f"HTTP {status} ({ms:.0f} мс)")


def check_tcp(cfg):
    target = str(cfg["target"])
    host, _, port = target.rpartition(":")
    if not host or not port.isdigit():
        return CheckResult(False, None, "цель должна быть host:port")

    timeout = float(cfg["timeout_sec"])
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            pass
    except Exception as e:
        return CheckResult(False, None, f"{target}: {type(e).__name__}")

    ms = (time.perf_counter() - t0) * 1000
    return CheckResult(True, ms, f"{target} ({ms:.0f} мс)")


CHECK_TYPES = {
    "ping": check_ping,
    "dns": check_dns,
    "http": check_http,
    "tcp": check_tcp,
}


def _normalize_check(c):
    if not isinstance(c, dict):
        return None

    c = dict(c)
    c.setdefault("name", f'{c.get("type", "?")} {c.get("target", "")}'.strip())
    c.setdefault("type", "ping")
    c.setdefault("target", "8.8.8.8")

    try:
        c["interval_sec"] = max(1, int(c.get("interval_sec", 5)))
    except Exception:
        c["interval_sec"] = 5
    try:
        c["timeout_sec"] = min(30.0, max(1.0, float(c.get("timeout_sec", 3))))
    except Exception:
        c["timeout_sec"] = 3.0

    c.setdefault("critical", False)
    c.setdefault("enabled", True)

    if c["type"] not in CHECK_TYPES:
        log_event("Конфигурация",
                  f"Неизвестный тип {c['type']} — проверка {c['name']} отключена",
                  logging.WARNING)
        c["enabled"] = False

    if c["type"] == "ping" and str(c.get("target")) == "8.8.8.8":
        c["critical"] = True

    return c


def _merge_defaults(cfg):
    merged = dict(DEFAULT_SETTINGS)
    merged.update({k: v for k, v in cfg.items() if k != "checks"})
    merged["config_version"] = int(cfg.get("config_version", 1))

    checks = []
    for c in cfg.get("checks", []):
        nc = _normalize_check(c)
        if nc:
            checks.append(nc)
    if not checks:
        checks = [dict(c) for c in FALLBACK_CHECKS]

    def has(type_, target=None):
        return any(c.get("type") == type_ and
                   (target is None or str(c.get("target")) == target) for c in checks)

    for d in FALLBACK_CHECKS:
        if d["type"] == "dns":
            if not has("dns"):
                checks.append(dict(d))
        elif not has(d["type"], str(d.get("target"))):
            checks.append(dict(d))

    merged["checks"] = checks
    return merged


def _parse_config_text(text):
    global CONFIG_CATALOG
    catalog = []
    json_lines = []
    for ln in text.splitlines():
        s = ln.lstrip()
        if s.startswith("//") or s.startswith("#"):
            payload = s.lstrip("/#").strip()
            if payload.startswith(","):
                payload = payload[1:].strip()
            if payload.startswith("{"):
                try:
                    obj = json.loads(payload)
                    if isinstance(obj, dict) and "type" in obj:
                        catalog.append(obj)
                except Exception:
                    pass
            continue
        json_lines.append(ln)
    CONFIG_CATALOG = catalog
    return json.loads("\n".join(json_lines))


def _active_has(cfg, example):
    for c in cfg.get("checks", []):
        if (
            c.get("type") == example.get("type")
            and str(c.get("target")) == str(example.get("target"))
            and c.get("server") == example.get("server")
        ):
            return True
    return False


def _config_text(cfg):
    body = json.dumps(cfg, ensure_ascii=False, indent=2)

    comments = ["    // ," + json.dumps(e, ensure_ascii=False)
                for e in CONFIG_CATALOG if not _active_has(cfg, e)]
    if comments:
        marker = "\n  ],"
        idx = body.find(marker)
        if idx != -1:
            block = ["    // ---- Каталог проверок: убери '// ' в начале строки, настроь и сохрани ----"]
            body = body[:idx] + "\n" + "\n".join(block + comments) + body[idx:]

    header = [
        f"// {APP_NAME} {APP_VERSION} — конфигурация (JSONC: комментарии // и # разрешены).",
        "// Файл — источник правды по проверкам: правь, комментируй, сохраняй.",
        "// DNS: поле \"server\" — прямой опрос указанного сервера; без него — системный DNS.",
    ]
    return "\n".join(header) + "\n" + body + "\n"


def save_config(cfg):
    tmp = CONFIG_PATH.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(_config_text(cfg))
    tmp.replace(CONFIG_PATH)


def load_config():
    if not CONFIG_PATH.exists():
        cfg = dict(DEFAULT_SETTINGS)
        cfg["checks"] = [dict(c) for c in FALLBACK_CHECKS]
        save_config(cfg)
        log_event("Конфигурация", f"Создан конфиг: {CONFIG_PATH}")
        return cfg

    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return _merge_defaults(_parse_config_text(f.read()))


STATUS_TEXT = {
    "green": "Интернет работает",
    "red": "Нет интернета",
    "yellow": "Интернет с проблемами",
    "gray": "Проверка…",
}


class CheckState:
    def __init__(self, cfg):
        self.cfg = cfg
        self.key = (cfg.get("name"), cfg.get("type"), str(cfg.get("target")), cfg.get("server"))
        self.next_due = 0.0
        self.running = False
        self.consec_ok = 0
        self.consec_fail = 0
        self.effective = None
        self.last = None
        self.last_ts = 0.0
        self.born = time.time()  # когда проверка появилась — для лимита серого статуса
        self.stall_logged = False

    def apply(self, res, fail_threshold, success_threshold):
        self.last = res
        self.last_ts = time.time()
        if res.ok:
            self.consec_ok += 1
            self.consec_fail = 0
            if self.consec_ok >= success_threshold:
                self.effective = True
        else:
            self.consec_fail += 1
            self.consec_ok = 0
            if self.consec_fail >= fail_threshold:
                self.effective = False


def compute_status(states, cfg):
    enabled = [s for s in states if s.cfg.get("enabled", True)]
    if not enabled:
        return "gray", "Нет включённых проверок"

    now = time.time()
    known = [s for s in enabled if s.effective is not None]
    if not known:
        return "gray", STATUS_TEXT["gray"]

    # Проверки без результата держат серый статус не дольше 15 секунд:
    # зависшая проверка не должна замораживать значок навсегда.
    pending = [s for s in enabled if s.effective is None and (now - s.born) < 15]

    critical = [s for s in known if s.cfg.get("critical")] or known
    if any(s.effective is False for s in critical):
        return "red", STATUS_TEXT["red"]

    problems = any(s.effective is False for s in known if s not in critical)
    global_warn = float(cfg.get("latency_warn_ms", 0) or 0)
    for s in known:
        if s.cfg.get("type") == "ping" and s.last and s.last.ok and s.last.latency_ms is not None:
            threshold = float(s.cfg.get("latency_warn_ms", global_warn) or 0)
            if threshold > 0 and s.last.latency_ms > threshold:
                problems = True
                break

    if problems:
        return "yellow", STATUS_TEXT["yellow"]
    if pending:
        return "gray", STATUS_TEXT["gray"]
    return "green", STATUS_TEXT["green"]


class Monitor:
    def __init__(self, cfg):
        self.cfg = cfg
        self.states = [CheckState(c) for c in cfg["checks"]]
        self.color, self.text = "gray", STATUS_TEXT["gray"]
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="check")
        self._thread = threading.Thread(target=self._loop, name="scheduler", daemon=True)
        self._ui_queue = queue.Queue()
        self._ui_thread = threading.Thread(target=self._ui_loop, name="ui", daemon=True)
        self._cfg_mtime = self._config_mtime()
        self._next_heartbeat = time.monotonic() + float(cfg.get("heartbeat_sec", 300))
        self._next_ui = 0.0  # принудительное обновление значка — страховка от потерь
        self.icon = None
        self.menu_factory = None
        self.icons = {}

    def start(self):
        self._ui_thread.start()
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._wake.set()
        try:
            self._executor.shutdown(wait=False)
        except Exception:
            pass

    def check_now(self):
        with self._lock:
            for s in self.states:
                s.next_due = 0.0
        self._wake.set()

    def _loop(self):
        while not self._stop.is_set():
            try:
                self._tick()
            except Exception:
                log_event(APP_NAME, "Ошибка планировщика", logging.ERROR)
                log.exception("Ошибка планировщика", extra={"actor": APP_NAME})
                time.sleep(1.0)

    def _tick(self):
        self._maybe_reload_config()
        now = time.monotonic()
        tooltip = None
        ui_due = False

        with self._lock:
            if now >= self._next_heartbeat:
                log_event(APP_NAME, f"Сервис работает, статус: {self.color}")
                self._next_heartbeat = now + float(self.cfg.get("heartbeat_sec", 300))

            wall = time.time()
            for s in self.states:
                if not s.cfg.get("enabled", True):
                    continue
                base = s.last_ts if s.last_ts else s.born
                limit = max(3 * s.cfg["interval_sec"], 15)
                if wall - base > limit:
                    if not s.stall_logged:
                        msg = ("Проверка зависла: нет результата дольше 3 интервалов"
                               if s.last_ts else
                               "Проверка не даёт результата дольше 15 с — статус считается без неё")
                        log_event(s.cfg.get("name", APP_NAME), msg, logging.WARNING)
                        s.stall_logged = True
                else:
                    s.stall_logged = False

            due = [s for s in self.states
                   if s.cfg.get("enabled", True) and not s.running and now >= s.next_due]
            for s in due:
                s.running = True
                s.next_due = now + s.cfg["interval_sec"] + s.cfg["timeout_sec"] + 1

            if now >= self._next_ui:
                self._next_ui = now + 30
                ui_due = True
                tooltip = self._tooltip_locked()

        for s in due:
            try:
                self._executor.submit(self._run_check, s)
            except Exception:
                with self._lock:
                    s.running = False
                log_event(APP_NAME,
                          f"Не удалось запустить проверку {s.cfg.get('name')}",
                          logging.ERROR)

        if ui_due:
            self._refresh_ui(tooltip)

        self._wake.wait(0.5)
        self._wake.clear()

    def _run_check(self, state):
        cfg = dict(state.cfg)
        runner = CHECK_TYPES.get(cfg["type"])
        cap = float(cfg.get("timeout_sec", 5)) + 6
        try:
            if runner:
                res = _call_with_timeout(lambda: runner(cfg), cap)
            else:
                res = CheckResult(False, None, "неизвестный тип")
        except (TimeoutError, socket.timeout):
            res = CheckResult(False, None,
                              f'{cfg.get("target", "?")}: проверка не уложилась в таймаут')
        except Exception:
            actor = cfg.get("name", APP_NAME)
            log_event(actor, "Непредвиденная ошибка проверки", logging.ERROR)
            log.exception("Ошибка проверки", extra={"actor": actor})
            res = CheckResult(False, None, "ошибка проверки")
        finally:
            with self._lock:
                state.running = False

        if res.ok:
            if bool(self.cfg.get("log_all_checks", True)):
                log_event(cfg.get("name", APP_NAME), f"OK: {res.detail}")
        else:
            log_event(cfg.get("name", APP_NAME), f"Ошибка: {res.detail}", logging.WARNING)

        tooltip = None
        notify_message = None
        play_sound = False
        changed = False

        with self._lock:
            state.apply(res,
                        int(self.cfg.get("fail_threshold", 2)),
                        int(self.cfg.get("success_threshold", 1)))
            interval = cfg["interval_sec"] if res.ok else float(self.cfg.get("retry_sec", 5))
            state.next_due = time.monotonic() + interval

            old_color = self.color
            self.color, self.text = compute_status(self.states, self.cfg)
            changed = self.color != old_color
            if changed:
                tooltip = self._tooltip_locked()
                alert = self.color in ("red", "yellow") or (
                    self.color == "green"
                    and old_color in ("red", "yellow")
                    and bool(self.cfg.get("alert_on_recovery", True))
                )
                if alert:
                    if bool(self.cfg.get("notify_enabled", True)):
                        notify_message = self.text
                    if bool(self.cfg.get("sound_enabled", True)):
                        play_sound = True

        if changed:
            log_event(APP_NAME, f"Статус: {old_color} -> {self.color} ({self.text})")
            self._refresh_ui(tooltip, notify_message)
            if play_sound:
                self._play_sound(self.color)

    def _refresh_ui(self, tooltip, notify_payload=None):
        self._ui_queue.put(("refresh", tooltip))
        if notify_payload:
            self._ui_queue.put(("notify", notify_payload))

    def _ui_loop(self):
        while not self._stop.is_set():
            try:
                kind, payload = self._ui_queue.get(timeout=0.5)
            except queue.Empty:
                continue

            if kind == "refresh":
                rest = []
                while True:
                    try:
                        k2, p2 = self._ui_queue.get_nowait()
                    except queue.Empty:
                        break
                    if k2 == "refresh":
                        payload = p2
                    else:
                        rest.append((k2, p2))
                self._ui_exec("refresh", payload)
                for k2, p2 in rest:
                    self._ui_exec(k2, p2)
            else:
                self._ui_exec(kind, payload)

    def _ui_exec(self, kind, payload):
        icon = self.icon
        if icon is None:
            return
        try:
            if kind == "refresh":
                if self.icons:
                    icon.icon = self.icons[self.color]
                icon.title = payload
                icon.update_menu()
            elif kind == "notify":
                icon.notify(payload, APP_NAME)
        except Exception:
            log_event(APP_NAME, "Ошибка обновления интерфейса", logging.ERROR)
            log.exception("Ошибка UI", extra={"actor": APP_NAME})

    def _play_sound(self, color):
        if not IS_WINDOWS:
            return

        def worker():
            try:
                import winsound
                if color == "green":
                    winsound.MessageBeep(winsound.MB_ICONASTERISK)
                elif color == "yellow":
                    winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
                else:
                    winsound.MessageBeep(winsound.MB_ICONHAND)
            except Exception:
                log_event(APP_NAME, "Не удалось воспроизвести звук", logging.WARNING)

        threading.Thread(target=worker, daemon=True).start()

    def _tooltip_locked(self):
        parts = [f"{APP_NAME}: {self.text}"]
        for s in self.states:
            if s.cfg.get("enabled", True) and s.last:
                parts.append(f'{s.cfg.get("name", "?")}: {s.last.detail}')
        return " • ".join(parts)[:127]

    def snapshot(self):
        with self._lock:
            return self.color, self.text, [
                (s.cfg.get("name"), s.cfg.get("enabled", True), s.effective,
                 s.last.detail if s.last else "ожидание…")
                for s in self.states
            ]

    def check_menu_text(self, index):
        with self._lock:
            if index >= len(self.states):
                return ""
            s = self.states[index]
            if not s.cfg.get("enabled", True):
                return f'—  {s.cfg.get("name")}: выключено'
            mark = "✓" if s.effective else ("✗" if s.effective is False else "…")
            detail = s.last.detail if s.last else "ожидание…"
            return f"{mark}  {s.cfg.get('name')}: {detail}"

    @staticmethod
    def _config_mtime():
        try:
            return CONFIG_PATH.stat().st_mtime
        except OSError:
            return 0.0

    def _maybe_reload_config(self):
        mtime = self._config_mtime()
        if mtime == self._cfg_mtime:
            return
        self._cfg_mtime = mtime
        self.reload_config()

    def reload_config(self):
        try:
            cfg = load_config()
        except Exception as e:
            log_event("Конфигурация", f"Конфиг повреждён, оставляю прежний: {e}", logging.ERROR)
            return

        with self._lock:
            old = {s.key: s for s in self.states}
            self.cfg = cfg
            self.states = []
            for c in cfg["checks"]:
                st = CheckState(c)
                prev = old.get(st.key)
                if prev:
                    st.consec_ok, st.consec_fail = prev.consec_ok, prev.consec_fail
                    st.effective, st.last, st.last_ts = prev.effective, prev.last, prev.last_ts
                    st.born = prev.born
                self.states.append(st)
            self.color, self.text = compute_status(self.states, self.cfg)
            tooltip = self._tooltip_locked()

        self._cfg_mtime = self._config_mtime()
        log_event("Конфигурация", f"Конфигурация перезагружена ({len(self.states)} проверок)")

        if self.icon and self.menu_factory:
            try:
                self.icon.menu = self.menu_factory()
            except Exception:
                log.exception("Не удалось пересобрать меню", extra={"actor": APP_NAME})

        self._refresh_ui(tooltip)
        self.check_now()

    def save_current_config(self):
        save_config(self.cfg)
        self._cfg_mtime = self._config_mtime()


COLORS = {
    "green": (46, 204, 64),
    "red": (255, 65, 54),
    "yellow": (255, 200, 0),
    "gray": (160, 160, 160),
}


def _draw_globe_icon(color):
    from PIL import Image, ImageDraw

    size = 256
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    r, g, b = color
    col = (r, g, b, 255)
    white = (255, 255, 255, 255)

    cx, cy, R = 116, 140, 92
    d.ellipse((cx - R, cy - R, cx + R, cy + R), fill=col)

    lw = 9
    ir = R - 16
    d.ellipse((cx - ir, cy - ir, cx + ir, cy + ir), outline=white, width=lw)
    d.ellipse((cx - int(ir * 0.45), cy - ir, cx + int(ir * 0.45), cy + ir), outline=white, width=lw)
    d.ellipse((cx - ir, cy - int(ir * 0.45), cx + ir, cy + int(ir * 0.45)), outline=white, width=lw)

    wx, wy = 198, 62
    d.ellipse((wx - 7, wy - 7, wx + 7, wy + 7), fill=col)
    for rad in (20, 38):
        d.arc((wx - rad, wy - rad, wx + rad, wy + rad), start=270, end=360, fill=col, width=11)

    for i in range(8):
        a = math.radians(i * 45 + 22.5)
        x = cx + (R + 20) * math.cos(a)
        y = cy + (R + 20) * math.sin(a)
        d.ellipse((x - 7, y - 7, x + 7, y + 7), fill=col)

    return img


def make_icons():
    from PIL import Image
    return {k: _draw_globe_icon(rgb).resize((64, 64), Image.LANCZOS)
            for k, rgb in COLORS.items()}


def setup_dpi_awareness():
    if not IS_WINDOWS:
        return
    import ctypes
    try:
        ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except Exception:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            pass


def setup_app_identity():
    if not IS_WINDOWS:
        return
    import ctypes
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_NAME)
    except Exception:
        log_event(APP_NAME, "Не удалось задать AppUserModelID", logging.WARNING)

    try:
        import winreg
        with winreg.CreateKey(
            winreg.HKEY_CURRENT_USER, rf"Software\Classes\AppUserModelId\{APP_NAME}"
        ) as k:
            winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ, APP_NAME)
    except Exception:
        log_event(APP_NAME, "Не удалось зарегистрировать имя уведомлений", logging.WARNING)


RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def autostart_command():
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    exe = str(pythonw) if pythonw.exists() else sys.executable
    return f'"{exe}" "{Path(__file__).resolve()}"'


def get_autostart_command():
    if not IS_WINDOWS:
        return None
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            return winreg.QueryValueEx(k, APP_NAME)[0]
    except OSError:
        return None


def is_autostart_enabled():
    return get_autostart_command() is not None


def set_autostart(enabled):
    if not IS_WINDOWS:
        return
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if enabled:
            winreg.SetValueEx(k, APP_NAME, 0, winreg.REG_SZ, autostart_command())
            log_event("Автозапуск", f"Автозапуск включён: {autostart_command()}")
        else:
            try:
                winreg.DeleteValue(k, APP_NAME)
                log_event("Автозапуск", "Автозапуск выключен")
            except FileNotFoundError:
                pass


def toggle_autostart():
    new_state = not is_autostart_enabled()
    set_autostart(new_state)
    return new_state


def sync_autostart():
    if not IS_WINDOWS:
        return
    current = get_autostart_command()
    if current is not None and current != autostart_command():
        set_autostart(True)
        log_event("Автозапуск", f"Путь автозапуска обновлён: {autostart_command()}")


def ask_autostart_first_run():
    import ctypes
    answer = ctypes.windll.user32.MessageBoxW(
        None,
        "Добавить NetTray в автозапуск Windows?\n"
        "Приложение будет стартовать вместе с ОС и показывать статус интернета.\n"
        "Изменить это можно в любой момент в меню значка.",
        APP_NAME,
        0x24,
    )
    if answer == 6:
        set_autostart(True)


def open_file(path):
    try:
        if IS_WINDOWS:
            os.startfile(str(path))  # noqa: S606
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except Exception as e:
        log_event(APP_NAME, f"Не удалось открыть {path}: {e}", logging.ERROR)


def build_menu(mon):
    from pystray import Menu, MenuItem

    def status_text(item):
        return f"Состояние: {mon.snapshot()[1]}"

    def check_text(i):
        return lambda item: mon.check_menu_text(i)

    def cfg_checked(key):
        return lambda item: bool(mon.cfg.get(key))

    def toggle_cfg(key, label):
        def action(icon, item):
            with mon._lock:
                mon.cfg[key] = not bool(mon.cfg.get(key))
                mon.save_current_config()
                log_event("Меню", f"{label}: {'включено' if mon.cfg[key] else 'выключено'}")
            icon.update_menu()
        return action

    def autostart_action(icon, item):
        new = toggle_autostart()
        log_event("Меню", f"Автозапуск: {'включён' if new else 'выключен'}")
        icon.update_menu()

    def open_cfg(icon, item):
        log_event("Меню", f"Открыта конфигурация: {CONFIG_PATH}")
        open_file(CONFIG_PATH)

    def open_log(icon, item):
        log_event("Меню", f"Открыт лог: {LOG_PATH}")
        open_file(LOG_PATH)

    def reload_cfg(icon, item):
        log_event("Меню", "Запрошена перезагрузка конфигурации")
        mon.reload_config()
        icon.update_menu()

    def quit_app(icon, item):
        log_event("Меню", "Выход из приложения")
        mon.stop()
        icon.stop()

    items = [
        MenuItem(status_text, None, enabled=False),
        Menu.SEPARATOR,
    ]
    for i in range(len(mon.states)):
        items.append(MenuItem(check_text(i), None, enabled=False))
    items += [
        Menu.SEPARATOR,
        MenuItem("Автозапуск вместе с Windows", autostart_action,
                 checked=lambda item: is_autostart_enabled() if IS_WINDOWS else False,
                 enabled=IS_WINDOWS),
        Menu.SEPARATOR,
        MenuItem("Звук при смене статуса", toggle_cfg("sound_enabled", "Звук при смене статуса"),
                 checked=cfg_checked("sound_enabled")),
        MenuItem("Визуальные уведомления", toggle_cfg("notify_enabled", "Визуальные уведомления"),
                 checked=cfg_checked("notify_enabled")),
        MenuItem("Оповещать о восстановлении",
                 toggle_cfg("alert_on_recovery", "Оповещение о восстановлении"),
                 checked=cfg_checked("alert_on_recovery")),
        MenuItem("Писать все результаты проверок",
                 toggle_cfg("log_all_checks", "Полный лог проверок"),
                 checked=cfg_checked("log_all_checks")),
        Menu.SEPARATOR,
        MenuItem("Открыть конфигурацию…", open_cfg),
        MenuItem("Перезагрузить конфигурацию", reload_cfg),
        MenuItem("Открыть лог…", open_log),
        Menu.SEPARATOR,
        MenuItem("Выход", quit_app),
    ]
    return Menu(*items)


def ensure_single_instance():
    if not IS_WINDOWS:
        return None
    import ctypes
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.CreateMutexW(None, False, MUTEX_NAME)
    if kernel32.GetLastError() == 183:
        ctypes.windll.user32.MessageBoxW(
            None, "NetTray уже запущен — значок находится в системном трее.", APP_NAME, 0x40)
        sys.exit(0)
    return handle


def run_tray(cfg):
    import pystray

    mon = Monitor(cfg)
    mon.icons = make_icons()
    mon.menu_factory = lambda: build_menu(mon)

    icon = pystray.Icon(APP_NAME, mon.icons["gray"], f"{APP_NAME}: запуск…", mon.menu_factory())
    mon.icon = icon
    mon.start()
    log_event(APP_NAME, f"Запуск v{APP_VERSION}. Конфиг: {CONFIG_PATH}")

    try:
        icon.run()
    finally:
        mon.stop()
        log_event(APP_NAME, "Остановлен")


def setup_logging(cfg, console):
    log.setLevel(logging.INFO)
    log.handlers.clear()
    fmt = logging.Formatter("[%(asctime)s] - [%(actor)s] - [%(message)s]", "%Y-%m-%d %H:%M:%S")

    if cfg.get("log_enabled", True):
        try:
            fh = RotatingFileHandler(LOG_PATH, maxBytes=2 * 1024 * 1024, backupCount=5,
                                     encoding="utf-8")
            fh.setFormatter(fmt)
            fh.addFilter(ActorFilter())
            log.addHandler(fh)
        except Exception:
            pass

    if console and sys.stderr is not None:
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        sh.addFilter(ActorFilter())
        log.addHandler(sh)


def main():
    parser = argparse.ArgumentParser(description=f"{APP_NAME} — индикатор интернета в трее")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {APP_VERSION}")
    parser.parse_args()

    setup_dpi_awareness()
    setup_app_identity()

    first_run = not CONFIG_PATH.exists()
    try:
        cfg = load_config()
    except Exception as e:
        print(f"Ошибка чтения конфига {CONFIG_PATH}: {e}", file=sys.stderr)
        cfg = _merge_defaults({"checks": []})

    setup_logging(cfg, console=False)

    _mutex = ensure_single_instance()  # noqa: F841 — держать до конца процесса

    if IS_WINDOWS:
        try:
            if first_run and not is_autostart_enabled():
                ask_autostart_first_run()
            sync_autostart()
        except Exception:
            log.exception("Не удалось настроить автозапуск", extra={"actor": APP_NAME})

    try:
        run_tray(cfg)
    except ImportError as e:
        msg = (f"Не хватает зависимостей: {e}.\n"
               f"Запусти: pip install pystray Pillow")
        if IS_WINDOWS:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, msg, APP_NAME, 0x10)
        else:
            print(msg, file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
