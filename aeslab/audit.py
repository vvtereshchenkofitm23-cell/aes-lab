"""Журналювання подій та аналіз журналу (завдання 5).

Формат — JSON Lines (один запис = один рядок). Кожен запис містить
порядковий номер seq і геш попереднього запису prev; поле h = SHA-256(prev || запис).
Отже журнал утворює ланцюжок: видалення, вставку чи редагування рядка можна виявити
командою `logs verify`.

Секрети (паролі, ключі, IV/nonce, salt) у журнал не потрапляють: поля з такими
іменами примусово маскуються.
"""
from __future__ import annotations

import hashlib
import json
import os
from collections import Counter, defaultdict
from datetime import datetime, timezone

from . import config as C

GENESIS = "0" * 64
_SENSITIVE = {"password", "key", "master", "enc_key", "mac_key", "iv", "nonce", "salt", "file_salt"}


def _canon(rec: dict) -> bytes:
    return json.dumps(rec, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


class AuditLog:
    def __init__(self, path: str = C.LOG_PATH):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.seq, self.prev = 0, GENESIS
        if os.path.exists(path):
            last = None
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        last = line
            if last:
                try:
                    r = json.loads(last)
                    self.seq, self.prev = r.get("seq", 0), r.get("h", GENESIS)
                except json.JSONDecodeError:
                    pass

    def write(self, level: str, op: str, event: str, **fields) -> dict:
        for k in list(fields):
            if k.lower() in _SENSITIVE:
                fields[k] = "***"
        self.seq += 1
        rec = {
            "seq": self.seq,
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "level": level,
            "op": op,
            "event": event,
            **{k: v for k, v in fields.items() if v is not None},
            "prev": self.prev,
        }
        rec["h"] = hashlib.sha256(self.prev.encode() + _canon(rec)).hexdigest()
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.prev = rec["h"]
        return rec

    # зручні обгортки
    def info(self, op, event, **kw):
        return self.write("INFO", op, event, **kw)

    def warning(self, op, event, **kw):
        return self.write("WARNING", op, event, **kw)

    def error(self, op, event, **kw):
        return self.write("ERROR", op, event, **kw)


# ---------------------------------------------------------------------------
# Аналіз журналу
# ---------------------------------------------------------------------------
def read_records(path: str = C.LOG_PATH) -> list[dict]:
    out = []
    if not os.path.exists(path):
        return out
    with open(path, "r", encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                out.append({"seq": None, "_bad_line": i})
    return out


def verify_chain(path: str = C.LOG_PATH) -> tuple[bool, str]:
    prev, n = GENESIS, 0
    for rec in read_records(path):
        n += 1
        if "_bad_line" in rec:
            return False, f"рядок {rec['_bad_line']} не є JSON"
        h = rec.get("h")
        body = {k: v for k, v in rec.items() if k != "h"}
        if body.get("prev") != prev:
            return False, f"розрив ланцюжка перед записом seq={rec.get('seq')} (видалено/вставлено запис)"
        if hashlib.sha256(prev.encode() + _canon(body)).hexdigest() != h:
            return False, f"запис seq={rec.get('seq')} змінено після запису"
        if rec.get("seq") != n:
            return False, f"порушено нумерацію на записі seq={rec.get('seq')}"
        prev = h
    return True, f"ланцюжок цілий, записів: {n}"


SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def analyze(path: str = C.LOG_PATH) -> dict:
    recs = [r for r in read_records(path) if "_bad_line" not in r]
    by_op = Counter((r.get("op"), r.get("event")) for r in recs)
    errors = Counter(r.get("error") for r in recs if r.get("event") == "error")
    modes = Counter(r.get("mode") for r in recs if r.get("op") == "encrypt" and r.get("event") == "ok")
    incidents = []

    ok, msg = verify_chain(path)
    if not ok:
        incidents.append(("CRITICAL", "журнал змінено", msg))

    integ = [r for r in recs if r.get("error") == "IntegrityError"]
    for f, cnt in Counter(r.get("file") for r in integ).items():
        incidents.append(("HIGH", "порушення цілісності",
                          f"{f}: тег/HMAC не збігся (×{cnt}) — файл змінено або пошкоджено"))

    for r in recs:
        if r.get("error") == "KeyReuseError":
            incidents.append(("HIGH", "повторне використання ключа", f"key_id={r.get('key_id')}"))
        if r.get("error") == "KeystoreError" and "змінено" in str(r.get("detail", "")):
            incidents.append(("HIGH", "змінено сховище ключів", str(r.get("detail"))))

    # підбір пароля: >= N невдалих спроб для одного ключа у вікні
    bad = defaultdict(list)
    for r in recs:
        if r.get("error") == "BadPasswordError":
            bad[r.get("key_id")].append(datetime.fromisoformat(r["ts"]))
    for kid, ts in bad.items():
        ts.sort()
        for i in range(len(ts)):
            j = i + C.BRUTEFORCE_THRESHOLD - 1
            if j < len(ts) and (ts[j] - ts[i]).total_seconds() <= C.BRUTEFORCE_WINDOW_SEC:
                incidents.append(("MEDIUM", "можливий підбір пароля",
                                  f"key_id={kid}: невдалих спроб — {len(ts)} (поріг {C.BRUTEFORCE_THRESHOLD} "
                                  f"за {C.BRUTEFORCE_WINDOW_SEC // 60} хв)"))
                break

    fmt = [r for r in recs if r.get("error") == "FormatError"]
    if len(fmt) >= 2:
        incidents.append(("MEDIUM", "пошкоджені контейнери",
                          f"{len(fmt)} помилок формату (обрізані/доповнені файли, fuzzing)"))

    for r in recs:
        if r.get("error") == "KeyPolicyError":
            incidents.append(("LOW", "порушення політики ключа", str(r.get("detail", ""))[:90]))
        if r.get("op") == "decrypt" and r.get("key_state") in ("revoked",):
            incidents.append(("MEDIUM", "використання відкликаного ключа",
                              f"{r.get('file')} розшифровано ключем {r.get('key_id')} (revoked)"))

    for r in recs:
        if r.get("op") == "encrypt" and r.get("event") == "ok" and r.get("uses") and r.get("max_uses"):
            if r["uses"] >= 0.8 * r["max_uses"]:
                incidents.append(("INFO", "ключ близький до ліміту",
                                  f"key_id={r.get('key_id')}: {r['uses']}/{r['max_uses']} — заплануйте ротацію"))
                break

    incidents.sort(key=lambda x: SEVERITY_ORDER[x[0]])
    return {"total": len(recs), "by_op": by_op, "errors": errors, "modes": modes,
            "incidents": incidents, "chain": (ok, msg)}
