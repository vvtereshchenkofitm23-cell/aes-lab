#!/usr/bin/env python3
"""Імітація підміни зашифрованих файлів і демонстрація відомих вразливостей (завдання 6).

Частина A: для кожного режиму створюється контейнер, після чого 10 різними способами
           змінюється шифртекст / тег / заголовок; перевіряється, що розшифрування
           відхиляє файл і НЕ створює вихідного файлу.
Частина B: на «сирих» режимах без автентифікації показано, чому потрібен MAC
           (bit-flipping CBC/CTR, padding-oracle-витік), чому небезпечний повтор nonce GCM,
           і що тег не захищає від відкату (rollback) до старої версії файлу.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile

from cryptography.hazmat.primitives import padding as cpad
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV

from aeslab.audit import AuditLog, analyze
import io

from aeslab.container import decrypt_file, encrypt_file, read_header
from aeslab.errors import AesLabError
from aeslab.keys import KeyStore
from aeslab.params import CipherParams
from aeslab.tamper import REGIONS, tamper_bytes

G, R, Y, B, D = ("\033[32m", "\033[31;1m", "\033[33m", "\033[1m", "\033[0m") if sys.stdout.isatty() else ("",) * 5
DEMO_PW = "Demo-Tamper-2026x"


def part_a(workdir: str, size: int) -> list[dict]:
    store = KeyStore(os.path.join(workdir, "keystore.json"))
    log = AuditLog(os.path.join(workdir, "audit.jsonl"))
    uk = store.create("tamper-demo", DEMO_PW, max_uses=1000)
    src = os.path.join(workdir, "contract.txt")
    with open(src, "w", encoding="utf-8") as f:
        line = "Договір №17/2026. Сума до сплати: 0100 грн. Отримувач: ФОП Іваненко.\n"
        f.write((line * (size // len(line.encode()) + 1))[:size])
    other = os.path.join(workdir, "other.txt")
    with open(other, "wb") as f:
        f.write(os.urandom(os.path.getsize(src)))

    results = []
    regions = list(REGIONS) + ["splice"]
    print(f"{B}Частина A. Підміна контейнерів ({len(regions)} сценаріїв × 4 режими, файл {size} Б){D}")
    print(f"  {'режим':<8}{'сценарій':<10}{'результат':<16}{'помилка':<16}вихідний файл")
    for mode in ("gcm", "cbc", "ctr", "gcm-siv"):
        p = CipherParams(mode=mode).validate()
        enc = os.path.join(workdir, f"contract.{mode}.aef")
        encrypt_file(src, enc, uk, store, p)
        enc2 = os.path.join(workdir, f"other.{mode}.aef")
        encrypt_file(other, enc2, uk, store, p)
        data = open(enc, "rb").read()
        for region in regions:
            if region == "splice":   # тіло іншого файлу, зашифрованого ТИМ САМИМ ключем
                d2 = open(enc2, "rb").read()
                hl = len(read_header(io.BytesIO(data))[1])
                hl2 = len(read_header(io.BytesIO(d2))[1])
                bad = data[:hl] + d2[hl2:]
                what = "тіло і тег з іншого файлу того ж ключа"
            else:
                bad, what = tamper_bytes(data, region)
            tp = os.path.join(workdir, f"bad.{mode}.{region}.aef")
            out = tp + ".out"
            open(tp, "wb").write(bad)
            try:
                decrypt_file(tp, out, uk, store)
                detected, errname = False, "—"
                log.error("decrypt", "ok", file=os.path.basename(tp), mode=mode, note="ПІДМІНУ НЕ ВИЯВЛЕНО")
            except AesLabError as e:
                detected, errname = True, type(e).__name__
                log.warning("decrypt", "error", file=os.path.basename(tp), mode=mode, error=errname,
                            tag_valid=False if errname == "IntegrityError" else None, detail=str(e))
            created = os.path.exists(out)
            results.append({"mode": mode, "region": region, "what": what, "detected": detected,
                            "error": errname, "output_created": created})
            res = f"{G}виявлено{D}" if detected else f"{R}НЕ виявлено{D}"
            print(f"  {mode:<8}{region:<10}{res:<{16 + len(G) + len(D)}}{errname:<16}{'створено!' if created else 'не створено'}")
    n = sum(r["detected"] for r in results)
    print(f"  {B}Разом: виявлено {n} з {len(results)}; вихідних файлів створено: "
          f"{sum(r['output_created'] for r in results)}{D}")
    a = analyze(log.path)
    print(f"  Аналіз журналу демо: {len(a['incidents'])} інцидентів, помилки: "
          + ", ".join(f"{k}={v}" for k, v in a["errors"].items() if k))
    return results


# ---------------------------------------------------------------------------
def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def part_b() -> list[dict]:
    print(f"\n{B}Частина B. Відомі вразливості режимів без автентифікації / при неправильному використанні{D}")
    key = os.urandom(32)
    msg = b"PAY:0100UAH;TO:Ivanenko;ID:4471"
    out = []

    # B1. bit-flipping у CBC без MAC: змінюємо IV, щоб "0100" стало "9100"
    iv = os.urandom(16)
    pad = cpad.PKCS7(128).padder()
    pt = pad.update(msg) + pad.finalize()
    ct = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor().update(pt)
    delta = bytearray(16)
    delta[4] = ord("0") ^ ord("9")
    iv2 = _xor(iv, delta)
    d = Cipher(algorithms.AES(key), modes.CBC(iv2)).decryptor()
    un = cpad.PKCS7(128).unpadder()
    forged = un.update(d.update(ct) + d.finalize()) + un.finalize()
    print(f"  B1 CBC без MAC, зміна 1 байта IV: {msg.decode()!r} -> {Y}{forged.decode()!r}{D}")
    out.append({"id": "B1", "attack": "bit-flipping CBC (IV)", "raw": forged.decode(), "ours": "IntegrityError (HMAC)"})

    # B2. CTR без MAC: XOR з різницею відкритих текстів
    nonce = os.urandom(16)
    ct = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor().update(msg)
    ct2 = bytearray(ct)
    ct2[4] ^= ord("0") ^ ord("9")
    forged = Cipher(algorithms.AES(key), modes.CTR(nonce)).decryptor().update(bytes(ct2))
    print(f"  B2 CTR без MAC, зміна 1 байта шифртексту: -> {Y}{forged.decode()!r}{D}")
    out.append({"id": "B2", "attack": "malleability CTR", "raw": forged.decode(), "ours": "IntegrityError (HMAC)"})

    # B3. Витік паддинг-оракула: різні помилки для «поганого паддингу» і «поганих даних»
    iv = os.urandom(16)
    ct = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor().update(pt)
    answers = {"padding": 0, "ok": 0}
    for g in range(256):
        iv_mod = bytearray(iv)
        iv_mod[15] ^= g
        d = Cipher(algorithms.AES(key), modes.CBC(bytes(iv_mod))).decryptor()
        raw = d.update(ct[:16]) + d.finalize()
        try:
            u = cpad.PKCS7(128).unpadder()
            u.update(raw) + u.finalize()
            answers["ok"] += 1
        except ValueError:
            answers["padding"] += 1
    print(f"  B3 CBC без MAC як оракул: з 256 модифікацій {answers['ok']} дали «коректний паддинг», "
          f"{answers['padding']} — «помилку паддингу» -> відповідь сервера розкриває інформацію про відкритий текст")
    out.append({"id": "B3", "attack": "padding oracle (витік)", "raw": f"{answers['ok']}/256 різних відповідей",
                "ours": "HMAC до зняття паддингу, одна помилка IntegrityError"})

    # B4. Повтор nonce у GCM: XOR шифртекстів = XOR відкритих текстів
    n = os.urandom(12)
    a = b"Salary: Petrenko 41000 UAH"
    b = b"Salary: Kovalenko 9000 UAH"
    gcm = AESGCM(key)
    ca, cb = gcm.encrypt(n, a, None)[:-16], gcm.encrypt(n, b, None)[:-16]
    rec = _xor(_xor(ca, cb), a)
    print(f"  B4 GCM з повтором nonce: знаючи 1-й текст, відновлено 2-й: {Y}{rec.decode()!r}{D}")
    out.append({"id": "B4", "attack": "повтор nonce GCM", "raw": rec.decode(),
                "ours": "унікальний ключ файлу (HKDF+file_salt), відбитки повторів"})

    # B5. GCM-SIV при тому самому nonce
    s = AESGCMSIV(key)
    s1, s2 = s.encrypt(n, a, None)[:-16], s.encrypt(n, b, None)[:-16]
    leak = _xor(_xor(s1, s2), a)
    same = s.encrypt(n, a, None) == s.encrypt(n, a, None)
    print(f"  B5 GCM-SIV з тим самим nonce: XOR-атака дає шум ({leak[:12]!r}...), "
          f"витікає лише факт рівності повідомлень (однакові тексти -> однакові шифртексти: {same})")
    out.append({"id": "B5", "attack": "повтор nonce GCM-SIV", "raw": "лише рівність повідомлень",
                "ours": "—"})
    return out


def part_c(workdir: str) -> dict:
    """Rollback: стара, але справжня версія файлу проходить перевірку тегу."""
    print(f"\n{B}Частина C. Обмеження: відкат до старої версії (rollback/replay){D}")
    store = KeyStore(os.path.join(workdir, "keystore_c.json"))
    uk = store.create("rollback", DEMO_PW)
    p = CipherParams(mode="gcm").validate()
    src = os.path.join(workdir, "limits.txt")
    open(src, "w").write("limit=1000\n")
    encrypt_file(src, os.path.join(workdir, "limits.v1.aef"), uk, store, p)
    open(src, "w").write("limit=50\n")
    encrypt_file(src, os.path.join(workdir, "limits.aef"), uk, store, p)
    shutil.copy(os.path.join(workdir, "limits.v1.aef"), os.path.join(workdir, "limits.aef"))  # атака
    decrypt_file(os.path.join(workdir, "limits.aef"), os.path.join(workdir, "limits.out"), uk, store)
    got = open(os.path.join(workdir, "limits.out")).read().strip()
    print(f"  Актуальна версія limit=50 замінена старою -> розшифровано без помилок: {Y}{got}{D} "
          f"(тег справжній; потрібен лічильник версій/підпис)")
    return {"attack": "rollback", "result": got}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--size", type=int, default=4096, help="розмір тестового файлу, Б")
    ap.add_argument("--json", default="outputs/tamper_results.json")
    args = ap.parse_args()
    work = tempfile.mkdtemp(prefix="tamper_")
    try:
        a = part_a(work, args.size)
        b = part_b()
        c = part_c(work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    os.makedirs(os.path.dirname(args.json) or ".", exist_ok=True)
    with open(args.json, "w", encoding="utf-8") as f:
        json.dump({"part_a": a, "part_b": b, "part_c": c}, f, ensure_ascii=False, indent=2)
    print(f"\nРезультати -> {args.json}")


if __name__ == "__main__":
    main()
