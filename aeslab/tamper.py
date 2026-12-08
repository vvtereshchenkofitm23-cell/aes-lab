"""Імітація підміни зашифрованого файлу (завдання 6). Оригінал не змінюється — створюється копія."""
from __future__ import annotations

import base64
import os

from .container import pack_header, read_header

REGIONS = {
    "ct": "інвертувати 1 байт у середині шифртексту",
    "ct-first": "інвертувати 1 біт у першому байті шифртексту (bit-flipping)",
    "tag": "інвертувати останній байт тегу / HMAC",
    "iv": "замінити IV/nonce у заголовку на інший",
    "header": "змінити orig_size у заголовку",
    "mode": "підмінити режим у заголовку (cbc<->ctr, gcm->gcm-siv)",
    "trunc": "обрізати останні 5 байтів",
    "append": "дописати 16 байтів у кінець",
    "swap": "переставити два перші 16-байтові блоки шифртексту",
}


def _layout(data: bytes):
    import io
    h, hb = read_header(io.BytesIO(data))
    return h, len(hb), h["tag_len"]


def tamper_bytes(data: bytes, region: str) -> tuple[bytes, str]:
    h, hlen, tl = _layout(data)
    d = bytearray(data)
    body_start, body_end = hlen, len(d) - tl
    if region == "ct":
        i = (body_start + body_end) // 2
        d[i] ^= 0xFF
        return bytes(d), f"байт {i} (шифртекст) ^ 0xFF"
    if region == "ct-first":
        d[body_start] ^= 0x01
        return bytes(d), f"біт 0 байта {body_start} (перший байт шифртексту)"
    if region == "tag":
        d[-1] ^= 0xFF
        return bytes(d), f"байт {len(d) - 1} (тег) ^ 0xFF"
    if region == "swap":
        a, b = body_start, body_start + 16
        if body_end - body_start < 32:
            raise ValueError("шифртекст коротший за 2 блоки")
        d[a:a + 16], d[b:b + 16] = d[b:b + 16], d[a:a + 16]
        return bytes(d), "переставлено блоки 0 і 1"
    if region == "trunc":
        return bytes(d[:-5]), "видалено 5 останніх байтів"
    if region == "append":
        return bytes(d) + os.urandom(16), "дописано 16 випадкових байтів"
    # зміни заголовка з коректною повторною упаковкою (атака на метадані)
    body = bytes(d[hlen:])
    nh = dict(h)
    if region == "iv":
        iv = bytearray(base64.b64decode(h["iv"]))
        iv[0] ^= 0x01
        nh["iv"] = base64.b64encode(bytes(iv)).decode()
        what = "IV/nonce: інвертовано 1 біт"
    elif region == "header":
        nh["orig_size"] = h["orig_size"] + 1
        what = f"orig_size {h['orig_size']} -> {nh['orig_size']}"
    elif region == "mode":
        swap = {"cbc": "ctr", "ctr": "cbc", "gcm": "gcm-siv", "gcm-siv": "gcm"}
        nh["mode"] = swap[h["mode"]]
        if nh["mode"] == "ctr":
            nh["padding"] = None
        if nh["mode"] == "cbc":
            nh["padding"] = "pkcs7"
        what = f"mode {h['mode']} -> {nh['mode']}"
    else:
        raise ValueError(f"невідома область '{region}'. Доступні: {', '.join(REGIONS)}")
    return pack_header(nh) + body, what


def tamper_file(path: str, region: str, out: str | None = None) -> tuple[str, str]:
    with open(path, "rb") as f:
        data = f.read()
    new, what = tamper_bytes(data, region)
    out = out or f"{path}.tampered-{region}"
    with open(out, "wb") as f:
        f.write(new)
    return out, what
