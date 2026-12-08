"""Формат контейнера та високорівневі операції над файлами.

    MAGIC "AEF\\x01" (4 Б) | HDRLEN (2 Б, big-endian) | HEADER (JSON) | CIPHERTEXT | TAG/HMAC

Весь префікс MAGIC|HDRLEN|HEADER подається як AAD (GCM/GCM-SIV) або в HMAC (CBC/CTR),
тому будь-яка зміна заголовка (режим, IV, salt, довжина, контекст) виявляється.
Розшифрований результат пишеться у тимчасовий файл і отримує справжнє ім'я
тільки після успішної перевірки тегу.
"""
from __future__ import annotations

import base64
import json
import os
import struct
import time
from dataclasses import dataclass
from datetime import datetime, timezone

from . import config as C
from .errors import FormatError, KeyPolicyError, ParamError
from .keys import KeyStore, UnlockedKey, derive_file_keys
from .modes import get_mode
from .params import CipherParams

HEADER_FIELDS = {"v", "mode", "key_id", "key_bits", "file_salt", "iv", "padding",
                 "tag_len", "mac", "context", "orig_size", "created"}


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s) -> bytes:
    try:
        return base64.b64decode(str(s).encode(), validate=True)
    except Exception:
        raise FormatError("некоректне base64-поле заголовка") from None


def pack_header(h: dict) -> bytes:
    blob = json.dumps(h, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(blob) > C.MAX_HEADER:
        raise ParamError("заголовок задовгий")
    return C.MAGIC + struct.pack(">H", len(blob)) + blob


def read_header(f) -> tuple[dict, bytes]:
    magic = f.read(4)
    if magic != C.MAGIC:
        raise FormatError("файл не є контейнером AES-Lab (невірний MAGIC)")
    raw_len = f.read(2)
    if len(raw_len) != 2:
        raise FormatError("файл обрізано (заголовок)")
    (n,) = struct.unpack(">H", raw_len)
    if n == 0 or n > C.MAX_HEADER:
        raise FormatError("некоректна довжина заголовка")
    blob = f.read(n)
    if len(blob) != n:
        raise FormatError("файл обрізано (заголовок)")
    try:
        h = json.loads(blob.decode("utf-8"))
    except Exception:
        raise FormatError("заголовок не є коректним JSON") from None
    if not isinstance(h, dict) or set(h) != HEADER_FIELDS:
        raise FormatError("заголовок має неочікувані поля")
    if h["v"] != C.FORMAT_VERSION:
        raise FormatError(f"непідтримувана версія формату {h['v']}")
    if not isinstance(h["orig_size"], int) or h["orig_size"] < 0:
        raise FormatError("некоректний orig_size")
    return h, magic + raw_len + blob


def params_from_header(h: dict, chunk_size: int = C.CHUNK_SIZE) -> CipherParams:
    try:
        p = CipherParams(mode=h["mode"], key_bits=h["key_bits"], iv_len=len(_unb64(h["iv"])),
                         padding=h["padding"] or "pkcs7", tag_len=h["tag_len"],
                         mac_alg=h["mac"] or "sha256", chunk_size=chunk_size, context=h["context"])
        return p.validate()
    except ParamError as e:
        raise FormatError(f"некоректні параметри в заголовку: {e}") from None


@dataclass
class OpResult:
    op: str
    mode: str
    key_id: str
    in_path: str
    out_path: str
    in_size: int
    out_size: int
    seconds: float
    cpu_seconds: float

    @property
    def mbps(self) -> float:
        mb = max(self.in_size, self.out_size) / 1048576
        return mb / self.seconds if self.seconds > 0 else 0.0

    @property
    def overhead(self) -> int:
        return abs(self.out_size - self.in_size)


def _atomic_output(out_path: str):
    tmp = out_path + ".part"
    return tmp, open(tmp, "wb")


def encrypt_file(in_path: str, out_path: str, uk: UnlockedKey, store: KeyStore,
                 p: CipherParams, progress=None) -> OpResult:
    p.validate()
    spec = p.spec()
    store.check_can_encrypt(uk)
    if p.key_bits > uk.record["key_bits"]:
        raise KeyPolicyError(f"ключ {uk.key_id} дозволяє не більше {uk.record['key_bits']} біт")
    size = os.path.getsize(in_path)
    file_salt = os.urandom(C.FILE_SALT_BYTES)
    iv = os.urandom(p.effective_iv_len())       # IV/nonce завжди випадковий, ручне задання неможливе
    store.register_use(uk, file_salt)          # перевірка повторного використання + лічильник
    keys = derive_file_keys(uk.master.bytes(), file_salt, uk.key_id, spec.name, p.key_bits)
    hdr = {
        "v": C.FORMAT_VERSION, "mode": spec.name, "key_id": uk.key_id, "key_bits": p.key_bits,
        "file_salt": _b64(file_salt), "iv": _b64(iv),
        "padding": p.padding if spec.needs_padding else None,
        "tag_len": p.effective_tag_len(), "mac": p.mac_alg if spec.uses_hmac else None,
        "context": p.context, "orig_size": size,
        "created": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }
    hbytes = pack_header(hdr)
    t0, c0 = time.perf_counter(), time.process_time()
    tmp, fo = _atomic_output(out_path)
    try:
        with open(in_path, "rb") as fi, fo:
            fo.write(hbytes)
            tag = spec.encrypt(fi, fo, keys, iv, p, hbytes, progress)
            fo.write(tag)
        os.replace(tmp, out_path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return OpResult("encrypt", spec.name, uk.key_id, in_path, out_path, size,
                    os.path.getsize(out_path), time.perf_counter() - t0, time.process_time() - c0)


def inspect_file(path: str) -> dict:
    with open(path, "rb") as f:
        h, hb = read_header(f)
    total = os.path.getsize(path)
    h = dict(h)
    h["_header_bytes"] = len(hb)
    h["_file_size"] = total
    return h


def decrypt_file(in_path: str, out_path: str, uk: UnlockedKey, store: KeyStore,
                 chunk_size: int = C.CHUNK_SIZE, progress=None, verify_only: bool = False) -> OpResult:
    total = os.path.getsize(in_path)
    t0, c0 = time.perf_counter(), time.process_time()
    with open(in_path, "rb") as fi:
        h, hbytes = read_header(fi)
        p = params_from_header(h, chunk_size)
        spec = p.spec()
        if h["key_id"] != uk.key_id:
            raise KeyPolicyError(f"файл зашифровано ключем {h['key_id']}, активний ключ {uk.key_id}")
        store.check_can_decrypt(uk.record)
        tag_len = h["tag_len"]
        ct_len = total - len(hbytes) - tag_len
        # Довжина шифртексту береться з фактичного розміру файлу; узгодженість з orig_size
        # перевіряється вже ПІСЛЯ перевірки тегу (orig_size теж автентифікований).
        if ct_len < 0:
            raise FormatError("файл обрізано: немає місця для тегу автентифікації")
        if spec.needs_padding and (ct_len == 0 or ct_len % 16):
            raise FormatError("довжина шифртексту CBC не кратна 16 (файл обрізано або доповнено)")
        fi.seek(len(hbytes) + ct_len)
        tag = fi.read(tag_len)
        fi.seek(len(hbytes))
        keys = derive_file_keys(uk.master.bytes(), _unb64(h["file_salt"]), h["key_id"], spec.name, h["key_bits"])
        iv = _unb64(h["iv"])
        if verify_only:
            import io

            class _Null(io.RawIOBase):
                def write(self, b):
                    return len(b)
            null = _Null()
            spec.decrypt(fi, ct_len, null, keys, iv, p, hbytes, tag, h, progress)
            out_size = h["orig_size"]
        else:
            tmp, fo = _atomic_output(out_path)
            try:
                with fo:
                    spec.decrypt(fi, ct_len, fo, keys, iv, p, hbytes, tag, h, progress)
                if os.path.getsize(tmp) != h["orig_size"]:
                    raise FormatError("розмір відкритого тексту не відповідає заголовку")
                os.replace(tmp, out_path)
            except BaseException:
                if os.path.exists(tmp):
                    os.unlink(tmp)
                raise
            out_size = os.path.getsize(out_path)
    return OpResult("verify" if verify_only else "decrypt", spec.name, uk.key_id, in_path, out_path,
                    total, out_size, time.perf_counter() - t0, time.process_time() - c0)
