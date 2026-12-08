"""Режими роботи AES та реєстр режимів (розширюваність, завдання 2).

Кожен режим — клас-нащадок ModeSpec. Новий режим додається декоратором
@register_mode без змін у застосунку, контейнері чи журналі.

    gcm      AES-GCM            AEAD, потоковий, тег 12..16 Б
    cbc      AES-CBC + HMAC     encrypt-then-MAC, паддинг PKCS#7 / ANSI X9.23 / ISO 7816-4
    ctr      AES-CTR + HMAC     encrypt-then-MAC, без паддингу
    gcm-siv  AES-GCM-SIV        AEAD, стійкий до повтору nonce, однопрохідний (RFC 8452)
"""
from __future__ import annotations

import hashlib
import hmac
from typing import BinaryIO, Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes as cmodes

from .errors import FormatError, IntegrityError, ParamError

_REGISTRY: dict[str, "ModeSpec"] = {}


def register_mode(cls):
    inst = cls()
    _REGISTRY[inst.name] = inst
    return cls


def get_mode(name: str) -> "ModeSpec":
    try:
        return _REGISTRY[name.lower()]
    except KeyError:
        raise ParamError(f"невідомий режим '{name}'. Доступні: {', '.join(_REGISTRY)}") from None


def available_modes() -> list["ModeSpec"]:
    return list(_REGISTRY.values())


def _iter_chunks(f: BinaryIO, total: int, chunk: int):
    left = total
    while left > 0:
        b = f.read(min(chunk, left))
        if not b:
            raise FormatError("файл обрізано: шифртекст коротший за очікуваний")
        left -= len(b)
        yield b


# ---------------------------------------------------------------------------
# Паддинги для CBC (реалізовано вручну для трьох стандартів)
# ---------------------------------------------------------------------------
def make_padding(scheme: str, data_len: int) -> bytes:
    n = 16 - (data_len % 16)                 # завжди 1..16 байт
    if scheme == "pkcs7":
        return bytes([n]) * n
    if scheme == "ansix923":
        return b"\x00" * (n - 1) + bytes([n])
    if scheme == "iso7816":
        return b"\x80" + b"\x00" * (n - 1)
    raise ParamError(f"невідомий паддинг {scheme}")


def strip_padding(scheme: str, last_block: bytes) -> int:
    """Повертає кількість байтів паддингу; викликається ЛИШЕ після перевірки HMAC."""
    if len(last_block) != 16:
        raise FormatError("некоректний останній блок")
    if scheme in ("pkcs7", "ansix923"):
        n = last_block[-1]
        if not 1 <= n <= 16:
            raise FormatError("некоректний паддинг")
        body = last_block[-n:-1]
        ok = all(b == n for b in body) if scheme == "pkcs7" else all(b == 0 for b in body)
        if not ok:
            raise FormatError("некоректний паддинг")
        return n
    if scheme == "iso7816":
        i = last_block.rstrip(b"\x00")
        if not i or i[-1] != 0x80:
            raise FormatError("некоректний паддинг")
        return 16 - len(i) + 1
    raise ParamError(f"невідомий паддинг {scheme}")


# ---------------------------------------------------------------------------
class ModeSpec:
    name = "?"
    title = ""
    aead = False
    uses_hmac = False
    needs_padding = False
    streaming = True
    iv_lens: tuple[int, ...] = (16,)
    default_iv_len = 16
    key_bits: tuple[int, ...] = (128, 192, 256)

    def tag_range(self, mac_alg: str) -> tuple[int, int]:
        if self.uses_hmac:
            return 16, (32 if mac_alg == "sha256" else 64)
        return 16, 16

    def ct_len(self, orig_size: int) -> int:
        return orig_size

    def encrypt(self, fin, fout, keys, iv, p, aad, progress=None) -> bytes:
        raise NotImplementedError

    def decrypt(self, fin, ct_len, fout, keys, iv, p, aad, tag, hdr, progress=None) -> None:
        raise NotImplementedError


# ---------------------------------------------------------------------------
@register_mode
class GCM(ModeSpec):
    name = "gcm"
    title = "AES-GCM (AEAD)"
    aead = True
    iv_lens = (12, 16)
    default_iv_len = 12

    def tag_range(self, mac_alg):
        return 12, 16

    def encrypt(self, fin, fout, keys, iv, p, aad, progress=None):
        enc = Cipher(algorithms.AES(keys.enc_key), cmodes.GCM(iv)).encryptor()
        enc.authenticate_additional_data(aad)
        while True:
            chunk = fin.read(p.chunk_size)
            if not chunk:
                break
            fout.write(enc.update(chunk))
            if progress:
                progress(len(chunk))
        fout.write(enc.finalize())
        return enc.tag[: p.effective_tag_len()]

    def decrypt(self, fin, ct_len, fout, keys, iv, p, aad, tag, hdr, progress=None):
        dec = Cipher(algorithms.AES(keys.enc_key),
                     cmodes.GCM(iv, tag, min_tag_length=len(tag))).decryptor()
        dec.authenticate_additional_data(aad)
        for chunk in _iter_chunks(fin, ct_len, p.chunk_size):
            fout.write(dec.update(chunk))  # пишеться у тимчасовий файл
            if progress:
                progress(len(chunk))
        try:
            fout.write(dec.finalize())
        except InvalidTag:
            raise IntegrityError("тег автентифікації GCM не збігся — дані або заголовок змінено") from None


# ---------------------------------------------------------------------------
class _HmacMode(ModeSpec):
    uses_hmac = True

    def _mac(self, keys, p):
        return hmac.new(keys.mac_key, digestmod=getattr(hashlib, p.mac_alg))

    def _cipher(self, keys, iv) -> Cipher:
        raise NotImplementedError

    def _final_pad(self, p, total) -> bytes:
        return b""

    def encrypt(self, fin, fout, keys, iv, p, aad, progress=None):
        enc = self._cipher(keys, iv).encryptor()
        mac = self._mac(keys, p)
        mac.update(aad)                           # заголовок (разом з IV) під HMAC
        total = 0
        while True:
            chunk = fin.read(p.chunk_size)
            if not chunk:
                break
            total += len(chunk)
            ct = enc.update(chunk)
            fout.write(ct)
            mac.update(ct)
            if progress:
                progress(len(chunk))
        ct = enc.update(self._final_pad(p, total)) + enc.finalize()
        fout.write(ct)
        mac.update(ct)
        return mac.digest()[: p.effective_tag_len()]

    def decrypt(self, fin, ct_len, fout, keys, iv, p, aad, tag, hdr, progress=None):
        # Прохід 1: перевірка HMAC ДО розшифрування (encrypt-then-MAC, захист від padding oracle)
        start = fin.tell()
        mac = self._mac(keys, p)
        mac.update(aad)
        for chunk in _iter_chunks(fin, ct_len, p.chunk_size):
            mac.update(chunk)
        if not hmac.compare_digest(mac.digest()[: len(tag)], tag):
            raise IntegrityError(f"HMAC-{p.mac_alg.upper()} не збігся — дані або заголовок змінено")
        # Прохід 2: розшифрування
        fin.seek(start)
        dec = self._cipher(keys, iv).decryptor()
        self._decrypt_body(fin, ct_len, fout, dec, p, progress)

    def _decrypt_body(self, fin, ct_len, fout, dec, p, progress):
        for chunk in _iter_chunks(fin, ct_len, p.chunk_size):
            fout.write(dec.update(chunk))
            if progress:
                progress(len(chunk))
        fout.write(dec.finalize())


@register_mode
class CBC_HMAC(_HmacMode):
    name = "cbc"
    title = "AES-CBC + HMAC (encrypt-then-MAC)"
    needs_padding = True

    def ct_len(self, orig_size):
        return (orig_size // 16 + 1) * 16

    def _cipher(self, keys, iv):
        return Cipher(algorithms.AES(keys.enc_key), cmodes.CBC(iv))

    def _final_pad(self, p, total):
        return make_padding(p.padding, total)

    def _decrypt_body(self, fin, ct_len, fout, dec, p, progress):
        if ct_len % 16 or ct_len == 0:
            raise FormatError("довжина шифртексту CBC не кратна 16")
        held = b""                                   # останній блок тримаємо для зняття паддингу
        for chunk in _iter_chunks(fin, ct_len, p.chunk_size):
            pt = held + dec.update(chunk)
            fout.write(pt[:-16])
            held = pt[-16:]
            if progress:
                progress(len(chunk))
        held += dec.finalize()
        n = strip_padding(p.padding, held)
        fout.write(held[: 16 - n])


@register_mode
class CTR_HMAC(_HmacMode):
    name = "ctr"
    title = "AES-CTR + HMAC (encrypt-then-MAC)"

    def _cipher(self, keys, iv):
        return Cipher(algorithms.AES(keys.enc_key), cmodes.CTR(iv))


# ---------------------------------------------------------------------------
@register_mode
class GCM_SIV(ModeSpec):
    name = "gcm-siv"
    title = "AES-GCM-SIV (AEAD, стійкий до повтору nonce)"
    aead = True
    streaming = False
    iv_lens = (12,)
    default_iv_len = 12
    key_bits = (128, 256)

    def _aead(self, keys):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
        return AESGCMSIV(keys.enc_key)

    def encrypt(self, fin, fout, keys, iv, p, aad, progress=None):
        data = fin.read()
        out = self._aead(keys).encrypt(iv, data, aad)
        fout.write(out[:-16])
        if progress:
            progress(len(data))
        return out[-16:]

    def decrypt(self, fin, ct_len, fout, keys, iv, p, aad, tag, hdr, progress=None):
        ct = fin.read(ct_len)
        if len(ct) != ct_len:
            raise FormatError("файл обрізано")
        try:
            pt = self._aead(keys).decrypt(iv, ct + tag, aad)
        except InvalidTag:
            raise IntegrityError("тег автентифікації GCM-SIV не збігся — дані або заголовок змінено") from None
        fout.write(pt)
        if progress:
            progress(len(ct))
