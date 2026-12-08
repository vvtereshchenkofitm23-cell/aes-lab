"""Окремий інтерфейс налаштування параметрів шифрування (завдання 2)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, fields
from typing import Optional

from . import config as C
from .errors import ParamError

PADDINGS = ("pkcs7", "ansix923", "iso7816")
MAC_ALGS = ("sha256", "sha512")


@dataclass
class CipherParams:
    mode: str = "gcm"               # gcm | cbc | ctr | gcm-siv | (зареєстровані розширення)
    key_bits: int = 256             # 128 | 192 | 256
    block_bits: int = C.AES_BLOCK_BITS
    iv_len: Optional[int] = None    # None -> рекомендоване для режиму
    padding: str = "pkcs7"          # лише для CBC
    tag_len: Optional[int] = None   # GCM: 12..16 Б; HMAC: 16..довжина дайджесту
    mac_alg: str = "sha256"         # для режимів «шифр + HMAC»
    chunk_size: int = C.CHUNK_SIZE
    context: Optional[str] = None   # додаткові автентифіковані дані (AAD)

    # ------------------------------------------------------------------
    def spec(self):
        from .modes import get_mode
        return get_mode(self.mode)

    def effective_iv_len(self) -> int:
        return self.iv_len if self.iv_len is not None else self.spec().default_iv_len

    def effective_tag_len(self) -> int:
        if self.tag_len is not None:
            return self.tag_len
        sp = self.spec()
        if sp.uses_hmac:
            return 32 if self.mac_alg == "sha256" else 64
        return 16

    def validate(self) -> "CipherParams":
        sp = self.spec()  # кидає ParamError для невідомого режиму
        if self.block_bits != 128:
            raise ParamError("AES має фіксований блок 128 біт (FIPS-197)")
        if self.key_bits not in C.ALLOWED_KEY_BITS:
            raise ParamError(f"довжина ключа: {C.ALLOWED_KEY_BITS}")
        if self.key_bits not in sp.key_bits:
            raise ParamError(f"режим {sp.name} підтримує ключі {sp.key_bits} біт")
        if self.effective_iv_len() not in sp.iv_lens:
            raise ParamError(f"для {sp.name} довжина IV/nonce: {sp.iv_lens} Б")
        if self.padding not in PADDINGS:
            raise ParamError(f"паддинг: {PADDINGS}")
        if self.mac_alg not in MAC_ALGS:
            raise ParamError(f"MAC: {MAC_ALGS}")
        tl = self.effective_tag_len()
        lo, hi = sp.tag_range(self.mac_alg)
        if not lo <= tl <= hi:
            raise ParamError(f"довжина тегу для {sp.name}: {lo}..{hi} Б")
        if not 4096 <= self.chunk_size <= 64 * 1024 * 1024 or self.chunk_size % 16:
            raise ParamError("chunk_size: 4 КіБ..64 МіБ, кратний 16")
        if self.context is not None and len(self.context) > 256:
            raise ParamError("context (AAD) не довше 256 символів")
        return self

    # ------------------------------------------------------------------
    def set(self, name: str, value: str) -> "CipherParams":
        """Зміна одного параметра з рядка (для консолі). Валідація — атомарна."""
        names = {f.name for f in fields(self)}
        if name not in names:
            raise ParamError(f"невідомий параметр '{name}'. Доступні: {', '.join(sorted(names))}")
        new = CipherParams(**asdict(self))
        if name in ("key_bits", "block_bits", "chunk_size"):
            v = int(value)
        elif name in ("iv_len", "tag_len"):
            v = None if value.lower() in ("auto", "none") else int(value)
        elif name == "context":
            v = None if value.lower() in ("none", "-") else value
        else:
            v = value.lower()
        setattr(new, name, v)
        if name == "mode":           # при зміні режиму скидаємо залежні значення
            new.iv_len = None
            new.tag_len = None
            if new.key_bits not in new.spec().key_bits:
                new.key_bits = 256
        new.validate()
        for f in fields(self):
            setattr(self, f.name, getattr(new, f.name))
        return self

    def describe(self) -> list[tuple[str, str, str]]:
        sp = self.spec()
        return [
            ("mode", sp.name, sp.title),
            ("key_bits", str(self.key_bits), "довжина ключа файлу (HKDF)"),
            ("block_bits", str(self.block_bits), "фіксовано для AES"),
            ("iv_len", f"{self.effective_iv_len()}" + ("" if self.iv_len else " (auto)"),
             f"допустимо {sp.iv_lens} Б, завжди випадковий"),
            ("padding", self.padding if sp.needs_padding else "—",
             "pkcs7 | ansix923 | iso7816" if sp.needs_padding else "не потрібен для режиму"),
            ("tag_len", f"{self.effective_tag_len()}" + ("" if self.tag_len else " (auto)"),
             ("HMAC-" + self.mac_alg.upper()) if sp.uses_hmac else "тег AEAD"),
            ("mac_alg", self.mac_alg if sp.uses_hmac else "—", "для режимів шифр+HMAC"),
            ("chunk_size", f"{self.chunk_size // 1024} КіБ",
             "потокова обробка" if sp.streaming else "режим однопрохідний (весь файл у пам'яті)"),
            ("context", self.context or "—", "AAD, автентифікується, не шифрується"),
        ]
