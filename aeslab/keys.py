"""Генерування, зберігання та життєвий цикл ключів (завдання 1).

Схема:
    пароль --PBKDF2-HMAC-SHA256(salt 16 Б, 600 000 ітер.)--> майстер-ключ (32 Б, лише в пам'яті)
    майстер-ключ --HKDF-SHA256(file_salt 16 Б, info)--> ключ шифрування файлу (128/192/256 біт)
                                                      + ключ HMAC (256 біт)

Тобто кожен файл шифрується власним унікальним ключем, а повторне використання
пари (ключ, file_salt) блокується журналом відбитків у сховищі.
На диску (keystore.json) зберігаються лише метадані; кожен запис захищено HMAC,
тому ручна зміна полів (наприклад, max_uses чи status) виявляється при розблокуванні.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from . import config as C
from .errors import (BadPasswordError, KeyPolicyError, KeyReuseError,
                     KeystoreError, ParamError, WeakPasswordError)

KEYSTORE_FORMAT = "aeslab-keystore/1"


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"), validate=True)


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _iso(dt: datetime) -> str:
    return dt.isoformat()


# ---------------------------------------------------------------------------
# Політика паролів і примітиви KDF
# ---------------------------------------------------------------------------
_COMMON = {"password123", "qwerty123456", "123456789012", "admin1234567"}


def check_password_policy(password: str) -> None:
    if len(password) < C.PASSWORD_MIN_LEN:
        raise WeakPasswordError(f"пароль коротший за {C.PASSWORD_MIN_LEN} символів")
    if not re.search(r"[A-Za-zА-Яа-яІіЇїЄєҐґ]", password) or not re.search(r"\d", password):
        raise WeakPasswordError("пароль має містити літери та цифри")
    if password.lower() in _COMMON:
        raise WeakPasswordError("пароль входить до списку поширених")


def pbkdf2(password: str, salt: bytes, iterations: int, length: int = C.MASTER_KEY_BYTES) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=length, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def hkdf(master: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(master)


class SecretKey:
    """Обгортка для ключового матеріалу в пам'яті з можливістю затирання."""

    def __init__(self, data: bytes):
        self._buf = bytearray(data)

    def bytes(self) -> bytes:
        if not self._buf:
            raise KeyPolicyError("ключ заблоковано (видалено з пам'яті)")
        return bytes(self._buf)

    def wipe(self) -> None:
        for i in range(len(self._buf)):
            self._buf[i] = 0
        self._buf = bytearray()

    @property
    def alive(self) -> bool:
        return bool(self._buf)

    def __repr__(self) -> str:  # ключ ніколи не друкується
        return "<SecretKey ***>"


@dataclass
class FileKeys:
    enc_key: bytes
    mac_key: bytes


def derive_file_keys(master: bytes, file_salt: bytes, key_id: str, mode: str, key_bits: int) -> FileKeys:
    """HKDF: унікальний ключ шифрування та ключ HMAC для конкретного файлу."""
    if key_bits not in C.ALLOWED_KEY_BITS:
        raise ParamError(f"недопустима довжина ключа {key_bits}")
    enc_len = key_bits // 8
    info = b"AES-Lab/v1|" + mode.encode() + b"|" + key_id.encode() + b"|" + str(key_bits).encode()
    okm = hkdf(master, file_salt, info, enc_len + 32)
    return FileKeys(okm[:enc_len], okm[enc_len:])


# ---------------------------------------------------------------------------
# Сховище ключів
# ---------------------------------------------------------------------------
@dataclass
class UnlockedKey:
    record: dict
    master: SecretKey
    unlocked_at: datetime = field(default_factory=_now)

    @property
    def key_id(self) -> str:
        return self.record["key_id"]


class KeyStore:
    MAC_FIELDS_EXCLUDE = ("mac",)

    def __init__(self, path: str = C.KEYSTORE_PATH):
        self.path = path
        self.db = {"format": KEYSTORE_FORMAT, "keys": {}}
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    self.db = json.load(f)
            except (OSError, json.JSONDecodeError) as e:
                raise KeystoreError(f"сховище ключів пошкоджене: {e.__class__.__name__}") from None
            if self.db.get("format") != KEYSTORE_FORMAT or not isinstance(self.db.get("keys"), dict):
                raise KeystoreError("невідомий формат сховища ключів")

    # ---- збереження ----------------------------------------------------
    def save(self) -> None:
        """Атомарний запис (тимчасовий файл + rename) з правами 0600."""
        d = os.path.dirname(os.path.abspath(self.path))
        fd, tmp = tempfile.mkstemp(prefix=".keystore.", dir=d)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.db, f, ensure_ascii=False, indent=2)
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    # ---- захист записів HMAC ------------------------------------------
    @staticmethod
    def _meta_key(master: bytes) -> bytes:
        return hkdf(master, b"", b"AES-Lab/v1|keystore-mac", 32)

    @classmethod
    def _entry_mac(cls, master: bytes, rec: dict) -> str:
        body = {k: v for k, v in rec.items() if k not in cls.MAC_FIELDS_EXCLUDE}
        blob = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
        return _b64(hmac.new(cls._meta_key(master), blob, hashlib.sha256).digest())

    @staticmethod
    def _verifier(master: bytes) -> str:
        # Контрольне значення пароля: не дає відновити ключ, лише перевірити пароль
        return _b64(hmac.new(master, b"AES-Lab/v1|password-check", hashlib.sha256).digest()[:16])

    # ---- пошук ---------------------------------------------------------
    def keys(self) -> list[dict]:
        return list(self.db["keys"].values())

    def find(self, ref: str) -> dict:
        if ref in self.db["keys"]:
            return self.db["keys"][ref]
        hits = [k for k in self.db["keys"].values() if k["label"] == ref]
        if not hits:
            hits = [k for k in self.db["keys"].values() if k["key_id"].startswith(ref)]
        if len(hits) == 1:
            return hits[0]
        if not hits:
            raise KeystoreError(f"ключ '{ref}' не знайдено")
        # кілька ключів з однаковою міткою (після ротації) -> останній активний
        act = [k for k in hits if self.status(k) == "active"]
        return (act or hits)[-1]

    @staticmethod
    def status(rec: dict) -> str:
        if rec.get("state") in ("destroyed", "revoked", "retired"):
            return rec["state"]
        if rec["uses"] >= rec["max_uses"]:
            return "exhausted"
        if _now() > datetime.fromisoformat(rec["expires_at"]):
            return "expired"
        return "active"

    # ---- ініціалізація ключа ------------------------------------------
    def create(self, label: str, password: str, key_bits: int = 256,
               iterations: int = C.PBKDF2_ITERATIONS, max_uses: int = C.KEY_MAX_USES,
               ttl_days: int = C.KEY_TTL_DAYS) -> UnlockedKey:
        check_password_policy(password)
        if key_bits not in C.ALLOWED_KEY_BITS:
            raise ParamError(f"довжина ключа має бути {C.ALLOWED_KEY_BITS}")
        if iterations < C.PBKDF2_MIN_ITERATIONS:
            raise ParamError(f"кількість ітерацій PBKDF2 < {C.PBKDF2_MIN_ITERATIONS}")
        if not (1 <= max_uses <= 1_000_000):
            raise ParamError("max_uses поза межами")
        used_salts = {k.get("salt") for k in self.db["keys"].values()}
        while True:                       # salt гарантовано унікальний у сховищі
            salt = os.urandom(C.KDF_SALT_BYTES)
            if _b64(salt) not in used_salts:
                break
        master = pbkdf2(password, salt, iterations)
        if len(master) != C.MASTER_KEY_BYTES:
            raise KeystoreError("неочікувана довжина майстер-ключа")
        verifier = self._verifier(master)
        if any(k.get("verifier") == verifier for k in self.db["keys"].values()):
            raise KeyReuseError("ідентичний ключовий матеріал уже є у сховищі")
        key_id = secrets.token_hex(5)
        now = _now()
        rec = {
            "key_id": key_id,
            "label": label,
            "kdf": "PBKDF2-HMAC-SHA256",
            "iterations": iterations,
            "salt": _b64(salt),
            "verifier": verifier,
            "key_bits": key_bits,
            "created_at": _iso(now),
            "expires_at": _iso(now + timedelta(days=ttl_days)),
            "uses": 0,
            "max_uses": max_uses,
            "state": "active",
            "replaced_by": None,
            "fingerprints": [],
        }
        rec["mac"] = self._entry_mac(master, rec)
        self.db["keys"][key_id] = rec
        self.save()
        return UnlockedKey(rec, SecretKey(master))

    # ---- розблокування -------------------------------------------------
    def unlock(self, ref: str, password: str) -> UnlockedKey:
        rec = self.find(ref)
        if rec.get("state") == "destroyed":
            raise KeyPolicyError(f"ключ {rec['key_id']} знищено (crypto-shredding)")
        master = pbkdf2(password, _unb64(rec["salt"]), rec["iterations"])
        if not hmac.compare_digest(self._verifier(master), rec["verifier"]):
            raise BadPasswordError(f"неправильний пароль до ключа {rec['key_id']}")
        if not hmac.compare_digest(self._entry_mac(master, rec), rec.get("mac", "")):
            raise KeystoreError(f"запис ключа {rec['key_id']} змінено поза застосунком (HMAC не збігся)")
        return UnlockedKey(rec, SecretKey(master))

    def _commit(self, uk: UnlockedKey) -> None:
        uk.record["mac"] = self._entry_mac(uk.master.bytes(), uk.record)
        self.db["keys"][uk.key_id] = uk.record
        self.save()

    # ---- використання ключа --------------------------------------------
    def check_can_encrypt(self, uk: UnlockedKey) -> None:
        st = self.status(uk.record)
        if st != "active":
            raise KeyPolicyError(f"шифрування заборонено: ключ {uk.key_id} має статус '{st}'")

    def register_use(self, uk: UnlockedKey, file_salt: bytes) -> None:
        """Перевіряє унікальність (ключ, file_salt) і збільшує лічильник використань."""
        self.check_can_encrypt(uk)
        fp = hashlib.sha256(uk.key_id.encode() + file_salt).hexdigest()[:16]
        if fp in uk.record["fingerprints"]:
            raise KeyReuseError("повторне використання похідного ключа заборонено")
        uk.record["fingerprints"].append(fp)
        uk.record["uses"] += 1
        uk.record["last_used"] = _iso(_now())
        self._commit(uk)

    def check_can_decrypt(self, rec: dict) -> str:
        st = self.status(rec)
        if st == "destroyed":
            raise KeyPolicyError(f"ключ {rec['key_id']} знищено — розшифрування неможливе")
        return st

    # ---- життєвий цикл -------------------------------------------------
    def rotate(self, uk: UnlockedKey, new_password: str, label: str | None = None) -> UnlockedKey:
        new = self.create(label or uk.record["label"], new_password, key_bits=uk.record["key_bits"],
                          iterations=uk.record["iterations"], max_uses=uk.record["max_uses"])
        uk.record["state"] = "retired"
        uk.record["replaced_by"] = new.key_id
        self._commit(uk)
        return new

    def revoke(self, uk: UnlockedKey, reason: str = "") -> None:
        uk.record["state"] = "revoked"
        uk.record["revoke_reason"] = reason
        self._commit(uk)

    def destroy(self, uk: UnlockedKey) -> None:
        """Crypto-shredding: видаляємо salt і verifier — ключ неможливо відновити."""
        rec = uk.record
        rec["state"] = "destroyed"
        rec["salt"] = None
        rec["verifier"] = None
        rec["fingerprints"] = []
        rec.pop("mac", None)
        self.db["keys"][rec["key_id"]] = rec
        self.save()
        uk.master.wipe()
