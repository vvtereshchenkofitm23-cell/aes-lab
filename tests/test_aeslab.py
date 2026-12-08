"""Автоматичні тести криптомодуля: python -m unittest discover -s tests -v"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aeslab.audit import AuditLog, analyze, verify_chain  # noqa: E402
from aeslab.container import decrypt_file, encrypt_file, inspect_file  # noqa: E402
from aeslab.errors import (BadPasswordError, FormatError, IntegrityError, KeyPolicyError,  # noqa: E402
                           KeyReuseError, KeystoreError, ParamError, WeakPasswordError)
from aeslab.keys import KeyStore  # noqa: E402
from aeslab.modes import make_padding, strip_padding  # noqa: E402
from aeslab.params import CipherParams  # noqa: E402
from aeslab.tamper import REGIONS, tamper_bytes  # noqa: E402

PW = "Unit-Test-Pass-2026"
ALL_MODES = ("gcm", "cbc", "ctr", "gcm-siv")


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.store = KeyStore(os.path.join(self.d, "ks.json"))
        self.uk = self.store.create("t", PW, max_uses=10_000)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def path(self, name):
        return os.path.join(self.d, name)

    def write(self, name, data: bytes):
        p = self.path(name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def roundtrip(self, data: bytes, p: CipherParams):
        src = self.write("in.bin", data)
        encrypt_file(src, self.path("x.aef"), self.uk, self.store, p)
        decrypt_file(self.path("x.aef"), self.path("out.bin"), self.uk, self.store)
        with open(self.path("out.bin"), "rb") as f:
            return f.read()


class T01Roundtrip(Base):
    def test_all_modes_sizes(self):
        """Круговий цикл: 4 режими × 7 розмірів (0 Б … 2 МіБ+3)."""
        for mode in ALL_MODES:
            for size in (0, 1, 15, 16, 17, 4097, 2 * 1024 * 1024 + 3):
                with self.subTest(mode=mode, size=size):
                    data = os.urandom(size)
                    self.assertEqual(self.roundtrip(data, CipherParams(mode=mode, chunk_size=65536)), data)

    def test_paddings_and_key_bits(self):
        """CBC з трьома паддингами та ключами 128/192/256 біт."""
        for pad in ("pkcs7", "ansix923", "iso7816"):
            for bits in (128, 192, 256):
                with self.subTest(pad=pad, bits=bits):
                    data = os.urandom(1000)
                    self.assertEqual(self.roundtrip(data, CipherParams(mode="cbc", padding=pad, key_bits=bits)), data)

    def test_padding_functions(self):
        for scheme in ("pkcs7", "ansix923", "iso7816"):
            for n in range(0, 33):
                pad = make_padding(scheme, n)
                self.assertTrue(1 <= len(pad) <= 16)
                block = (b"A" * n + pad)[-16:]
                self.assertEqual(strip_padding(scheme, block), len(pad))

    def test_options(self):
        """Нестандартні IV/тег/MAC та AAD-контекст."""
        data = os.urandom(5000)
        for p in (CipherParams(mode="gcm", iv_len=16, tag_len=12), CipherParams(mode="ctr", mac_alg="sha512"),
                  CipherParams(mode="cbc", tag_len=16), CipherParams(mode="gcm", context="dept=finance")):
            with self.subTest(p=p):
                self.assertEqual(self.roundtrip(data, p), data)


class T02Params(Base):
    def test_validation(self):
        bad = [dict(mode="ecb"), dict(block_bits=256), dict(key_bits=512), dict(mode="gcm", iv_len=8),
               dict(mode="gcm", tag_len=8), dict(mode="gcm-siv", key_bits=192), dict(padding="zero"),
               dict(chunk_size=1000)]
        for kw in bad:
            with self.subTest(kw=kw), self.assertRaises(ParamError):
                CipherParams(**kw).validate()

    def test_set_is_atomic(self):
        p = CipherParams()
        with self.assertRaises(ParamError):
            p.set("iv_len", "7")
        self.assertIsNone(p.iv_len)
        p.set("mode", "cbc")
        self.assertEqual(p.effective_iv_len(), 16)


class T03Keys(Base):
    def test_wrong_password(self):
        with self.assertRaises(BadPasswordError):
            self.store.unlock("t", "Wrong-Password-1")

    def test_weak_password_and_iterations(self):
        with self.assertRaises(WeakPasswordError):
            self.store.create("w", "short1")
        with self.assertRaises(WeakPasswordError):
            self.store.create("w", "onlyletterslong")
        with self.assertRaises(ParamError):
            self.store.create("w", PW + "x", iterations=10_000)

    def test_no_secrets_on_disk(self):
        raw = Path(self.store.path).read_text(encoding="utf-8")
        self.assertNotIn(self.uk.master.bytes().hex(), raw)
        self.assertNotIn(PW, raw)
        rec = json.loads(raw)["keys"][self.uk.key_id]
        self.assertNotIn("key", {k.lower() for k in rec})

    def test_unique_iv_salt_and_ciphertext(self):
        src = self.write("same.txt", b"A" * 4096)
        seen = set()
        for i in range(20):
            out = self.path(f"s{i}.aef")
            encrypt_file(src, out, self.uk, self.store, CipherParams(mode="gcm"))
            h = inspect_file(out)
            seen.add((h["iv"], h["file_salt"]))
        self.assertEqual(len(seen), 20)

    def test_reuse_fingerprint_rejected(self):
        salt = os.urandom(16)
        self.store.register_use(self.uk, salt)
        with self.assertRaises(KeyReuseError):
            self.store.register_use(self.uk, salt)

    def test_usage_limit_and_expiry(self):
        uk = self.store.create("lim", PW + "L", max_uses=2)
        src = self.write("a", b"x")
        for i in range(2):
            encrypt_file(src, self.path(f"l{i}"), uk, self.store, CipherParams())
        with self.assertRaises(KeyPolicyError):
            encrypt_file(src, self.path("l3"), uk, self.store, CipherParams())
        decrypt_file(self.path("l0"), self.path("l0.out"), uk, self.store)  # розшифрування дозволене
        uk2 = self.store.create("exp", PW + "E")
        uk2.record["expires_at"] = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        with self.assertRaises(KeyPolicyError):
            encrypt_file(src, self.path("e1"), uk2, self.store, CipherParams())

    def test_rotate_revoke_destroy(self):
        src = self.write("r", b"data" * 100)
        encrypt_file(src, self.path("old.aef"), self.uk, self.store, CipherParams())
        new = self.store.rotate(self.uk, PW + "N")
        self.assertEqual(self.store.status(self.uk.record), "retired")
        with self.assertRaises(KeyPolicyError):
            encrypt_file(src, self.path("x"), self.uk, self.store, CipherParams())
        decrypt_file(self.path("old.aef"), self.path("old.out"), self.uk, self.store)
        self.store.revoke(new, "test")
        with self.assertRaises(KeyPolicyError):
            encrypt_file(src, self.path("y"), new, self.store, CipherParams())
        uk = self.store.unlock(self.uk.key_id, PW)
        self.store.destroy(uk)
        with self.assertRaises(KeyPolicyError):
            self.store.unlock(self.uk.key_id, PW)

    def test_keystore_tamper_detected(self):
        db = json.loads(Path(self.store.path).read_text(encoding="utf-8"))
        db["keys"][self.uk.key_id]["max_uses"] = 10 ** 9
        Path(self.store.path).write_text(json.dumps(db), encoding="utf-8")
        with self.assertRaises(KeystoreError):
            KeyStore(self.store.path).unlock("t", PW)

    def test_wipe(self):
        self.uk.master.wipe()
        with self.assertRaises(KeyPolicyError):
            self.uk.master.bytes()


class T04Tamper(Base):
    def test_every_region_every_mode(self):
        src = self.write("doc.txt", os.urandom(3000))
        for mode in ALL_MODES:
            enc = self.path(f"d.{mode}.aef")
            encrypt_file(src, enc, self.uk, self.store, CipherParams(mode=mode))
            data = Path(enc).read_bytes()
            for region in REGIONS:
                with self.subTest(mode=mode, region=region):
                    bad, _ = tamper_bytes(data, region)
                    tp = self.write("bad.aef", bad)
                    with self.assertRaises((IntegrityError, FormatError)):
                        decrypt_file(tp, self.path("bad.out"), self.uk, self.store)
                    self.assertFalse(os.path.exists(self.path("bad.out")))
                    self.assertFalse(os.path.exists(self.path("bad.out.part")))

    def test_not_a_container(self):
        tp = self.write("junk.aef", b"hello world" * 10)
        with self.assertRaises(FormatError):
            decrypt_file(tp, self.path("o"), self.uk, self.store)

    def test_wrong_key(self):
        src = self.write("k", b"abc")
        encrypt_file(src, self.path("k.aef"), self.uk, self.store, CipherParams())
        other = self.store.create("other", PW + "O")
        with self.assertRaises(KeyPolicyError):
            decrypt_file(self.path("k.aef"), self.path("k.out"), other, self.store)


class T05Audit(Base):
    def test_chain_and_masking(self):
        lp = self.path("a.jsonl")
        log = AuditLog(lp)
        log.info("encrypt", "ok", file="a.txt", password="secret", iv="00")
        log.warning("decrypt", "error", error="IntegrityError", file="a.txt.aef", tag_valid=False)
        for _ in range(3):
            log.warning("unlock", "error", error="BadPasswordError", key_id="k1")
        ok, _ = verify_chain(lp)
        self.assertTrue(ok)
        text = Path(lp).read_text(encoding="utf-8")
        self.assertNotIn("secret", text)
        sev = {i[0] for i in analyze(lp)["incidents"]}
        self.assertIn("HIGH", sev)
        self.assertIn("MEDIUM", sev)
        lines = text.splitlines()
        lines[1] = lines[1].replace("IntegrityError", "FormatError")   # «замітаємо сліди»
        Path(lp).write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertFalse(verify_chain(lp)[0])
        del lines[2]
        Path(lp).write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertFalse(verify_chain(lp)[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
