#!/usr/bin/env python3
"""AES-Lab — консольний застосунок для шифрування файлів (завдання 4).

Режим команд:   python aes_cli.py key new --label work
                python aes_cli.py enc data/report.pdf --mode gcm --key work
                python aes_cli.py dec data/report.pdf.aef --key work
                python aes_cli.py logs report
Інтерактивний:  python aes_cli.py shell     (зміна режиму/параметрів без перезапуску)
"""
from __future__ import annotations

import argparse
import cmd
import getpass
import hashlib
import os
import shlex
import sys
import time

from aeslab import config as C
from aeslab.audit import AuditLog, analyze, read_records, verify_chain
from aeslab.container import decrypt_file, encrypt_file, inspect_file
from aeslab.errors import (AesLabError, BadPasswordError, KeystoreError, ParamError)
from aeslab.keys import KeyStore, UnlockedKey
from aeslab.modes import available_modes
from aeslab.params import CipherParams
from aeslab.tamper import REGIONS, tamper_file

# ---------------------------------------------------------------- кольори --
_TTY = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(code):
    return (lambda s: f"\033[{code}m{s}\033[0m") if _TTY else (lambda s: str(s))


GREEN, RED, YELLOW, CYAN, BOLD, DIM = _c("32"), _c("31;1"), _c("33"), _c("36"), _c("1"), _c("2")


def ok(msg):
    print(GREEN("[OK] ") + msg)


def err(msg):
    print(RED("[ПОМИЛКА] ") + msg)


def warn(msg):
    print(YELLOW("[УВАГА] ") + msg)


def human(n: int) -> str:
    for unit in ("Б", "КіБ", "МіБ", "ГіБ"):
        if n < 1024 or unit == "ГіБ":
            return f"{n:.0f} {unit}" if unit == "Б" else f"{n:.2f} {unit}"
        n /= 1024


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def default_dec_name(path: str) -> str:
    base = path[:-4] if path.endswith(".aef") else path + ".dec"
    root, ext = os.path.splitext(base)
    return f"{root}.restored{ext}"


def ask_password(prompt="Пароль: ", confirm=False) -> str:
    env = os.environ.get("AESLAB_PASSWORD")       # лише для автотестів/CI
    if env:
        return env
    pw = getpass.getpass(prompt)
    if confirm and getpass.getpass("Повторіть пароль: ") != pw:
        raise ParamError("паролі не збігаються")
    return pw


# ================================================================ Сесія ==
class Session:
    """Стан застосунку: сховище, розблокований ключ, параметри, журнал."""

    def __init__(self, keystore=C.KEYSTORE_PATH, log=C.LOG_PATH):
        self.store = KeyStore(keystore)
        self.log = AuditLog(log)
        self.params = CipherParams()
        self.uk: UnlockedKey | None = None
        self.failures = 0
        self.last_activity = time.monotonic()

    # ---- ключі -----------------------------------------------------------
    def _autolock(self):
        if self.uk and time.monotonic() - self.last_activity > C.AUTOLOCK_SECONDS:
            self.lock(reason="autolock")
            warn(f"ключ автоматично заблоковано після {C.AUTOLOCK_SECONDS // 60} хв простою")
        self.last_activity = time.monotonic()

    def key_new(self, label, bits=256, max_uses=C.KEY_MAX_USES):
        pw = ask_password("Новий пароль (≥12 символів, літери+цифри): ", confirm=True)
        t0 = time.perf_counter()
        try:
            uk = self.store.create(label, pw, key_bits=bits, max_uses=max_uses)
        except AesLabError as e:
            self.log.warning("key_new", "error", error=type(e).__name__, detail=str(e), label=label)
            raise
        dt = time.perf_counter() - t0
        self._set_key(uk)
        r = uk.record
        self.log.info("key_new", "ok", key_id=r["key_id"], label=label, key_bits=bits,
                      iterations=r["iterations"], max_uses=max_uses, kdf_sec=round(dt, 3))
        iters = f"{r['iterations']:,}".replace(",", " ")
        ok(f"створено ключ {BOLD(r['key_id'])} «{label}»: PBKDF2-HMAC-SHA256, {iters} ітер., "
           f"salt 16 Б, {bits} біт; PBKDF2 = {dt * 1000:.0f} мс")
        print(f"     діє до {r['expires_at'][:10]}, ліміт шифрувань {max_uses}; ключ активний у сесії")

    def _set_key(self, uk):
        if self.uk:
            self.uk.master.wipe()
        self.uk = uk
        if self.params.key_bits > uk.record["key_bits"]:
            self.params.key_bits = uk.record["key_bits"]

    def key_use(self, ref):
        rec = self.store.find(ref)
        if self.failures:
            delay = min(2 ** (self.failures - 1), 8)   # експоненційна затримка після невдач
            print(DIM(f"     затримка {delay} с після {self.failures} невдалих спроб..."))
            time.sleep(delay)
        pw = ask_password(f"Пароль до ключа {rec['key_id']} «{rec['label']}»: ")
        try:
            uk = self.store.unlock(ref, pw)
        except BadPasswordError as e:
            self.failures += 1
            self.log.warning("unlock", "error", error="BadPasswordError", key_id=rec["key_id"],
                             attempt=self.failures)
            raise
        except KeystoreError as e:
            self.log.error("unlock", "error", error="KeystoreError", key_id=rec["key_id"], detail=str(e))
            raise
        self.failures = 0
        self._set_key(uk)
        st = self.store.status(uk.record)
        self.log.info("unlock", "ok", key_id=uk.key_id, key_state=st)
        ok(f"ключ {BOLD(uk.key_id)} розблоковано (статус: {st}, використано {uk.record['uses']}/"
           f"{uk.record['max_uses']})")

    def need_key(self):
        self._autolock()
        if not self.uk or not self.uk.master.alive:
            raise AesLabError("ключ не розблоковано: виконайте 'key use <мітка>' або 'key new <мітка>'")
        return self.uk

    def lock(self, reason="manual"):
        if self.uk:
            kid = self.uk.key_id
            self.uk.master.wipe()
            self.uk = None
            self.log.info("lock", "ok", key_id=kid, reason=reason)
            return kid

    # ---- шифрування --------------------------------------------------------
    def encrypt(self, src, dst=None):
        uk = self.need_key()
        dst = dst or src + ".aef"
        p = self.params
        self.log.info("encrypt", "start", file=os.path.basename(src), mode=p.mode, key_id=uk.key_id)
        try:
            r = encrypt_file(src, dst, uk, self.store, p)
        except (AesLabError, OSError) as e:
            self.log.warning("encrypt", "error", file=os.path.basename(src), mode=p.mode,
                             key_id=uk.key_id, error=type(e).__name__, detail=str(e))
            raise
        self.log.info("encrypt", "ok", file=os.path.basename(src), out=os.path.basename(dst), mode=r.mode,
                      key_id=r.key_id, size=r.in_size, out_size=r.out_size, sec=round(r.seconds, 4),
                      mbps=round(r.mbps, 1), uses=uk.record["uses"], max_uses=uk.record["max_uses"])
        ok(f"{src} -> {dst}  [{p.spec().title}, AES-{p.key_bits}]")
        print(f"     {human(r.in_size)} -> {human(r.out_size)} (+{r.overhead} Б), "
              f"{r.seconds * 1000:.1f} мс, {r.mbps:.1f} МіБ/с; ключ {uk.key_id}: "
              f"{uk.record['uses']}/{uk.record['max_uses']}")
        return r

    def decrypt(self, src, dst=None, verify_only=False):
        uk = self.need_key()
        dst = dst or default_dec_name(src)
        op = "verify" if verify_only else "decrypt"
        try:
            hmode = inspect_file(src).get("mode")
        except Exception:
            hmode = None
        self.log.info(op, "start", file=os.path.basename(src), mode=hmode, key_id=uk.key_id)
        try:
            r = decrypt_file(src, dst, uk, self.store, verify_only=verify_only)
        except (AesLabError, OSError) as e:
            name = type(e).__name__
            lvl = self.log.warning if name in ("IntegrityError", "FormatError") else self.log.error
            lvl(op, "error", file=os.path.basename(src), mode=hmode, key_id=uk.key_id, error=name,
                tag_valid=False if name == "IntegrityError" else None, detail=str(e))
            raise
        st = self.store.status(uk.record)
        self.log.info(op, "ok", file=os.path.basename(src), out=None if verify_only else os.path.basename(dst),
                      mode=r.mode, key_id=r.key_id, key_state=st, size=r.out_size,
                      sec=round(r.seconds, 4), mbps=round(r.mbps, 1), tag_valid=True)
        if st == "revoked":
            warn(f"файл розшифровано відкликаним ключем {uk.key_id} — подію зафіксовано")
        if verify_only:
            ok(f"{src}: тег/HMAC коректний, режим {r.mode}, {human(r.out_size)} відкритого тексту")
        else:
            ok(f"{src} -> {dst}  [{r.mode}], тег перевірено")
            print(f"     {human(r.out_size)}, {r.seconds * 1000:.1f} мс, {r.mbps:.1f} МіБ/с")
        return r


# ============================================================ Вивід таблиць ==
def print_keys(store: KeyStore, current: str | None = None):
    print(BOLD(f"  {'key_id':<11}{'мітка':<14}{'біт':>4}  {'статус':<10}{'uses':>8}  {'створено':<11}{'діє до':<11}"))
    for k in store.keys():
        mark = "*" if k["key_id"] == current else " "
        st = store.status(k)
        col = GREEN if st == "active" else (RED if st in ("revoked", "destroyed") else YELLOW)
        uses = f"{k['uses']}/{k['max_uses']}"
        print(f"{mark} {k['key_id']:<11}{k['label'][:13]:<14}{k['key_bits']:>4}  {col(f'{st:<10}')}{uses:>8}  "
              f"{k['created_at'][:10]:<11}{k['expires_at'][:10]:<11}")


def print_info(path: str):
    h = inspect_file(path)
    print(BOLD(f"Контейнер {path}") + f"  ({human(h['_file_size'])}, заголовок {h['_header_bytes']} Б)")
    for k in ("v", "mode", "key_id", "key_bits", "padding", "tag_len", "mac", "context", "orig_size", "created"):
        print(f"  {k:<10}: {'—' if h[k] is None else h[k]}")
    print(f"  {'file_salt':<10}: {h['file_salt'][:6]}… (16 Б)    iv: {h['iv'][:6]}… ({len(__import__('base64').b64decode(h['iv']))} Б)")


def print_report(path=C.LOG_PATH):
    a = analyze(path)
    okc, msg = a["chain"]
    print(BOLD(f"Звіт журналу {path}: записів {a['total']}"))
    print("  Цілісність журналу: " + (GREEN(msg) if okc else RED(msg)))
    rows = sorted(a["by_op"].items(), key=lambda x: (str(x[0][0]), str(x[0][1])))
    line = ", ".join(f"{op}/{ev}={n}" for (op, ev), n in rows if ev != "start")
    print("  Операції: " + line)
    if a["modes"]:
        print("  Шифрування за режимами: " + ", ".join(f"{m}={n}" for m, n in a["modes"].items()))
    errs = {k: v for k, v in a["errors"].items() if k}
    if errs:
        print("  Помилки: " + ", ".join(f"{k}={v}" for k, v in errs.items()))
    print(BOLD(f"  Інциденти ({len(a['incidents'])}):"))
    colors = {"CRITICAL": RED, "HIGH": RED, "MEDIUM": YELLOW, "LOW": CYAN, "INFO": DIM}
    for sev, title, detail in a["incidents"]:
        print(f"   {colors[sev](f'{sev:<8}')} {title}: {detail}")
    if not a["incidents"]:
        print("   " + GREEN("не виявлено"))


def print_tail(n=10, path=C.LOG_PATH):
    for r in read_records(path)[-n:]:
        lvl = r.get("level", "")
        col = {"WARNING": YELLOW, "ERROR": RED}.get(lvl, lambda s: s)
        extra = {k: v for k, v in r.items() if k not in ("seq", "ts", "level", "op", "event", "prev", "h", "detail")}
        tail = " ".join(f"{k}={v}" for k, v in extra.items())
        print(f"{r.get('seq'):>4} {r.get('ts', '')[11:23]} {col(f'{lvl:<7}')} {r.get('op')}/{r.get('event')} {tail}"[:170])


# =========================================================== Інтерактив ==
class Shell(cmd.Cmd):
    intro = (BOLD(f"{C.APP_NAME} {C.APP_VERSION}") + " — шифрування файлів AES (GCM, CBC+HMAC, CTR+HMAC, GCM-SIV)\n"
             "Введіть help для списку команд, exit для виходу.")

    def __init__(self, session: Session):
        super().__init__()
        self.s = session

    @property
    def prompt(self):
        k = self.s.uk.key_id if self.s.uk else "—"
        return f"aes-lab[{self.s.params.mode}|key:{k}]> "

    def onecmd(self, line):
        try:
            return super().onecmd(line)
        except AesLabError as e:
            err(f"{type(e).__name__}: {e}")
        except (OSError, ValueError) as e:
            err(f"{type(e).__name__}: {e}")
        except KeyboardInterrupt:
            print()

    def emptyline(self):
        pass

    HELP_GROUPS = (("Ключі", ("key", "status")),
                   ("Параметри", ("modes", "mode", "set", "params")),
                   ("Файли", ("enc", "dec", "verify", "info", "hash", "tamper")),
                   ("Журнал", ("logs",)),
                   ("Інше", ("clear", "exit")))

    def do_help(self, arg):
        """help [команда] — довідка"""
        if arg:
            return super().do_help(arg)
        for title, names in self.HELP_GROUPS:
            print(BOLD(title + ":"))
            for n in names:
                doc = (getattr(self, "do_" + n).__doc__ or "").strip().splitlines()[0]
                print(f"  {doc}")

    def do_EOF(self, arg):
        print()
        return self.do_exit(arg)

    def default(self, line):
        err(f"невідома команда '{line.split()[0]}'. help — список команд")

    def _args(self, arg):
        return shlex.split(arg)

    # --- ключі ---
    def do_key(self, arg):
        """key new|list|use|rotate|revoke|destroy|lock — керування ключами
  key new <мітка> [біт] [max_uses]   key list   key use <мітка|id>   key rotate [мітка]
  key revoke [причина]   key destroy   key lock"""
        a = self._args(arg)
        if not a:
            return print(self.do_key.__doc__)
        act = a[0]
        if act == "new":
            self.s.key_new(a[1], int(a[2]) if len(a) > 2 else 256, int(a[3]) if len(a) > 3 else C.KEY_MAX_USES)
        elif act == "list":
            print_keys(self.s.store, self.s.uk.key_id if self.s.uk else None)
        elif act == "use":
            self.s.key_use(a[1])
        elif act == "rotate":
            uk = self.s.need_key()
            pw = ask_password("Новий пароль для нового ключа: ", confirm=True)
            new = self.s.store.rotate(uk, pw, a[1] if len(a) > 1 else None)
            self.s.log.info("key_rotate", "ok", key_id=uk.key_id, new_key_id=new.key_id)
            old = uk.key_id
            self.s._set_key(new)
            ok(f"ротація: {old} -> retired (лише розшифрування), новий активний ключ {BOLD(new.key_id)}")
        elif act == "revoke":
            uk = self.s.need_key()
            self.s.store.revoke(uk, " ".join(a[1:]))
            self.s.log.warning("key_revoke", "ok", key_id=uk.key_id, reason=" ".join(a[1:]) or None)
            warn(f"ключ {uk.key_id} відкликано: шифрування заборонено, розшифрування — з фіксацією в журналі")
        elif act == "destroy":
            uk = self.s.need_key()
            if input(f"Знищити ключ {uk.key_id}? Файли стануть нерозшифровними. Введіть YES: ") != "YES":
                return print("скасовано")
            kid = uk.key_id
            self.s.store.destroy(uk)
            self.s.uk = None
            self.s.log.warning("key_destroy", "ok", key_id=kid)
            warn(f"ключ {kid} знищено (salt і verifier видалено)")
        elif act == "lock":
            kid = self.s.lock()
            ok(f"ключ {kid} видалено з пам'яті" if kid else "немає розблокованого ключа")
        else:
            err("невідома дія; help key")

    # --- параметри ---
    def do_modes(self, arg):
        """modes — список зареєстрованих режимів"""
        for m in available_modes():
            flags = []
            flags.append("AEAD" if m.aead else "шифр+HMAC")
            flags.append("потоковий" if m.streaming else "однопрохідний")
            if m.needs_padding:
                flags.append("паддинг")
            cur = "*" if m.name == self.s.params.mode else " "
            print(f" {cur} {m.name:<8} {m.title:<46} IV {m.iv_lens} Б, ключ {m.key_bits}; {', '.join(flags)}")

    def do_mode(self, arg):
        """mode [gcm|cbc|ctr|gcm-siv] — показати/змінити режим без перезапуску"""
        if not arg.strip():
            return print(f"поточний режим: {self.s.params.mode} ({self.s.params.spec().title})")
        old = self.s.params.mode
        self.s.params.set("mode", arg.strip())
        self.s.log.info("mode_change", "ok", old=old, new=self.s.params.mode)
        ok(f"режим {old} -> {BOLD(self.s.params.mode)} ({self.s.params.spec().title})")

    def do_set(self, arg):
        """set <параметр> <значення> — key_bits, iv_len, padding, tag_len, mac_alg, chunk_size, context"""
        a = self._args(arg)
        if len(a) < 2:
            return print(self.do_set.__doc__)
        self.s.params.set(a[0], " ".join(a[1:]))
        self.s.log.info("param_change", "ok", param=a[0], value=" ".join(a[1:]) if a[0] != "context" else "<set>")
        ok(f"{a[0]} = {' '.join(a[1:])}")

    def do_params(self, arg):
        """params — поточні параметри шифрування"""
        rows = self.s.params.describe()
        w = max(14, max(len(v) for _, v, _ in rows) + 2)
        print(BOLD(f"  {'параметр':<11}{'значення':<{w}}опис"))
        for k, v, d in rows:
            print(f"  {k:<11}{v:<{w}}{DIM(d)}")

    def do_status(self, arg):
        """status — стан сесії"""
        uk = self.s.uk
        print(f"  режим : {self.s.params.mode} ({self.s.params.spec().title}), AES-{self.s.params.key_bits}")
        if uk:
            r = uk.record
            print(f"  ключ  : {uk.key_id} «{r['label']}», {self.s.store.status(r)}, uses {r['uses']}/{r['max_uses']}, "
                  f"діє до {r['expires_at'][:10]}")
            print(f"  у пам'яті: {uk.master!r}; автоблокування через {C.AUTOLOCK_SECONDS // 60} хв простою")
        else:
            print("  ключ  : не розблоковано")
        print(f"  сховище: {self.s.store.path} ({len(self.s.store.keys())} ключ(ів)), журнал: {self.s.log.path}")

    # --- файли ---
    def do_enc(self, arg):
        """enc <файл> [вихід] — зашифрувати поточним режимом"""
        a = self._args(arg)
        self.s.encrypt(a[0], a[1] if len(a) > 1 else None)

    def do_dec(self, arg):
        """dec <файл.aef> [вихід] — розшифрувати (режим береться із заголовка)"""
        a = self._args(arg)
        self.s.decrypt(a[0], a[1] if len(a) > 1 else None)

    def do_verify(self, arg):
        """verify <файл.aef> — перевірити тег без запису результату"""
        self.s.decrypt(self._args(arg)[0], verify_only=True)

    def do_info(self, arg):
        """info <файл.aef> — показати заголовок контейнера"""
        print_info(self._args(arg)[0])

    def do_hash(self, arg):
        """hash <файл1> [файл2] — SHA-256 файлів і порівняння"""
        a = self._args(arg)
        hs = [sha256_file(x) for x in a]
        for x, h in zip(a, hs):
            print(f"  {h[:32]}…  {x}")
        if len(hs) == 2:
            (ok("файли ідентичні") if hs[0] == hs[1] else err("файли різні"))

    def do_tamper(self, arg):
        """tamper <файл.aef> <область> — створити змінену копію (імітація підміни)
  області: ct, ct-first, tag, iv, header, mode, trunc, append, swap"""
        a = self._args(arg)
        if len(a) < 2:
            for k, v in REGIONS.items():
                print(f"  {k:<9} {v}")
            return
        out, what = tamper_file(a[0], a[1])
        self.s.log.info("tamper_sim", "ok", file=os.path.basename(a[0]), region=a[1], out=os.path.basename(out))
        warn(f"створено змінену копію {out}: {what}")

    # --- журнал ---
    def do_logs(self, arg):
        """logs tail [N] | logs report | logs verify"""
        a = self._args(arg) or ["tail"]
        if a[0] == "tail":
            print_tail(int(a[1]) if len(a) > 1 else 10, self.s.log.path)
        elif a[0] == "report":
            print_report(self.s.log.path)
        elif a[0] == "verify":
            okc, msg = verify_chain(self.s.log.path)
            (ok if okc else err)(msg)

    def do_clear(self, arg):
        """clear — очистити екран"""
        print("\033[2J\033[H", end="")

    def do_exit(self, arg):
        """exit — заблокувати ключ і вийти"""
        kid = self.s.lock(reason="exit")
        print(f"ключ {kid} видалено з пам'яті. До побачення." if kid else "До побачення.")
        return True

    do_quit = do_exit


# ================================================================ CLI ==
def main(argv=None):
    ap = argparse.ArgumentParser(prog="aes_cli.py", description="AES-Lab: шифрування файлів AES")
    ap.add_argument("--keystore", default=C.KEYSTORE_PATH)
    ap.add_argument("--log", default=C.LOG_PATH)
    sp = ap.add_subparsers(dest="cmd")

    pk = sp.add_parser("key", help="керування ключами")
    pk.add_argument("action", choices=["new", "list"])
    pk.add_argument("--label")
    pk.add_argument("--bits", type=int, default=256)
    pk.add_argument("--max-uses", type=int, default=C.KEY_MAX_USES)

    for name in ("enc", "dec", "verify"):
        p = sp.add_parser(name)
        p.add_argument("infile")
        p.add_argument("-o", "--out")
        p.add_argument("--key", required=True, help="мітка або key_id")
        if name == "enc":
            p.add_argument("--mode", default="gcm", choices=[m.name for m in available_modes()])
            p.add_argument("--key-bits", type=int, default=256)
            p.add_argument("--padding", default="pkcs7")
            p.add_argument("--tag-len", type=int)
            p.add_argument("--iv-len", type=int)
            p.add_argument("--mac", default="sha256")
            p.add_argument("--context")

    pi = sp.add_parser("info")
    pi.add_argument("infile")
    pl = sp.add_parser("logs")
    pl.add_argument("action", choices=["tail", "report", "verify"])
    pl.add_argument("-n", type=int, default=10)
    sp.add_parser("shell")

    args = ap.parse_args(argv)
    try:
        if args.cmd in (None, "shell"):
            Shell(Session(args.keystore, args.log)).cmdloop()
            return 0
        if args.cmd == "info":
            print_info(args.infile)
            return 0
        if args.cmd == "logs":
            if args.action == "tail":
                print_tail(args.n, args.log)
            elif args.action == "report":
                print_report(args.log)
            else:
                okc, msg = verify_chain(args.log)
                (ok if okc else err)(msg)
                return 0 if okc else 3
            return 0
        s = Session(args.keystore, args.log)
        if args.cmd == "key":
            if args.action == "list":
                print_keys(s.store)
            else:
                s.key_new(args.label, args.bits, args.max_uses)
            return 0
        s.key_use(args.key)
        if args.cmd == "enc":
            s.params = CipherParams(mode=args.mode, key_bits=args.key_bits, padding=args.padding,
                                    tag_len=args.tag_len, iv_len=args.iv_len, mac_alg=args.mac,
                                    context=args.context).validate()
            s.encrypt(args.infile, args.out)
        else:
            s.decrypt(args.infile, args.out, verify_only=args.cmd == "verify")
        s.lock(reason="exit")
        return 0
    except AesLabError as e:
        err(f"{type(e).__name__}: {e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
