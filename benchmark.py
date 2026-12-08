#!/usr/bin/env python3
"""Вимірювання швидкодії та споживання ресурсів (завдання 3).

Для кожного режиму і розміру файлу:
  * час шифрування / розшифрування (медіана з N повторів, perf_counter), МіБ/с;
  * процесорний час (process_time) — частка CPU-bound роботи;
  * пік пам'яті Python-об'єктів (tracemalloc, окремий прогін, щоб не спотворювати час);
  * приріст RSS процесу (psutil);
  * накладні витрати контейнера (байти понад розмір відкритого тексту).
Окремо: вартість PBKDF2 для різних кількостей ітерацій, вплив довжини ключа і розміру шматка.

python benchmark.py --sizes 1KB 1MB 10MB 100MB --modes gcm cbc ctr gcm-siv --repeat 5
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import shutil
import statistics as st
import sys
import tempfile
import time
import tracemalloc

import psutil
import cryptography
from cryptography.hazmat.backends.openssl import backend

from aeslab.container import decrypt_file, encrypt_file
from aeslab.keys import KeyStore, pbkdf2
from aeslab.params import CipherParams

MIB = 1024 * 1024
PW = "Bench-Password-2026"


def parse_size(s: str) -> int:
    s = s.upper()
    for suf, mul in (("GB", 1 << 30), ("MB", MIB), ("KB", 1024), ("B", 1)):
        if s.endswith(suf):
            return int(float(s[: -len(suf)]) * mul)
    return int(s)


def label(n: int) -> str:
    return f"{n // MIB} МБ" if n >= MIB else f"{n // 1024} КБ"


def make_file(path: str, size: int):
    with open(path, "wb") as f:
        left = size
        while left:
            n = min(left, 8 * MIB)
            f.write(os.urandom(n))
            left -= n


def measure(fn, repeat: int):
    walls, cpus = [], []
    for _ in range(repeat):
        t0, c0 = time.perf_counter(), time.process_time()
        fn()
        walls.append(time.perf_counter() - t0)
        cpus.append(time.process_time() - c0)
    return st.median(walls), st.median(cpus), (min(walls), max(walls))


def peak_mem(fn):
    proc = psutil.Process()
    rss0 = proc.memory_info().rss
    tracemalloc.start()
    fn()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss1 = proc.memory_info().rss
    return peak, max(0, rss1 - rss0)


def run(args):
    work = tempfile.mkdtemp(prefix="bench_", dir=args.workdir)
    store = KeyStore(os.path.join(work, "ks.json"))
    uk = store.create("bench", PW, max_uses=1_000_000)
    rows = []
    try:
        for size in [parse_size(s) for s in args.sizes]:
            src = os.path.join(work, f"in_{size}.bin")
            make_file(src, size)
            rep = args.repeat if size < 50 * MIB else max(3, args.repeat // 2 + 1)
            for mode in args.modes:
                p = CipherParams(mode=mode, key_bits=args.key_bits).validate()
                enc, dec = src + f".{mode}.aef", src + f".{mode}.out"
                e_wall, e_cpu, e_rng = measure(lambda: encrypt_file(src, enc, uk, store, p), rep)
                d_wall, d_cpu, d_rng = measure(lambda: decrypt_file(enc, dec, uk, store), rep)
                e_mem, e_rss = peak_mem(lambda: encrypt_file(src, enc, uk, store, p))
                d_mem, d_rss = peak_mem(lambda: decrypt_file(enc, dec, uk, store))
                same = os.path.getsize(dec) == size
                row = dict(size=size, size_label=label(size), mode=mode, key_bits=args.key_bits, repeat=rep,
                           enc_s=e_wall, dec_s=d_wall, enc_mbps=size / MIB / e_wall, dec_mbps=size / MIB / d_wall,
                           enc_cpu_s=e_cpu, dec_cpu_s=d_cpu,
                           enc_peak_mib=e_mem / MIB, dec_peak_mib=d_mem / MIB,
                           enc_rss_mib=e_rss / MIB, dec_rss_mib=d_rss / MIB,
                           overhead_b=os.path.getsize(enc) - size, ok=same)
                rows.append(row)
                print(f"{label(size):>7} {mode:<8} enc {e_wall:8.4f}s ({row['enc_mbps']:7.1f} MiB/s, cpu {e_cpu:.3f}s)"
                      f"  dec {d_wall:8.4f}s ({row['dec_mbps']:7.1f} MiB/s, cpu {d_cpu:.3f}s)"
                      f"  mem {e_mem / MIB:6.2f}/{d_mem / MIB:6.2f} MiB  +{row['overhead_b']} B", flush=True)
                for f in (enc, dec):
                    os.unlink(f)
            os.unlink(src)

        extra = {}
        if args.extras:
            # довжина ключа (GCM і CBC, 100 МБ)
            src = os.path.join(work, "kb.bin")
            make_file(src, 100 * MIB)
            kb = []
            for mode in ("gcm", "cbc"):
                for bits in (128, 192, 256):
                    p = CipherParams(mode=mode, key_bits=bits).validate()
                    w, c, _ = measure(lambda: encrypt_file(src, src + ".aef", uk, store, p), 3)
                    kb.append(dict(mode=mode, bits=bits, enc_s=w, mbps=100 / w))
                    print(f"  key_bits {mode} {bits}: {100 / w:.1f} MiB/s", flush=True)
            extra["key_bits"] = kb
            # розмір шматка (GCM, 100 МБ)
            cs = []
            for chunk in (64 * 1024, 1 * MIB, 8 * MIB):
                p = CipherParams(mode="gcm", chunk_size=chunk).validate()
                w, c, _ = measure(lambda: encrypt_file(src, src + ".aef", uk, store, p), 3)
                m, _ = peak_mem(lambda: encrypt_file(src, src + ".aef", uk, store, p))
                cs.append(dict(chunk_kib=chunk // 1024, mbps=100 / w, peak_mib=m / MIB))
                print(f"  chunk {chunk // 1024} KiB: {100 / w:.1f} MiB/s, peak {m / MIB:.2f} MiB", flush=True)
            extra["chunk"] = cs
            os.unlink(src)
            # PBKDF2
            kd = []
            for it in (100_000, 310_000, 600_000, 1_000_000):
                w, c, _ = measure(lambda: pbkdf2(PW, os.urandom(16), it), 5)
                kd.append(dict(iterations=it, ms=w * 1000, guesses_per_s=1 / w))
                print(f"  PBKDF2 {it}: {w * 1000:.1f} ms -> {1 / w:.1f} спроб/с на ядро", flush=True)
            extra["pbkdf2"] = kd
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return rows, extra


def env_info():
    cpu = "?"
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    cpu = line.split(":", 1)[1].strip()
                    break
    except OSError:
        cpu = platform.processor()
    return dict(python=platform.python_version(), cryptography=cryptography.__version__,
                openssl=backend.openssl_version_text(), os=f"{platform.system()} {platform.release()}",
                cpu=cpu, cores=psutil.cpu_count(), ram_gib=round(psutil.virtual_memory().total / (1 << 30), 1))


def write_outputs(rows, extra, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "bench.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    with open(os.path.join(outdir, "bench.json"), "w", encoding="utf-8") as f:
        json.dump({"env": env_info(), "rows": rows, "extra": extra}, f, ensure_ascii=False, indent=2)
    md = ["| Розмір | Режим | Шифр., с (МіБ/с) | Розшифр., с (МіБ/с) | CPU шифр./розшифр., с | Пік пам'яті, МіБ | Накладні, Б |",
          "|---|---|---:|---:|---:|---:|---:|"]
    for r in rows:
        md.append(f"| {r['size_label']} | {r['mode']} | {r['enc_s']:.4f} ({r['enc_mbps']:.1f}) | "
                  f"{r['dec_s']:.4f} ({r['dec_mbps']:.1f}) | {r['enc_cpu_s']:.3f} / {r['dec_cpu_s']:.3f} | "
                  f"{max(r['enc_peak_mib'], r['dec_peak_mib']):.2f} | {r['overhead_b']} |")
    with open(os.path.join(outdir, "bench.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")
    chart(rows, os.path.join(outdir, "bench_throughput.png"))


def chart(rows, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    colors = {"gcm": "#257de0", "cbc": "#f47230", "ctr": "#00b894", "gcm-siv": "#f2a600"}
    names = {"gcm": "GCM", "cbc": "CBC+HMAC", "ctr": "CTR+HMAC", "gcm-siv": "GCM-SIV"}
    sizes = [s for s in dict.fromkeys(r["size"] for r in rows) if s >= MIB]
    modes = list(dict.fromkeys(r["mode"] for r in rows))
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.8), sharey=True)
    bw = 0.8 / len(modes)
    for ax, key, title in ((axes[0], "enc_mbps", "Шифрування"), (axes[1], "dec_mbps", "Розшифрування")):
        for i, m in enumerate(modes):
            vals = [next(r[key] for r in rows if r["size"] == s and r["mode"] == m) for s in sizes]
            xs = [j + (i - (len(modes) - 1) / 2) * bw for j in range(len(sizes))]
            bars = ax.bar(xs, vals, width=bw - 0.03, color=colors.get(m), label=names.get(m, m),
                          edgecolor="white", linewidth=1)
            ax.bar_label(bars, labels=[f"{v:.0f}" if s == sizes[-1] else "" for v, s in zip(vals, sizes)],
                         fontsize=8, color="#191919", padding=2)
        ax.set_xticks(range(len(sizes)), [label(s) for s in sizes])
        ax.set_title(title, color="#191919", fontsize=11)
        ax.grid(axis="y", color="#e6e6e6", linewidth=0.8)
        ax.set_axisbelow(True)
        for sp in ("top", "right"):
            ax.spines[sp].set_visible(False)
        for sp in ("left", "bottom"):
            ax.spines[sp].set_color("#999999")
        ax.tick_params(colors="#666666")
    axes[0].set_ylabel("МіБ/с (медіана)", color="#666666")
    axes[1].legend(frameon=False, loc="upper left", fontsize=9)
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", nargs="+", default=["1KB", "1MB", "10MB", "100MB"])
    ap.add_argument("--modes", nargs="+", default=["gcm", "cbc", "ctr", "gcm-siv"])
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--key-bits", type=int, default=256)
    ap.add_argument("--extras", action="store_true", help="довжина ключа, розмір шматка, PBKDF2")
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--out", default="outputs")
    args = ap.parse_args()
    e = env_info()
    print(f"Python {e['python']}, cryptography {e['cryptography']}, {e['openssl']}; {e['cpu']}, "
          f"{e['cores']} ядра, {e['ram_gib']} ГіБ ОЗП; {e['os']}")
    print(f"Режими: {', '.join(args.modes)}; розміри: {', '.join(args.sizes)}; повторів: {args.repeat}; AES-{args.key_bits}")
    rows, extra = run(args)
    write_outputs(rows, extra, args.out)
    print(f"Результати -> {args.out}/bench.csv, bench.md, bench.json, bench_throughput.png")


if __name__ == "__main__":
    sys.exit(main())
