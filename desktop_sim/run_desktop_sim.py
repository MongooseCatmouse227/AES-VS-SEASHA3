"""Desktop SEASHA3 benchmark runner.

Run from the project directory with:
    python -m desktop_sim.run_desktop_sim
"""

from __future__ import annotations

import argparse
import csv
import platform
import random
import time
from pathlib import Path

from core.key_schedule import aes_key_schedule, seasha3_key_schedule
from core.modes import SEASHA3_CBC, SEASHA3_ECB
from core.sbox_aes import SBoxAESBlockCipher
from core.tbox_aes import TBoxAESBlockCipher

PAPER_SIZES = (
    ("1 KB", 1 << 10), ("2 KB", 2 << 10), ("4 KB", 4 << 10),
    ("8 KB", 8 << 10), ("16 KB", 16 << 10), ("32 KB", 32 << 10),
    ("64 KB", 64 << 10), ("128 KB", 128 << 10), ("256 KB", 256 << 10),
    ("512 KB", 512 << 10), ("1 MB", 1 << 20), ("2 MB", 2 << 20),
    ("4 MB", 4 << 20),
)


def _time_key_schedules(iterations: int) -> list[dict[str, object]]:
    rows = []
    for label, factory, key in (
        ("AES-128", aes_key_schedule, bytes(range(16))),
        ("AES-192", aes_key_schedule, bytes(range(24))),
        ("AES-256", aes_key_schedule, bytes(range(32))),
        ("SEASHA3-128", seasha3_key_schedule, bytes(range(16))),
        ("SEASHA3-192", seasha3_key_schedule, bytes(range(24))),
        ("SEASHA3-256", seasha3_key_schedule, bytes(range(32))),
    ):
        start = time.perf_counter_ns()
        for _ in range(iterations):
            factory(key)
        elapsed = time.perf_counter_ns() - start
        rows.append({
            "schedule": label,
            "iterations": iterations,
            "total_ms": elapsed / 1_000_000,
            "average_us": elapsed / iterations / 1_000,
        })
    return rows


def _benchmark(
    payload: bytes,
    key: bytes,
    name: str,
    mode_name: str,
    key_schedule_name: str = "SEASHA3",
) -> dict[str, object]:
    if key_schedule_name == "AES":
        subkeys = aes_key_schedule(key)
    else:
        subkeys = seasha3_key_schedule(key)
    cipher = SBoxAESBlockCipher(subkeys) if name == "S-Box" else TBoxAESBlockCipher(subkeys)
    mode = SEASHA3_ECB(cipher) if mode_name == "ECB" else SEASHA3_CBC(cipher)

    start = time.perf_counter_ns()
    encrypted = mode.encrypt(payload)
    encryption_ns = time.perf_counter_ns() - start
    start = time.perf_counter_ns()
    recovered = mode.decrypt(encrypted)
    decryption_ns = time.perf_counter_ns() - start
    if recovered != payload:
        raise RuntimeError(f"{name} {mode_name} round-trip failed")
    return {
        "key_schedule": f"{key_schedule_name}-{len(key) * 8}",
        "implementation": f"{name} + {mode_name}",
        "encrypt_ms": encryption_ns / 1_000_000,
        "decrypt_ms": decryption_ns / 1_000_000,
        "encrypt_mib_s": len(payload) / (encryption_ns / 1_000_000_000) / (1 << 20),
        "decrypt_mib_s": len(payload) / (decryption_ns / 1_000_000_000) / (1 << 20),
        "ciphertext_bytes": len(encrypted),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key-iterations", type=int, default=10_000)
    parser.add_argument("--output", type=Path, default=Path("desktop_results.csv"))
    parser.add_argument(
        "--max-size",
        type=int,
        default=4 << 20,
        help="largest payload in bytes (defaults to 4 MB)",
    )
    args = parser.parse_args()
    if args.key_iterations < 1 or args.max_size < 1:
        parser.error("--key-iterations and --max-size must be positive")

    print(f"Desktop benchmark: {platform.platform()} ({platform.machine()})")
    print(f"Subkey schedule timings, {args.key_iterations:,} iterations each")
    key_rows = _time_key_schedules(args.key_iterations)
    for row in key_rows:
        print(
            f"{row['schedule']:14} {row['average_us']:10.2f} us/key "
            f"({row['total_ms']:.1f} ms total)"
        )

    benchmark_rows = []
    for size_label, size in PAPER_SIZES:
        if size > args.max_size:
            continue
        payload = random.Random(size).randbytes(size)
        baseline = None
        for key_schedule_name, key_size in (
            ("AES", 16), ("AES", 24), ("AES", 32),
            ("SEASHA3", 16), ("SEASHA3", 24), ("SEASHA3", 32),
        ):
            key = bytes(range(key_size))
            for implementation, mode in (
                ("S-Box", "ECB"), ("S-Box", "CBC"),
                ("T-Box", "ECB"), ("T-Box", "CBC"),
            ):
                row = _benchmark(
                    payload,
                    key,
                    implementation,
                    mode,
                    key_schedule_name,
                )
                if baseline is None:
                    baseline = row
                row["encrypt_speedup_x"] = baseline["encrypt_ms"] / row["encrypt_ms"]
                row["decrypt_speedup_x"] = baseline["decrypt_ms"] / row["decrypt_ms"]
                row["payload_size"] = size_label
                row["payload_bytes"] = size
                benchmark_rows.append(row)
                print(
                    f"{size_label:7} {row['key_schedule']:10} "
                    f"{row['implementation']:14} "
                    f"enc {row['encrypt_ms']:10.2f} ms / "
                    f"dec {row['decrypt_ms']:10.2f} ms; "
                    f"speedup enc={row['encrypt_speedup_x']:.2f}x "
                    f"dec={row['decrypt_speedup_x']:.2f}x"
                )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as result_file:
        fields = [
            "payload_size", "payload_bytes", "key_schedule", "implementation", "encrypt_ms",
            "decrypt_ms", "encrypt_mib_s", "decrypt_mib_s", "encrypt_speedup_x",
            "decrypt_speedup_x", "ciphertext_bytes",
        ]
        writer = csv.DictWriter(result_file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(benchmark_rows)
    key_output = args.output.with_name(f"{args.output.stem}_key_schedules.csv")
    with key_output.open("w", newline="", encoding="utf-8") as result_file:
        writer = csv.DictWriter(result_file, fieldnames=key_rows[0].keys())
        writer.writeheader()
        writer.writerows(key_rows)
    print(f"Results written to {args.output} and {key_output}")


if __name__ == "__main__":
    main()
