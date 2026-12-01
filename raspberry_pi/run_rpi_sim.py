"""Raspberry Pi SEASHA3 benchmark with thermal and memory telemetry.

Run from the project directory with:
    python -m raspberry_pi.run_rpi_sim
"""

from __future__ import annotations

import argparse
import csv
import platform
import random
import sys
import time
from pathlib import Path

from core.key_schedule import aes_key_schedule, seasha3_key_schedule
from core.modes import SEASHA3_CBC, SEASHA3_ECB
from core.sbox_aes import SBOX, SBoxAESBlockCipher
from core.tbox_aes import FORWARD_TABLES, INVERSE_TABLES, TBoxAESBlockCipher
from desktop_sim.run_desktop_sim import PAPER_SIZES
from raspberry_pi import rpi_monitor


def _benchmark(
    payload: bytes,
    implementation: str,
    mode_name: str,
    key_schedule_name: str = "SEASHA3",
    key_size: int = 16,
) -> dict[str, object]:
    key = bytes(range(key_size))
    round_keys = (
        aes_key_schedule(key)
        if key_schedule_name == "AES"
        else seasha3_key_schedule(key)
    )
    cipher = SBoxAESBlockCipher(round_keys) if implementation == "S-Box" else TBoxAESBlockCipher(round_keys)
    mode = SEASHA3_ECB(cipher) if mode_name == "ECB" else SEASHA3_CBC(cipher)

    with rpi_monitor.timed_section():
        start = time.perf_counter_ns()
        encrypted = mode.encrypt(payload)
        encrypt_ns = time.perf_counter_ns() - start
        start = time.perf_counter_ns()
        recovered = mode.decrypt(encrypted)
        decrypt_ns = time.perf_counter_ns() - start
    if recovered != payload:
        raise RuntimeError(f"{implementation} {mode_name} round-trip failed")

    # Tracemalloc slows allocation-heavy cipher loops, so collect peak Python
    # allocation data in a separate pass rather than perturbing latency.
    rpi_monitor.start_memory_tracking()
    try:
        mode.encrypt(payload)
        traced_peak = rpi_monitor.peak_traced_bytes()
    finally:
        rpi_monitor.stop_memory_tracking()

    return {
        "key_schedule": f"{key_schedule_name}-{key_size * 8}",
        "implementation": f"{implementation} + {mode_name}",
        "encrypt_ms": encrypt_ns / 1_000_000,
        "decrypt_ms": decrypt_ns / 1_000_000,
        "peak_traced_bytes": traced_peak,
        "peak_rss_bytes": rpi_monitor.peak_rss_bytes(),
        "temperature_c": rpi_monitor.read_cpu_temperature_c(),
        "cpu_clock_mhz": rpi_monitor.read_cpu_clock_mhz(),
        "throttled": rpi_monitor.read_throttled_status(),
        "ciphertext_bytes": len(encrypted),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("rpi_results.csv"))
    parser.add_argument("--max-size", type=int, default=4 << 20)
    parser.add_argument("--cooldown-threshold", type=float, default=75.0)
    parser.add_argument("--cooldown-seconds", type=int, default=30)
    args = parser.parse_args()
    if args.max_size < 1 or args.cooldown_seconds < 1:
        parser.error("--max-size and --cooldown-seconds must be positive")

    print(f"Platform: {platform.platform()} ({platform.machine()})")
    if not rpi_monitor.detect_arm():
        print("Warning: this host is not ARM; telemetry may be unavailable.", file=sys.stderr)

    # Report actual Python object storage and the corresponding packed table sizes.
    sbox_object_bytes = sys.getsizeof(SBOX)
    tbox_object_bytes = sum(
        sys.getsizeof(table) + sum(sys.getsizeof(value) for value in table)
        for table in FORWARD_TABLES + INVERSE_TABLES
    )
    print(
        f"Lookup storage: S-box tuple {sbox_object_bytes} B; "
        f"eight T-box tables {tbox_object_bytes} B "
        f"(packed payload sizes: 256 B and 4096 B forward + 4096 B inverse)"
    )

    rows = []
    for size_label, size in PAPER_SIZES:
        if size > args.max_size:
            continue
        payload = random.Random(size).randbytes(size)
        baseline = None
        for key_schedule_name, key_size in (
            ("AES", 16), ("AES", 24), ("AES", 32),
            ("SEASHA3", 16), ("SEASHA3", 24), ("SEASHA3", 32),
        ):
            for implementation, mode in (
                ("S-Box", "ECB"), ("S-Box", "CBC"),
                ("T-Box", "ECB"), ("T-Box", "CBC"),
            ):
                if size >= 4 << 20:
                    rpi_monitor.cooldown_if_hot(
                        threshold_c=args.cooldown_threshold,
                        interval_seconds=args.cooldown_seconds,
                    )
                result = _benchmark(
                    payload,
                    implementation,
                    mode,
                    key_schedule_name,
                    key_size,
                )
                if baseline is None:
                    baseline = result
                result["encrypt_speedup_x"] = baseline["encrypt_ms"] / result["encrypt_ms"]
                result["decrypt_speedup_x"] = baseline["decrypt_ms"] / result["decrypt_ms"]
                row = {"payload_size": size_label, "payload_bytes": size, **result}
                rows.append(row)
                print(
                    f"{size_label:7} {result['key_schedule']:10} "
                    f"{result['implementation']:14} "
                    f"enc {result['encrypt_ms']:10.2f} ms / "
                    f"dec {result['decrypt_ms']:10.2f} ms; "
                    f"speedup enc={result['encrypt_speedup_x']:.2f}x "
                    f"dec={result['decrypt_speedup_x']:.2f}x; "
                    f"temp={result['temperature_c']} C; "
                    f"peak RSS={result['peak_rss_bytes']} B"
                )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    fields = [
        "payload_size", "payload_bytes", "key_schedule", "implementation", "encrypt_ms",
        "decrypt_ms", "encrypt_speedup_x", "decrypt_speedup_x",
        "peak_traced_bytes", "peak_rss_bytes", "temperature_c",
        "cpu_clock_mhz", "throttled", "ciphertext_bytes",
    ]
    with args.output.open("w", newline="", encoding="utf-8") as result_file:
        writer = csv.DictWriter(result_file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Results written to {args.output}")


if __name__ == "__main__":
    main()
