"""Best-effort Raspberry Pi CPU, throttling, and process-memory telemetry."""

from __future__ import annotations

import gc
import platform
import subprocess
import time
import tracemalloc
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

try:
    import resource
except ImportError:  # resource is not available on Windows
    resource = None


def detect_arm() -> bool:
    machine = platform.machine().lower()
    return machine.startswith(("arm", "aarch64"))


def read_cpu_temperature_c() -> float | None:
    temperature_file = Path("/sys/class/thermal/thermal_zone0/temp")
    try:
        raw = int(temperature_file.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return None
    return raw / 1000.0 if raw > 1000 else float(raw)


def read_throttled_status() -> str:
    try:
        result = subprocess.run(
            ["vcgencmd", "get_throttled"],
            check=True,
            capture_output=True,
            text=True,
            timeout=3,
        )
    except FileNotFoundError:
        return "unavailable"
    except subprocess.SubprocessError as error:
        return f"error: {error}"
    return result.stdout.strip()


def read_cpu_clock_mhz() -> float | None:
    clock_file = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq")
    try:
        return int(clock_file.read_text(encoding="ascii").strip()) / 1000.0
    except (OSError, ValueError):
        return None


def peak_rss_bytes() -> int | None:
    if resource is None:
        return None
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # Linux reports KiB; macOS reports bytes. Raspberry Pi OS is Linux.
    return int(usage * 1024 if platform.system() == "Linux" else usage)


@contextmanager
def timed_section() -> Iterator[None]:
    """Disable cyclic GC only during the measured section, restoring its state."""
    was_enabled = gc.isenabled()
    if was_enabled:
        gc.disable()
    try:
        yield
    finally:
        if was_enabled:
            gc.enable()


def cooldown_if_hot(
    threshold_c: float = 75.0,
    interval_seconds: int = 30,
    max_wait_seconds: int = 300,
) -> None:
    """Pause up to max_wait_seconds while a readable SoC temperature is high."""
    waited = 0
    while waited < max_wait_seconds:
        temperature = read_cpu_temperature_c()
        if temperature is None or temperature <= threshold_c:
            return
        print(f"SoC at {temperature:.1f} C; cooling down for {interval_seconds}s")
        time.sleep(interval_seconds)
        waited += interval_seconds
    temperature = read_cpu_temperature_c()
    if temperature is not None and temperature > threshold_c:
        print(f"Cooldown limit reached at {temperature:.1f} C; continuing benchmark")


def start_memory_tracking() -> None:
    if not tracemalloc.is_tracing():
        tracemalloc.start()
    tracemalloc.reset_peak()


def peak_traced_bytes() -> int:
    if not tracemalloc.is_tracing():
        return 0
    return tracemalloc.get_traced_memory()[1]


def stop_memory_tracking() -> None:
    if tracemalloc.is_tracing():
        tracemalloc.stop()
