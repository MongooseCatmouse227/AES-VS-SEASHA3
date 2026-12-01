# Raspberry Pi SEASHA3 simulation

This is an experimental, pure-Python implementation intended for comparative
measurement, not production cryptography. Run from the `seasha3_project`
directory on Raspberry Pi OS (64-bit or 32-bit):

```sh
python3 -m unittest desktop_sim.test_suite
python3 -m raspberry_pi.run_rpi_sim
```

The runner records encryption/decryption timings, traced Python allocation
peaks, process peak RSS when `resource` is available, SoC temperature, CPU
frequency, and `vcgencmd get_throttled` status. It pauses for up to five minutes
before payloads of 4 MiB or larger if the readable SoC temperature exceeds
75 C. Override the defaults with `--cooldown-threshold`, `--cooldown-seconds`,
and `--max-size`; output defaults to `rpi_results.csv`.

The CSV separates every payload measurement by `key_schedule`:
`AES-128`, `AES-192`, `AES-256`, `SEASHA3-128`, `SEASHA3-192`, and
`SEASHA3-256`. This provides separate normal-AES and SEASHA3 readings.

For comparison with the paper, the packed lookup payloads are 256 bytes for
one 8-bit S-box and 8192 bytes for eight 32-bit T-tables (four forward and four
inverse). Python tuple/integer object overhead is also printed because it is
the actual memory cost of these pure-Python tables.

## Optional CPU governor pinning

For repeatable measurements, use a stable power supply, close background
workloads, allow the board to reach a stable temperature, and record the
governor/frequency. On Raspberry Pi OS, governor changes generally require
administrator privileges and vary by kernel. If `cpufrequtils` is installed:

```sh
sudo cpufreq-set -g performance
cpufreq-info
```

Restore the previous governor after benchmarking. These commands are optional;
the benchmark does not change system CPU settings.

If installed, `vcgencmd get_throttled` reports current and historical
undervoltage/throttling flags. The utility and sysfs sensor may not exist on
non-Pi hosts, in which case telemetry is recorded as unavailable.

## Security scope

This code is for research and performance comparison only, not production
encryption. The custom key schedule is paper-specific, ECB leaks repeated
blocks, CBC here has no authentication, and table lookups are not constant
time. Do not use it to protect real data.
