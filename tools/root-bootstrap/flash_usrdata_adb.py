#!/usr/bin/env python3
"""Boot MT8516 into RAM-loaded Fastboot via BROM and flash USRDATA UBI image."""

from __future__ import annotations

import argparse
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

EXPECTED_HWCODE = 0x8167

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent

log_f = None


def log(msg: str) -> None:
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    if log_f is not None and not log_f.closed:
        log_f.write(line + "\n")
        log_f.flush()


def has_brom_usb() -> bool:
    if sys.platform != "win32":
        return True
    p = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match 'VID_0E8D&PID_0003' } | Select-Object -ExpandProperty InstanceId",
        ],
        capture_output=True,
        text=True,
    )
    return bool(p.stdout.strip())


def list_mtk_usb() -> str:
    if sys.platform != "win32":
        return ""
    p = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match 'VID_0E8D|VID_18D1' } | Select-Object Status, Class, FriendlyName, InstanceId | Format-List",
        ],
        capture_output=True,
        text=True,
    )
    return p.stdout.strip()


def checksum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    chk = 0
    for (v,) in struct.iter_unpack("<H", data):
        chk ^= v
    return chk & 0xFFFF


def send_da_raw(pl, addr: int, data: bytes) -> bool:
    if len(data) % 2:
        data += b"\x00"
    chk = checksum16(data)
    if not pl.echo(b"\xd7"):
        return False
    if not pl.echo(addr):
        return False
    if not pl.echo(len(data)):
        return False
    if not pl.echo(0):
        return False
    if pl.rword() >= 0x1000:
        return False
    for i in range(0, len(data), 0x1000):
        pl.usbwrite(data[i : i + 0x1000])
    dev_chk = pl.rword()
    st2 = pl.rword()
    log(f"SEND_DA chk host=0x{chk:04x} dev=0x{dev_chk:04x} st=0x{st2:04x}")
    return dev_chk == chk and st2 < 0x1000


def jump_da_ex64(pl, addr: int) -> bool:
    if not pl.echo(b"\xde"):
        return False
    if not pl.echo(addr):
        return False
    if not pl.echo(b"\x01"):
        return False
    if pl.rword() >= 0x1000:
        return False
    if not pl.echo(b"\x64"):
        return False
    st2 = pl.rword()
    log(f"JUMP_DA_EX st2=0x{st2:04x}")
    return st2 < 0x1000


def run_cmd(args, timeout: int = 60):
    log(f"RUN: {' '.join(args)}")
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    out = (p.stdout.strip() + "\n" + p.stderr.strip()).strip()
    log(f"RC={p.returncode}\n{out}")
    return p.returncode, out


def verify_brom_hwcode(hwcode: int) -> None:
    if hwcode != EXPECTED_HWCODE:
        raise ValueError(
            f"Unsupported MediaTek SoC: got hwcode=0x{hwcode:04x}, "
            f"expected 0x{EXPECTED_HWCODE:04x} (MT8516 / MT8167). "
            "Refusing to write registers or upload lk.bin."
        )


def parse_device_lines(stdout: str, *, skip_header: bool = False) -> list[tuple[str, str]]:
    lines = stdout.splitlines()[1:] if skip_header else stdout.splitlines()
    devices: list[tuple[str, str]] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("List of devices"):
            continue
        parts = stripped.split()
        if len(parts) >= 2:
            devices.append((parts[0], parts[1]))
    return devices


def select_device_serial(
    devices: list[tuple[str, str]],
    *,
    expected_serial: str | None = None,
    required_state: str | None = None,
    tool_name: str = "device",
    serial_flag: str = "--serial",
) -> str | None:
    if required_state is not None:
        matched = [serial for serial, state in devices if state == required_state]
    else:
        matched = [
            serial
            for serial, state in devices
            if state not in ("offline", "unauthorized")
        ]

    if expected_serial is not None:
        return expected_serial if expected_serial in matched else None

    if len(matched) > 1:
        raise RuntimeError(
            f"Multiple {tool_name} devices attached ({', '.join(matched)}). "
            f"Disconnect other devices or pass {serial_flag} <SERIAL> to avoid flashing the wrong device."
        )
    if len(matched) == 1:
        return matched[0]
    return None


def resolve_tool(name_or_path: str) -> str:
    found = shutil.which(name_or_path)
    if found:
        return found
    p = Path(name_or_path)
    if p.is_file():
        return str(p)
    raise FileNotFoundError(
        f"Executable not found: {name_or_path}. "
        "Install Android SDK Platform-Tools or pass the explicit path."
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="RAM-boot MT8516 Fastboot via BROM and flash USRDATA UBI image."
    )
    parser.add_argument(
        "--ubi",
        type=Path,
        required=True,
        help="Path to USRDATA UBI image (e.g. userdata_persistent.ubi or backup USRDATA.bin)",
    )
    parser.add_argument(
        "--lk",
        type=Path,
        required=True,
        help="Path to MT8516 RAM-boot Fastboot lk.bin",
    )
    parser.add_argument(
        "--mtkclient",
        type=Path,
        default=REPO_ROOT / "mtkclient",
        help="Path to cloned bkerler/mtkclient directory (default: ./mtkclient)",
    )
    parser.add_argument(
        "--fastboot",
        default="fastboot",
        help="Path or command name for fastboot (default: fastboot in PATH)",
    )
    parser.add_argument(
        "--adb",
        default="adb",
        help="Path or command name for adb (default: adb in PATH)",
    )
    parser.add_argument(
        "--serial",
        default=None,
        help="Target ADB device serial (passed as adb -s <serial>; required if multiple ADB devices are attached)",
    )
    parser.add_argument(
        "--fastboot-serial",
        default=None,
        help="Target Fastboot device serial (passed as fastboot -s <serial>; required if multiple Fastboot devices are attached)",
    )
    parser.add_argument(
        "--wait-timeout",
        type=int,
        default=180,
        help="Seconds to wait for BROM USB connection (default: 180)",
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=REPO_ROOT / "flash_usrdata_adb.log",
        help="Log file path (default: ./flash_usrdata_adb.log)",
    )
    return parser.parse_args()


def main() -> int:
    global log_f
    args = parse_args()

    if not args.ubi.is_file():
        raise FileNotFoundError(f"Missing USRDATA image: {args.ubi}")
    if not args.lk.is_file():
        raise FileNotFoundError(f"Missing lk.bin: {args.lk}")
    if not args.mtkclient.is_dir():
        raise FileNotFoundError(
            f"Missing mtkclient directory: {args.mtkclient}\n"
            "Clone it first: git clone https://github.com/bkerler/mtkclient.git"
        )

    fastboot_exe = resolve_tool(args.fastboot)
    adb_exe = resolve_tool(args.adb)

    sys.path.insert(0, str(args.mtkclient))
    from mtkclient.config.mtk_config import MtkConfig
    from mtkclient.Library.mtk_class import Mtk

    args.log.parent.mkdir(parents=True, exist_ok=True)
    log_f = open(args.log, "w", encoding="utf-8")

    try:
        log(f"=== Flash USRDATA ({args.ubi.name}) via RAM-booted Fastboot ===")
        log(f"Image ready: {args.ubi} ({args.ubi.stat().st_size} bytes)")

        if sys.platform == "win32":
            if has_brom_usb():
                log("Existing 0E8D:0003 detected. Waiting for UNPLUG...")
                t0 = time.time()
                while has_brom_usb():
                    if time.time() - t0 > args.wait_timeout:
                        log("TIMEOUT waiting for unplug.")
                        return 1
                    time.sleep(0.3)
                time.sleep(0.5)

            log(f"Waiting for NEW 0E8D:0003 BROM connection (up to {args.wait_timeout}s)...")
            t0 = time.time()
            while not has_brom_usb():
                if time.time() - t0 > args.wait_timeout:
                    log("TIMEOUT waiting for BROM plug-in.")
                    return 1
                time.sleep(0.2)
            time.sleep(0.3)

        cfg = MtkConfig(loglevel=30)
        mtk = Mtk(config=cfg, loglevel=30)
        if not mtk.preloader.init(display=False):
            log("ERR: BROM handshake failed.")
            return 1
        log(f"BROM OK: hwcode=0x{mtk.config.hwcode:x} hwver=0x{mtk.config.hwver:x}")
        try:
            verify_brom_hwcode(mtk.config.hwcode)
        except ValueError as e:
            log(f"ERR: {e}")
            mtk.port.close()
            return 1

        # Force iFLYOS lk.bin into Fastboot (0x204330 checks WDT_NONRST_REG 0x10007024 bit 2)
        # so the speaker enters Fastboot reliably even if Vol+/Vol- are released early.
        try:
            cur_nr = mtk.preloader.read32(0x10007024)
            cur_val = cur_nr[0] if isinstance(cur_nr, list) and cur_nr else (cur_nr if isinstance(cur_nr, int) else 0)
            ok_fb = mtk.preloader.write32(0x10007024, (cur_val | 0x4))
            log(f"Set WDT_NONRST_REG (0x10007024) fastboot flag: cur=0x{cur_val:x} ok={ok_fb}")
        except Exception as e:
            log(f"WARN: Could not set 0x10007024 fastboot flag: {e}")

        lk_data = args.lk.read_bytes()
        if not send_da_raw(mtk.preloader, 0x201000, lk_data):
            log("ERR: send_da_raw failed.")
            mtk.port.close()
            return 1
        if not jump_da_ex64(mtk.preloader, 0x201000):
            log("ERR: jump_da_ex64 failed.")
            mtk.port.close()
            return 1
        mtk.port.close()

        log("Waiting for Fastboot device (up to 15s)...")
        fb_serial: str | None = None
        for sec in range(1, 16):
            time.sleep(1)
            try:
                r = subprocess.run([fastboot_exe, "devices"], capture_output=True, text=True, timeout=15)
            except subprocess.TimeoutExpired:
                log(f"WARN: fastboot devices timed out at +{sec}s")
                continue
            try:
                fb_serial = select_device_serial(
                    parse_device_lines(r.stdout),
                    expected_serial=args.fastboot_serial,
                    tool_name="fastboot",
                    serial_flag="--fastboot-serial",
                )
            except RuntimeError as e:
                log(f"ERR: {e}")
                return 1
            if fb_serial is not None:
                log(f"FASTBOOT READY at +{sec}s: {fb_serial}")
                break
            if sec in (4, 8):
                log(f"USB state at +{sec}s:\n{list_mtk_usb() or '(none)'}")
        if fb_serial is None:
            log("ERR: Fastboot did not appear.\n" + list_mtk_usb())
            return 1

        rc, _ = run_cmd([fastboot_exe, "-s", fb_serial, "erase", "USRDATA"], timeout=30)
        if rc != 0:
            log("ERR: fastboot erase USRDATA failed! Stopping.")
            return 1

        rc, _ = run_cmd([fastboot_exe, "-s", fb_serial, "flash", "USRDATA", str(args.ubi)], timeout=90)
        if rc != 0:
            log("ERR: fastboot flash USRDATA failed! Stopping.")
            return 1

        log("USRDATA flashed cleanly! Rebooting speaker into normal Linux OS...")
        rc, _ = run_cmd([fastboot_exe, "-s", fb_serial, "reboot"], timeout=15)
        if rc != 0:
            log(f"ERR: fastboot reboot failed (rc={rc})!")
            return 1

        log("Waiting up to 90s for normal Linux boot & USB ADB/RNDIS enumeration...")
        adb_serial: str | None = None
        for sec in range(2, 92, 2):
            time.sleep(2)
            try:
                r = subprocess.run([adb_exe, "devices"], capture_output=True, text=True, timeout=15)
            except subprocess.TimeoutExpired:
                log(f"WARN: adb devices timed out at +{sec}s")
                continue
            try:
                adb_serial = select_device_serial(
                    parse_device_lines(r.stdout, skip_header=True),
                    expected_serial=args.serial,
                    required_state="device",
                    tool_name="adb",
                    serial_flag="--serial",
                )
            except RuntimeError as e:
                log(f"ERR: {e}")
                return 1
            if adb_serial is not None:
                log(f"ADB DEVICE DETECTED at +{sec}s: {adb_serial}")
                break
            if sec in (16, 30, 60, 90):
                log(f"USB scan at +{sec}s:\n{list_mtk_usb() or '(none)'}")

        if adb_serial is None:
            log(
                "ERR: ADB device did not appear within 90s after fastboot reboot "
                "(check USB scan above for 0E8D:2005 driver status)."
            )
            return 1

        time.sleep(1)
        rc, _ = run_cmd(
            [
                adb_exe,
                "-s",
                adb_serial,
                "shell",
                "(/bin/busybox id || id || whoami); uname -a; "
                "(cat /etc/os-release 2>/dev/null || cat /etc/version 2>/dev/null || true); "
                "df -h; free -m",
            ],
            timeout=20,
        )
        if rc != 0:
            log(f"ERR: Post-flash ADB verification command failed (rc={rc}).")
            return 1
        return 0
    finally:
        if log_f is not None:
            log_f.close()
            log_f = None


if __name__ == "__main__":
    raise SystemExit(main())
