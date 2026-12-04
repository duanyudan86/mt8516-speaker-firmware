#!/usr/bin/env python3
"""One-click DingDong mini2 (LS-TOP2 / MT8516) backup, hardware gate, and 2018 baseline setup wizard."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
BASELINE_DIR = REPO_ROOT / "firmware" / "2018_baseline"
MANIFEST_PATH = BASELINE_DIR / "manifest.json"
# mtd10 (USRDATA) has 153 PEBs (19.125 MiB) for a 129-LEB UBIFS volume; allow
# normal SLC factory bad blocks while still rejecting failing/worn NAND.
MAX_MTD10_BAD_PEBS = 8
REQUIRED_PARTITIONS = (
    "pgpt.bin",
    "UBOOT.bin",
    "NVRAM.bin",
    "BOOTIMG1.bin",
    "BOOTIMG2.bin",
    "SEC_RO.bin",
    "MISC.bin",
    "TEE1.bin",
    "TEE2.bin",
    "ROOTFS1.bin",
    "ROOTFS2.bin",
    "USRDATA.bin",
    "BMT_RSV.bin",
)


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sh_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def resolve_tool(name_or_path: str) -> str:
    found = shutil.which(name_or_path)
    if found:
        return found
    p = Path(name_or_path)
    if p.is_file():
        return str(p)
    raise FileNotFoundError(
        f"Executable not found: {name_or_path}. Install Android SDK Platform-Tools or pass --adb/--fastboot."
    )


def load_and_verify_manifest() -> dict:
    if not MANIFEST_PATH.is_file():
        raise FileNotFoundError(f"Missing baseline manifest: {MANIFEST_PATH}")
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    for name, meta in manifest["files"].items():
        p = BASELINE_DIR / name
        if not p.is_file():
            raise FileNotFoundError(f"Missing baseline file: {p}")
        actual_size = p.stat().st_size
        if actual_size != meta["size"]:
            raise ValueError(f"Size mismatch for {name}: got {actual_size}, expected {meta['size']}")
        actual_sha = sha256_file(p)
        if actual_sha != meta["sha256"]:
            raise ValueError(f"SHA256 mismatch for {name}: got {actual_sha}, expected {meta['sha256']}")
    log(f"Baseline manifest OK ({len(manifest['files'])} files verified).")
    return manifest


def find_partitions_dir(backup_dir: Path) -> Path:
    for cand in (backup_dir / "extracted" / "partitions", backup_dir / "partitions"):
        if cand.is_dir():
            return cand
    raise FileNotFoundError(
        f"Could not find extracted partitions/ inside {backup_dir} "
        "(checked extracted/partitions and partitions)"
    )


def verify_hardware_backup(backup_dir: Path, manifest: dict) -> dict:
    part_dir = find_partitions_dir(backup_dir)
    missing = [name for name in REQUIRED_PARTITIONS if not (part_dir / name).is_file()]
    if missing:
        raise FileNotFoundError(f"Backup incomplete in {part_dir}; missing: {', '.join(missing)}")

    uboot_path = part_dir / "UBOOT.bin"
    prefix_len = int(manifest["expected_uboot_prefix_len"])
    expected_uboot_sha = manifest["expected_uboot_prefix_sha256"]
    uboot_data = uboot_path.read_bytes()
    if len(uboot_data) < prefix_len:
        raise ValueError(f"UBOOT.bin too short ({len(uboot_data)} < {prefix_len})")
    actual_uboot_sha = hashlib.sha256(uboot_data[:prefix_len]).hexdigest()
    if actual_uboot_sha != expected_uboot_sha:
        raise RuntimeError(
            "HARDWARE / BOOTLOADER GATE FAILED!\n"
            f"  UBOOT[:0x{prefix_len:x}] SHA256 = {actual_uboot_sha}\n"
            f"  Expected                       = {expected_uboot_sha}\n"
            "This device uses a different UBOOT/RSA public key; refusing to flash."
        )

    misc_data = (part_dir / "MISC.bin").read_bytes()
    slot_num = int.from_bytes(misc_data[:4], "little") if len(misc_data) >= 4 else -1
    slot_label = "Slot A" if slot_num == 0 else ("Slot B" if slot_num == 1 else f"Unknown (0x{slot_num:x})")

    def matches_trimmed(part_name: str, expected_sha: str, expected_len: int) -> bool:
        raw = (part_dir / part_name).read_bytes()
        if len(raw) < expected_len:
            return False
        if hashlib.sha256(raw[:expected_len]).hexdigest() != expected_sha:
            return False
        return all(b == 0xFF for b in raw[expected_len:])

    tee1_meta = manifest["files"]["TEE1_2018.bin"]
    boot1_meta = manifest["files"]["BOOTIMG1_2018.bin"]
    rootfs1_meta = manifest["uncompressed"]["ROOTFS1_2018.bin"]

    on_2018_slot_a = (
        slot_num == 0
        and matches_trimmed("TEE1.bin", tee1_meta["sha256"], tee1_meta["size"])
        and matches_trimmed("BOOTIMG1.bin", boot1_meta["sha256"], boot1_meta["size"])
        and matches_trimmed("ROOTFS1.bin", rootfs1_meta["sha256"], rootfs1_meta["size"])
    )

    log(f"Hardware gate PASSED! Compatible LS-TOP2 UBOOT + RSA-2048 key verified ({part_dir}).")
    log(f"Current backup state: Active={slot_label}, AlignedTo2018SlotA={on_2018_slot_a}")
    return {
        "part_dir": str(part_dir),
        "active_slot": slot_label,
        "already_2018_slot_a": on_2018_slot_a,
    }


def run_step(cmd: list[str], desc: str) -> None:
    log(f"=== {desc} ===")
    proc = subprocess.run(cmd)
    if proc.returncode != 0:
        raise RuntimeError(f"{desc} failed with exit code {proc.returncode}")


def adb_base_cmd(adb_exe: str, serial: str | None = None) -> list[str]:
    if serial:
        return [adb_exe, "-s", serial]
    return [adb_exe]


def list_adb_devices(adb_exe: str, timeout: int = 10) -> list[tuple[str, str]]:
    p = subprocess.run(
        [adb_exe, "devices"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    devices: list[tuple[str, str]] = []
    for line in p.stdout.splitlines()[1:]:
        parts = line.strip().split()
        if len(parts) >= 2:
            devices.append((parts[0], parts[1]))
    return devices


def adb_capture(
    adb_exe: str,
    shell_cmd: str,
    timeout: int = 30,
    serial: str | None = None,
) -> tuple[int, str]:
    p = subprocess.run(
        [*adb_base_cmd(adb_exe, serial), "shell", shell_cmd],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    out = (p.stdout + ("\n" + p.stderr if p.stderr else "")).strip()
    return p.returncode, out


def adb_push(
    adb_exe: str,
    local_path: Path,
    remote_path: str,
    timeout: int = 120,
    serial: str | None = None,
) -> None:
    p = subprocess.run(
        [*adb_base_cmd(adb_exe, serial), "push", str(local_path), remote_path],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    if p.returncode != 0:
        raise RuntimeError(f"adb push {local_path} -> {remote_path} failed:\n{p.stdout}\n{p.stderr}")


def wait_for_adb(adb_exe: str, timeout_s: int = 90, serial: str | None = None) -> str:
    target_desc = f"ADB device {serial}" if serial else "ADB device"
    log(f"Waiting up to {timeout_s}s for {target_desc}...")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            devices = list_adb_devices(adb_exe, timeout=10)
        except Exception:
            time.sleep(2)
            continue

        online = [dev_serial for dev_serial, state in devices if state == "device"]
        if serial is not None:
            if serial not in online:
                time.sleep(2)
                continue
            candidate = serial
        else:
            if len(online) > 1:
                raise RuntimeError(
                    f"Multiple ADB devices attached ({', '.join(online)}). "
                    "Disconnect other devices or pass --serial <SERIAL> to avoid flashing the wrong device."
                )
            if not online:
                time.sleep(2)
                continue
            candidate = online[0]

        try:
            rc, uid_out = adb_capture(adb_exe, "/bin/busybox id || id", timeout=10, serial=candidate)
            if rc == 0 and "uid=0" in uid_out:
                log(f"ADB ready: {candidate} ({uid_out.splitlines()[0]})")
                return candidate
        except Exception:
            pass
        time.sleep(2)
    raise TimeoutError(f"Timed out after {timeout_s}s waiting for Root {target_desc}.")


def wait_for_adb_disconnect(
    adb_exe: str,
    timeout_s: int = 20,
    serial: str | None = None,
) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            online = [dev_serial for dev_serial, state in list_adb_devices(adb_exe, timeout=5) if state == "device"]
            if serial is not None:
                if serial not in online:
                    return
            elif not online:
                return
        except Exception:
            return
        time.sleep(1)


def parse_boot_slot_info(info: str) -> tuple[str | None, str, str]:
    """Parse 'cmdline --- uname -v [--- ubi0/mtd_num]' output into (cmdline_mtd, uname_v, ubi0_mtd)."""
    parts = info.split("---")
    cmdline = parts[0] if len(parts) >= 1 else ""
    uname_v = parts[1].strip() if len(parts) >= 2 else ""
    ubi0_mtd = parts[2].strip() if len(parts) >= 3 else ""
    match = re.search(r"(?:^|\s)ubi\.mtd=(\d+)(?:,|\s|$)", cmdline)
    cmdline_mtd = match.group(1) if match else None
    return cmdline_mtd, uname_v, ubi0_mtd


def align_slot_a_to_2018(
    adb_exe: str,
    manifest: dict,
    serial: str | None = None,
    explicit_serial: str | None = None,
) -> str | None:
    probe_cmd = (
        "cat /proc/cmdline; echo ---; uname -v; echo ---; "
        "cat /sys/class/ubi/ubi0/mtd_num 2>/dev/null || true"
    )
    rc, info = adb_capture(adb_exe, probe_cmd, timeout=15, serial=serial)
    if rc != 0:
        raise RuntimeError(f"Failed to inspect active rootfs/boot slot on device (rc={rc}):\n{info}")

    cmdline_mtd, uname_v, ubi0_mtd = parse_boot_slot_info(info)
    if cmdline_mtd == "8" and "2018" in uname_v:
        if ubi0_mtd and ubi0_mtd != "8":
            raise RuntimeError(
                f"Inconsistent Slot A state: /proc/cmdline has ubi.mtd=8, but ubi0 is attached to mtd{ubi0_mtd}."
            )
        log("Speaker is already running 2018 Factory Kernel on Slot A (ubi.mtd=8).")
        return serial

    if cmdline_mtd == "8" or ubi0_mtd == "8":
        raise RuntimeError(
            "REFUSED TO FLASH /dev/mtd8 LIVE!\n"
            f"  Active /proc/cmdline ubi.mtd = {cmdline_mtd or 'unknown'}\n"
            f"  Active ubi0 mtd_num          = {ubi0_mtd or 'unknown'}\n"
            f"  Running kernel (uname -v)    = {uname_v or 'unknown'}\n"
            "Slot A (/dev/mtd8) is currently the LIVE mounted '/' root filesystem running a non-2018 kernel.\n"
            "Overwriting /dev/mtd8 while booted from it will immediately brick the device.\n"
            "Next step: boot the speaker into Slot B (ubi.mtd=9) first (verify Slot B contains valid stock firmware "
            "in your NAND backup before switching MISC), confirm ubi.mtd=9, and then re-run Slot A alignment."
        )

    if cmdline_mtd != "9" or (ubi0_mtd and ubi0_mtd != "9"):
        raise RuntimeError(
            "REFUSED TO ALIGN SLOT A: expected active Slot B (ubi.mtd=9) before flashing /dev/mtd8.\n"
            f"  Observed cmdline ubi.mtd = {cmdline_mtd or 'missing'}\n"
            f"  Observed ubi0 mtd_num    = {ubi0_mtd or 'missing'}\n"
            f"  Raw probe output:\n{info}"
        )

    log("Confirmed Slot B is active (ubi.mtd=9); safely aligning INACTIVE Slot A (TEE1/BOOTIMG1/ROOTFS1) + MISC...")
    with tempfile.TemporaryDirectory(prefix="dd_2018_") as tmp:
        tmp_dir = Path(tmp)
        rootfs_raw = tmp_dir / "ROOTFS1_2018.bin"
        log("Decompressing ROOTFS1_2018.bin.gz...")
        with gzip.open(BASELINE_DIR / "ROOTFS1_2018.bin.gz", "rb") as fi, rootfs_raw.open("wb") as fo:
            shutil.copyfileobj(fi, fo)

        expected_rootfs = manifest["uncompressed"]["ROOTFS1_2018.bin"]
        actual_rootfs_sha = sha256_file(rootfs_raw)
        if rootfs_raw.stat().st_size != expected_rootfs["size"] or actual_rootfs_sha != expected_rootfs["sha256"]:
            raise RuntimeError("Decompressed ROOTFS1_2018.bin verification failed.")

        adb_push(adb_exe, BASELINE_DIR / "mtd_flasher", "/tmp/mtd_flasher", serial=serial)
        rc, _ = adb_capture(adb_exe, "chmod +x /tmp/mtd_flasher", timeout=10, serial=serial)
        if rc != 0:
            raise RuntimeError("Failed to chmod /tmp/mtd_flasher")

        def push_verify_and_flash(local_file: Path, remote_file: str, mtd_dev: str, expected_sha: str) -> None:
            adb_push(adb_exe, local_file, remote_file, timeout=180, serial=serial)
            rc_h, hash_out = adb_capture(
                adb_exe, f"/bin/busybox sha256sum {remote_file}", timeout=60, serial=serial
            )
            if rc_h != 0 or expected_sha not in hash_out:
                raise RuntimeError(f"On-device SHA256 mismatch for {remote_file} (rc={rc_h}): {hash_out}")
            log(f"Flashing {local_file.name} -> {mtd_dev} (with page readback verify)...")
            rc_f, flash_out = adb_capture(
                adb_exe, f"/tmp/mtd_flasher {mtd_dev} {remote_file}", timeout=240, serial=serial
            )
            log(flash_out)
            if rc_f != 0 or "OK: written_bytes=" not in flash_out:
                raise RuntimeError(f"mtd_flasher failed on {mtd_dev}; MISC untouched so Slot B stays safe.")

        push_verify_and_flash(
            BASELINE_DIR / "TEE1_2018.bin",
            "/tmp/TEE1_2018.bin",
            "/dev/mtd6",
            manifest["files"]["TEE1_2018.bin"]["sha256"],
        )
        adb_capture(adb_exe, "rm -f /tmp/TEE1_2018.bin", timeout=10, serial=serial)

        push_verify_and_flash(
            BASELINE_DIR / "BOOTIMG1_2018.bin",
            "/tmp/BOOTIMG1_2018.bin",
            "/dev/mtd2",
            manifest["files"]["BOOTIMG1_2018.bin"]["sha256"],
        )
        adb_capture(adb_exe, "rm -f /tmp/BOOTIMG1_2018.bin", timeout=10, serial=serial)

        push_verify_and_flash(
            rootfs_raw,
            "/tmp/ROOTFS1_2018.bin",
            "/dev/mtd8",
            expected_rootfs["sha256"],
        )
        adb_capture(adb_exe, "rm -f /tmp/ROOTFS1_2018.bin", timeout=10, serial=serial)

        push_verify_and_flash(
            BASELINE_DIR / "MISC_2018.bin",
            "/tmp/MISC_2018.bin",
            "/dev/mtd5",
            manifest["files"]["MISC_2018.bin"]["sha256"],
        )
        adb_capture(adb_exe, "rm -f /tmp/MISC_2018.bin /tmp/mtd_flasher", timeout=10, serial=serial)

    log("Slot A alignment complete! Rebooting into 2018 Factory Baseline...")
    try:
        adb_capture(adb_exe, "sync && reboot", timeout=10, serial=serial)
    except Exception:
        pass
    wait_for_adb_disconnect(adb_exe, timeout_s=15, serial=serial)
    time.sleep(8)
    post_serial = wait_for_adb(adb_exe, timeout_s=90, serial=explicit_serial)

    rc_post, post_info = adb_capture(adb_exe, probe_cmd, timeout=15, serial=post_serial)
    if rc_post != 0:
        raise RuntimeError(f"Failed to verify post-reboot boot slot (rc={rc_post}):\n{post_info}")
    post_mtd, post_uname_v, post_ubi0_mtd = parse_boot_slot_info(post_info)
    if post_mtd != "8" or "2018" not in post_uname_v or (post_ubi0_mtd and post_ubi0_mtd != "8"):
        raise RuntimeError(f"Expected ubi.mtd=8 (2018 kernel) after reboot, got:\n{post_info}")
    log("Confirmed boot into 2018 Factory Baseline (ubi.mtd=8)!")
    return post_serial


def _parse_health_sections(out: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in out.splitlines():
        m = re.fullmatch(r"===([A-Z_]+)===", line.strip())
        if m:
            current = m.group(1)
            sections.setdefault(current, [])
        elif current is not None:
            sections[current].append(line)
    return {k: "\n".join(v).strip() for k, v in sections.items()}


def verify_mtd10_health(
    adb_exe: str,
    serial: str | None = None,
    max_bad_pebs: int = MAX_MTD10_BAD_PEBS,
) -> None:
    """Verify /data (mtd10) mounted rw with acceptable bad PEB count and 0 ECC errors."""
    log(f"Verifying /dev/mtd10 UBIFS health (rw probe, bad PEBs <= {max_bad_pebs}, 0 ECC errors)...")
    cmd = (
        "echo ===MOUNT===; mount | grep ' /data '; "
        "echo ===BAD_PEB===; cat /sys/class/ubi/ubi1/bad_peb_count 2>/dev/null || echo MISSING; "
        "echo ===PROBE===; touch /data/.rw_probe && sync && rm -f /data/.rw_probe && echo RW_PROBE_OK; "
        "echo ===DMESG===; dmesg | grep -i -e 'ecc error' -e 'corrupted pebs' || true"
    )
    rc, out = adb_capture(adb_exe, cmd, timeout=20, serial=serial)
    if rc != 0:
        raise RuntimeError(f"mtd10 health probe command failed:\n{out}")

    sections = _parse_health_sections(out)
    mount_sec = sections.get("MOUNT", "")
    bad_peb_sec = sections.get("BAD_PEB", "")
    probe_sec = sections.get("PROBE", "")
    dmesg_sec = sections.get("DMESG", "")

    mount_ok = " on /data " in mount_sec and bool(
        re.search(r"\((?:[^)]*,)?rw(?:,[^)]*)?\)", mount_sec)
    )

    bad_peb_count: int | None = None
    bad_peb_token = bad_peb_sec.splitlines()[0].strip() if bad_peb_sec else ""
    if re.fullmatch(r"\d+", bad_peb_token):
        bad_peb_count = int(bad_peb_token)
    bad_peb_ok = bad_peb_count is not None and 0 <= bad_peb_count <= max_bad_pebs

    probe_ok = "RW_PROBE_OK" in probe_sec
    ecc_bad = "ecc error" in dmesg_sec.lower()
    corrupted = any(
        "corrupted pebs:" in line.lower() and not line.strip().endswith(": 0")
        for line in dmesg_sec.splitlines()
    )

    if not (mount_ok and bad_peb_ok and probe_ok) or ecc_bad or corrupted:
        raise RuntimeError(
            "mtd10 health check failed "
            f"(mount_ok={mount_ok}, bad_peb_count={bad_peb_count}, max_bad_pebs={max_bad_pebs}, "
            f"probe_ok={probe_ok}, ecc_bad={ecc_bad}, corrupted={corrupted}):\n{out}"
        )
    if bad_peb_count == 0:
        log("Confirmed /data is cleanly mounted rw UBIFS with 0 bad PEBs and 0 ECC errors.")
    else:
        log(
            f"Confirmed /data is cleanly mounted rw UBIFS with {bad_peb_count} factory/worn bad PEB(s) "
            f"(within safe threshold <= {max_bad_pebs}) and 0 ECC errors."
        )


def init_expanded_storage(adb_exe: str, serial: str | None = None) -> None:
    log("Reclaiming inactive Slot B storage (/dev/mtd9 -> /data/opt, /dev/mtd3 -> /data/models)...")
    rc, out = adb_capture(adb_exe, "/data/usr/bin/dd-init-storage", timeout=120, serial=serial)
    if out:
        print(out, flush=True)
    if rc != 0:
        raise RuntimeError(f"dd-init-storage failed (rc={rc})")


def configure_wifi_if_requested(
    adb_exe: str,
    ssid: str,
    psk: str,
    serial: str | None = None,
) -> str | None:
    if not ssid:
        return None
    log(f"Configuring Wi-Fi SSID '{ssid}' via dd-wifi...")
    cmd = f"/data/usr/bin/dd-wifi {sh_quote(ssid)} {sh_quote(psk)}"
    rc, out = adb_capture(adb_exe, cmd, timeout=45, serial=serial)
    print(out, flush=True)
    if rc != 0:
        log("WARN: dd-wifi returned non-zero; you can re-run `adb shell dd-wifi \"SSID\" \"PSK\"` anytime.")
        return None
    for line in out.splitlines():
        if line.startswith("IP Address"):
            return line.split(":", 1)[1].strip()
    return None


def validate_backup_gate_args(args: argparse.Namespace) -> None:
    if args.skip_backup and args.backup_dir is None and not args.force_skip_hardware_gate:
        raise ValueError(
            "--skip-backup requires --backup-dir <existing_backup_dir> so the mandatory UBOOT/RSA hardware "
            "compatibility gate still runs. To explicitly override this safety gate (NOT recommended), "
            "pass --force-skip-hardware-gate."
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="One-click backup, hardware gate, 2018 baseline alignment, and Root/SSH setup for DingDong mini2."
    )
    parser.add_argument(
        "--verify-only",
        type=Path,
        default=None,
        help="Verify baseline manifest + hardware/UBOOT gate against an existing backup directory and exit.",
    )
    parser.add_argument(
        "--skip-backup",
        action="store_true",
        help="Skip NAND backup step (requires --backup-dir for UBOOT/RSA hardware gate unless --force-skip-hardware-gate is set).",
    )
    parser.add_argument(
        "--force-skip-hardware-gate",
        action="store_true",
        help="Explicitly allow --skip-backup without --backup-dir (DANGEROUS: bypasses UBOOT/RSA compatibility gate).",
    )
    parser.add_argument(
        "--backup-dir",
        type=Path,
        default=None,
        help="Directory for NAND backup & extracted partitions (default: ./backup/<timestamp>).",
    )
    parser.add_argument(
        "--serial",
        default=None,
        help="Target ADB device serial (passed as adb -s <serial>; required if multiple ADB devices are connected).",
    )
    parser.add_argument(
        "--fastboot-serial",
        default=None,
        help="Target Fastboot device serial (passed as fastboot -s <serial>; required if multiple Fastboot devices are connected).",
    )
    parser.add_argument("--wifi-ssid", default="", help="Wi-Fi SSID to configure after flashing.")
    parser.add_argument("--wifi-psk", default="", help="Wi-Fi passphrase (omit for open network).")
    parser.add_argument("--no-wifi", action="store_true", help="Do not prompt for Wi-Fi interactively.")
    parser.add_argument(
        "--skip-storage-expand",
        action="store_true",
        help="Do not format/mount Slot B mtd9 (/data/opt) and mtd3 (/data/models).",
    )
    parser.add_argument(
        "--mtkclient",
        type=Path,
        default=REPO_ROOT / "mtkclient",
        help="Path to cloned bkerler/mtkclient directory (default: ./mtkclient).",
    )
    parser.add_argument("--adb", default="adb", help="Path or command name for adb (default: adb in PATH).")
    parser.add_argument("--fastboot", default="fastboot", help="Path or command name for fastboot (default: fastboot in PATH).")
    parser.add_argument("--wait-timeout", type=int, default=180, help="Seconds to wait for BROM connection (default: 180).")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    manifest = load_and_verify_manifest()

    if args.verify_only is not None:
        info = verify_hardware_backup(args.verify_only, manifest)
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return 0

    validate_backup_gate_args(args)

    adb_exe = resolve_tool(args.adb)
    fastboot_exe = resolve_tool(args.fastboot)
    if not args.mtkclient.is_dir():
        raise FileNotFoundError(
            f"Missing mtkclient directory: {args.mtkclient}\n"
            "Clone it first: git clone https://github.com/bkerler/mtkclient.git"
        )

    wifi_ssid = args.wifi_ssid
    wifi_psk = args.wifi_psk
    if not wifi_ssid and not args.no_wifi and sys.stdin.isatty():
        print("\n[可选] 提前输入家里 Wi-Fi 信息，刷机后将自动联网并开启 SSH（直接回车跳过，稍后也可用 adb shell dd-wifi 配置）：")
        wifi_ssid = input("  Wi-Fi SSID: ").strip()
        if wifi_ssid:
            wifi_psk = input("  Wi-Fi 密码 (无密码请直接回车): ").strip()

    ts = time.strftime("%Y%m%d_%H%M%S")
    backup_dir = args.backup_dir or (REPO_ROOT / "backup" / ts)

    if not args.skip_backup:
        if sys.stdin.isatty():
            print("\n=== 第一步：全片 NAND 只读备份与硬件核验 ===")
            print("请确保音箱已拔电，接下来终端提示等待 BROM 连接时，按住 [Vol+]+[Vol-] 插入数据 USB 线。")
            input("准备好后按回车开始...")

        run_step(
            [
                sys.executable,
                str(REPO_ROOT / "tools" / "nand-reader" / "dump_nand_readonly.py"),
                "--mtkclient",
                str(args.mtkclient),
                "--out-dir",
                str(backup_dir),
                "--wait-timeout",
                str(args.wait_timeout),
                "--log",
                str(backup_dir / "dump_nand.log"),
            ],
            "Full 128MB Read-Only NAND Backup",
        )
        raw_dump = backup_dir / "dingdong_mini2_nand_raw_2112.bin"
        run_step(
            [
                sys.executable,
                str(REPO_ROOT / "tools" / "nand-reader" / "descramble_and_extract.py"),
                "--input",
                str(raw_dump),
                "--out-dir",
                str(backup_dir / "extracted"),
            ],
            "Descramble & Extract GPT Partitions",
        )
        verify_hardware_backup(backup_dir, manifest)

        if sys.stdin.isatty():
            print("\n=== 第二步：刷入 2018 出厂基线 + 通用 Root/SSH 包 ===")
            print("请【拔掉音箱 USB 线】，等下方提示 Waiting for NEW 0E8D:0003 后，再按住 [Vol+]+[Vol-] 插线。")
    elif args.backup_dir is not None:
        verify_hardware_backup(args.backup_dir, manifest)
    else:
        log("WARNING: Hardware/UBOOT backup gate bypassed via --force-skip-hardware-gate!")

    flash_cmd = [
        sys.executable,
        str(REPO_ROOT / "tools" / "root-bootstrap" / "flash_usrdata_adb.py"),
        "--ubi",
        str(BASELINE_DIR / "userdata_universal.ubi"),
        "--lk",
        str(BASELINE_DIR / "lk.bin"),
        "--mtkclient",
        str(args.mtkclient),
        "--fastboot",
        fastboot_exe,
        "--adb",
        adb_exe,
        "--wait-timeout",
        str(args.wait_timeout),
        "--log",
        str(backup_dir / "flash_usrdata_adb.log"),
    ]
    if args.serial:
        flash_cmd.extend(["--serial", args.serial])
    if args.fastboot_serial:
        flash_cmd.extend(["--fastboot-serial", args.fastboot_serial])

    run_step(flash_cmd, "RAM-Boot Fastboot & Flash Universal USRDATA")

    serial = wait_for_adb(adb_exe, timeout_s=90, serial=args.serial)
    serial = align_slot_a_to_2018(
        adb_exe, manifest, serial=serial, explicit_serial=args.serial
    )
    verify_mtd10_health(adb_exe, serial=serial)
    if not args.skip_storage_expand:
        init_expanded_storage(adb_exe, serial=serial)
    ip_addr = configure_wifi_if_requested(adb_exe, wifi_ssid, wifi_psk, serial=serial)

    _, status_out = adb_capture(
        adb_exe,
        "echo BASELINE=$(cat /data/etc/baseline-version 2>/dev/null || echo unknown); "
        "echo MAC=$(cat /sys/class/net/wlan0/address 2>/dev/null || echo unknown); "
        "df -h /data /data/opt /data/models 2>/dev/null || df -h /data; "
        "free -m; "
        "grep '^AnonPages:' /proc/meminfo 2>/dev/null || true; "
        "cat /proc/swaps; "
        "systemctl list-units --type=service --state=running --no-pager 2>/dev/null || true",
        timeout=15,
        serial=serial,
    )

    print("\n============================================================")
    print("  DingDong mini2 已完成 2018 出厂基线对齐、极限清零与 Root 就绪！")
    print("============================================================")
    print(status_out)
    print("\n连接方式：")
    if ip_addr:
        print(f"  1. Wi-Fi SSH : ssh root@{ip_addr}")
    else:
        print('  1. ADB 配置 Wi-Fi : adb shell dd-wifi "你的WiFi名称" "你的WiFi密码"')
    print("  2. USB ADB 转发 SSH : adb forward tcp:2222 tcp:22 && ssh -p 2222 root@127.0.0.1")
    print("  3. 默认 root 密码   : dingdong （登录后请运行 passwd 修改）")
    if not args.skip_backup:
        print(f"  4. 原厂救砖备份目录 : {backup_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
