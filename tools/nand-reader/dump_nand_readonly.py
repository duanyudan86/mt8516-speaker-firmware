#!/usr/bin/env python3
"""MT8516 strictly read-only 128 MB SLC NAND backup controller."""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path

CMD_PING = 1
CMD_READ_ID = 2
CMD_READ_PAGES = 3
CMD_PEEK_REG = 4
CMD_INIT_NFI = 5
CMD_GET_LAST_ERR = 6

EXPECTED_HWCODE = 0x8167
BANNER_CAP_PAGE_STATUS = 0x01
READ_FLAG_PAGE_STATUS = 0x01
LEGACY_PIO_TIMEOUT_SENTINEL = b"\xee" * 64

NAND_STATUS_READY = 0x40
NAND_STATUS_FAIL = 0x01

# All supported chips use 2,048 data bytes + 64 OOB bytes per page.
NAND_ID_PREFIXES = {
    b"\x98\xf1": "Toshiba TC58BVG0S3HTA00",
    b"\xec\xf1\x00\x95\x42\xc6": "Samsung EC F1 00 95 42 C6",
    b"\xc8\xd1\x80\x95\x42": "ISSI IS34/35ML01G081",
}

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent

rx_stash = bytearray()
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
    status = pl.rword()
    if status >= 0x1000:
        log(f"SEND_DA header err status=0x{status:04x}")
        return False
    for i in range(0, len(data), 0x1000):
        pl.usbwrite(data[i : i + 0x1000])
    dev_chk = pl.rword()
    status2 = pl.rword()
    log(f"SEND_DA chk host=0x{chk:04x} dev=0x{dev_chk:04x} st=0x{status2:04x}")
    return dev_chk == chk and status2 < 0x1000


def jump_da_ex64(pl, addr: int) -> bool:
    if not pl.echo(b"\xde"):
        return False
    if not pl.echo(addr):
        return False
    if not pl.echo(b"\x01"):
        return False
    st1 = pl.rword()
    if st1 >= 0x1000:
        log(f"JUMP_DA_EX st1=0x{st1:04x}")
        return False
    if not pl.echo(b"\x64"):
        return False
    st2 = pl.rword()
    log(f"JUMP_DA_EX st1=0x{st1:04x} st2=0x{st2:04x}")
    return st2 < 0x1000


def verify_brom_hwcode(hwcode: int) -> None:
    if hwcode != EXPECTED_HWCODE:
        raise ValueError(
            f"Unsupported MediaTek SoC: got hwcode=0x{hwcode:04x}, "
            f"expected 0x{EXPECTED_HWCODE:04x} (MT8516 / MT8167). "
            "Refusing to upload SRAM payload to 0x201000."
        )


def drain_usb_rx(ep_in, timeout_ms: int = 200, max_bytes: int = 256 * 1024) -> int:
    """Clear rx_stash and drain stale in-flight USB IN packets until endpoint idles."""
    drained = len(rx_stash)
    rx_stash.clear()
    maxp = max(int(getattr(ep_in, "wMaxPacketSize", 64) or 64), 64)
    read_size = max(maxp, 4096)
    while drained < max_bytes:
        try:
            chunk = ep_in.read(read_size, timeout=timeout_ms)
        except Exception:
            break
        if not chunk:
            break
        drained += len(chunk)
    return drained


def resync_protocol(ep_out, ep_in, attempt: int = 0) -> int:
    """Drain stale USB RX data and verify bidirectional CMD_PING lockstep."""
    total_drained = 0
    for step in range(3):
        total_drained += drain_usb_rx(ep_in)
        nonce = 0x52535900 | ((attempt & 0x3F) << 2) | (step & 0x03)
        send_cmd(ep_out, CMD_PING, nonce, 0, 0)
        try:
            pong = usb_read_exact(ep_in, 16, timeout_ms=2000)
        except Exception:
            continue
        if (
            pong[:4] == b"PONG"
            and struct.unpack_from("<I", pong, 4)[0] == nonce
            and not rx_stash
        ):
            return total_drained
    raise RuntimeError("Failed to resync USB protocol stream after batch read error.")


def read_pages_batch(
    ep_out,
    ep_in,
    start_p: int,
    count: int,
    *,
    supports_page_status: bool = False,
) -> list[bytes]:
    read_flags = READ_FLAG_PAGE_STATUS if supports_page_status else 0
    send_cmd(ep_out, CMD_READ_PAGES, start_p, count, 2112 | (2 << 16) | (read_flags << 24))
    pkt_len = 2120 if supports_page_status else 2116
    out: list[bytes] = []
    for i in range(count):
        pkt = usb_read_exact(ep_in, pkt_len, timeout_ms=15000)
        page_data = pkt[:2112]
        dev_crc = struct.unpack_from("<I", pkt, 2112)[0]
        if supports_page_status:
            page_nfi_err = struct.unpack_from("<I", pkt, 2116)[0]
            if page_nfi_err != 0:
                raise RuntimeError(
                    f"NFI hardware error on page {start_p + i}: nfi_err=0x{page_nfi_err:08x}"
                )
        elif LEGACY_PIO_TIMEOUT_SENTINEL in page_data:
            raise RuntimeError(
                f"Suspected NFI PIO timeout on page {start_p + i} "
                "(64+ consecutive 0xEE bytes in legacy payload)"
            )
        host_crc = zlib.crc32(page_data) & 0xFFFFFFFF
        if dev_crc != host_crc:
            raise RuntimeError(
                f"CRC mismatch page {start_p + i}: host=0x{host_crc:08x} dev=0x{dev_crc:08x}"
            )
        out.append(page_data)
    return out


def verify_spot_check(
    raw_path: Path,
    read_single_page,
    pages: tuple[int, ...] = (0, 1024, 32768, 65535),
) -> None:
    mismatches: list[int] = []
    with open(raw_path, "rb") as f_chk:
        for sp in pages:
            reread = read_single_page(sp)
            f_chk.seek(sp * 2112)
            saved = f_chk.read(2112)
            if reread != saved:
                log(f"ERR: Spot-check mismatch at page {sp}!")
                mismatches.append(sp)
            else:
                log(f"Spot-check page {sp} MATCH OK!")
    if mismatches:
        raise RuntimeError(
            f"Spot-check re-read verification FAILED on page(s) {mismatches}; "
            "golden backup may be corrupted."
        )


def usb_read_exact(ep_in, n: int, timeout_ms: int = 10000) -> bytes:
    maxp = ep_in.wMaxPacketSize
    while len(rx_stash) < n:
        rem = n - len(rx_stash)
        want = ((rem + maxp - 1) // maxp) * maxp
        chunk = bytes(ep_in.read(want, timeout=timeout_ms))
        if not chunk:
            raise RuntimeError(f"Short USB read: got {len(rx_stash)}/{n}")
        rx_stash.extend(chunk)
    out = bytes(rx_stash[:n])
    del rx_stash[:n]
    return out


def send_cmd(ep_out, cmd: int, a0: int = 0, a1: int = 0, a2: int = 0) -> None:
    pkt = struct.pack("<4I", cmd, a0, a1, a2)
    ep_out.write(pkt, timeout=5000)


def peek_regs(ep_out, ep_in, addr: int, count: int = 1):
    send_cmd(ep_out, CMD_PEEK_REG, addr, count, 0)
    raw = usb_read_exact(ep_in, count * 4, timeout_ms=5000)
    return struct.unpack(f"<{count}I", raw)


def identify_nand(ep_out, ep_in, label: str = "NAND ID") -> str | None:
    send_cmd(ep_out, CMD_READ_ID)
    response = usb_read_exact(ep_in, 16, timeout_ms=8000)
    nand_id = response[:8]
    status = response[8]
    nfi_err = int.from_bytes(response[12:14], "little")
    log(
        f"{label}: {nand_id.hex(' ')} status=0x{status:02x} "
        f"nfi_err=0x{nfi_err:04x} sta_lo=0x{response[14]:02x} fsm=0x{response[15]:02x}"
    )
    if nfi_err or not (status & NAND_STATUS_READY) or (status & NAND_STATUS_FAIL):
        return None
    for prefix, name in NAND_ID_PREFIXES.items():
        if nand_id.startswith(prefix):
            return name
    return None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Read-only 128 MB SLC NAND dumper for DingDong mini2 (MT8516)."
    )
    parser.add_argument(
        "--mtkclient",
        type=Path,
        default=REPO_ROOT / "mtkclient",
        help="Path to cloned bkerler/mtkclient directory (default: ./mtkclient)",
    )
    parser.add_argument(
        "--payload",
        type=Path,
        default=SCRIPT_DIR / "prebuilt" / "mt8516_nand_reader.bin",
        help="Path to mt8516_nand_reader.bin payload",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=REPO_ROOT / "backup",
        help="Directory to store NAND dump files (default: ./backup)",
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=REPO_ROOT / "dump_nand.log",
        help="Log file path (default: ./dump_nand.log)",
    )
    parser.add_argument(
        "--wait-timeout",
        type=int,
        default=180,
        help="Seconds to wait for BROM USB connection (default: 180)",
    )
    return parser.parse_args()


def main() -> int:
    global log_f
    args = parse_args()

    if not args.payload.is_file():
        raise FileNotFoundError(f"Missing payload binary: {args.payload}")
    if not args.mtkclient.is_dir():
        raise FileNotFoundError(
            f"Missing mtkclient directory: {args.mtkclient}\n"
            "Clone it first: git clone https://github.com/bkerler/mtkclient.git"
        )

    sys.path.insert(0, str(args.mtkclient))
    from mtkclient.config.mtk_config import MtkConfig
    from mtkclient.Library.mtk_class import Mtk

    args.out_dir.mkdir(parents=True, exist_ok=True)
    args.log.parent.mkdir(parents=True, exist_ok=True)
    log_f = open(args.log, "w", encoding="utf-8")

    try:
        log("=== MT8516 Strictly Read-Only 128MB NAND Backup ===")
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
            log("Detected 0E8D:0003! Handshaking BROM over WinUSB...")

        cfg = MtkConfig(loglevel=30)
        mtk = Mtk(config=cfg, loglevel=30)
        if not mtk.preloader.init(display=False):
            log("ERR: BROM handshake failed.")
            return 1
        ep_in = mtk.port.cdc.EP_IN
        ep_out = mtk.port.cdc.EP_OUT
        log(
            f"BROM OK: hwcode=0x{mtk.config.hwcode:x} hwver=0x{mtk.config.hwver:x} "
            f"EP_IN=0x{ep_in.bEndpointAddress:02x}({ep_in.wMaxPacketSize}) "
            f"EP_OUT=0x{ep_out.bEndpointAddress:02x}({ep_out.wMaxPacketSize})"
        )
        try:
            verify_brom_hwcode(mtk.config.hwcode)
        except ValueError as e:
            log(f"ERR: {e}")
            mtk.port.close()
            return 1

        payload = args.payload.read_bytes()
        log(f"Uploading read-only NAND reader ({len(payload)} bytes) to 0x201000...")
        if not send_da_raw(mtk.preloader, 0x201000, payload):
            log("ERR: send_da_raw failed.")
            mtk.port.close()
            return 1
        if not jump_da_ex64(mtk.preloader, 0x201000):
            log("ERR: jump_da_ex64 failed.")
            mtk.port.close()
            return 1

        # NOTE: Do NOT read mtk.port.cdc.buffer — in mtkclient's UsbClass it is a
        # pre-allocated 1 MiB zero-filled scratch array, not an RX FIFO.
        if hasattr(mtk.port.cdc, "rxleft") and mtk.port.cdc.rxleft:
            rx_stash.extend(mtk.port.cdc.rxleft)
            mtk.port.cdc.rxleft.clear()
        if hasattr(mtk.port.cdc, "queue") and mtk.port.cdc.queue is not None:
            while not mtk.port.cdc.queue.empty():
                chunk = mtk.port.cdc.queue.get_nowait()
                if chunk:
                    rx_stash.extend(chunk)
        if rx_stash:
            log(f"Drained {len(rx_stash)} leftover RX bytes from mtkclient")

        early = usb_read_exact(ep_in, 16, timeout_ms=5000)
        e_in, e_out, txm, rxm = struct.unpack_from("<BBHH", early, 8)
        banner_caps = early[14]
        supports_page_status = bool(banner_caps & BANNER_CAP_PAGE_STATUS)
        log(
            f"EARLY BANNER: {early[:8]!r} ep_in={e_in} ep_out={e_out} "
            f"tx_maxp={txm} rx_maxp={rxm} caps=0x{banner_caps:02x} "
            f"(page_status={'on' if supports_page_status else 'legacy'})"
        )
        if early[:8] != b"MT8516OK":
            log("ERR: Unexpected banner.")
            mtk.port.close()
            return 1

        # 1. Verify bidirectional PING
        send_cmd(ep_out, CMD_PING, 0x12345678, 0, 0)
        pong = usb_read_exact(ep_in, 16, timeout_ms=5000)
        log(f"PING OK: {pong[:4]!r} echo=0x{struct.unpack_from('<I', pong, 4)[0]:08x}")

        # 2. Inspect TOPCKGEN initial state
        mux1 = peek_regs(ep_out, ep_in, 0x10000004, 1)[0]
        cg1 = peek_regs(ep_out, ep_in, 0x10000024, 1)[0]
        cg2 = peek_regs(ep_out, ep_in, 0x1000003C, 1)[0]
        cg3 = peek_regs(ep_out, ep_in, 0x10000070, 1)[0]
        log(f"Initial TOPCKGEN: mux1=0x{mux1:08x} cg1=0x{cg1:08x} cg2=0x{cg2:08x} cg3=0x{cg3:08x}")

        # 3. Ungate clocks + pinmux + NFI init
        send_cmd(ep_out, CMD_INIT_NFI, 0x33222222, 0x0B, 0)
        init_resp = struct.unpack("<4I", usb_read_exact(ep_in, 16, timeout_ms=5000))
        log(
            f"INIT_NFI resp: tag=0x{init_resp[0]:08x} mux1=0x{init_resp[1]:08x} "
            f"cg1=0x{init_resp[2]:08x} cg2=0x{init_resp[3]:08x}"
        )

        # 4. Read NFI registers to verify NFI MMIO works
        nfi_regs = peek_regs(ep_out, ep_in, 0x11001000, 4)
        log(f"NFI regs [0x00..0x0C]: {[hex(x) for x in nfi_regs]}")

        # 5. Read JEDEC ID
        nand_model = identify_nand(ep_out, ep_in)
        if nand_model is None:
            log("Retrying INIT_NFI forcing 26MHz crystal clock (flags=0x0F)...")
            send_cmd(ep_out, CMD_INIT_NFI, 0x44333333, 0x0F, 0)
            init_resp2 = struct.unpack("<4I", usb_read_exact(ep_in, 16, timeout_ms=5000))
            log(
                f"INIT_NFI(26M) resp: mux1=0x{init_resp2[1]:08x} "
                f"cg1=0x{init_resp2[2]:08x} cg2=0x{init_resp2[3]:08x}"
            )
            nand_model = identify_nand(ep_out, ep_in, "NAND ID (26M)")

        if nand_model is None:
            log("STOP: Unsupported NAND ID or invalid NAND response; see probe results above.")
            mtk.port.close()
            return 1

        log(f"CONFIRMED {nand_model}: 128 MiB SLC NAND (2048+64 B per page).")

        def read_batch(start_p: int, count: int) -> list[bytes]:
            return read_pages_batch(
                ep_out,
                ep_in,
                start_p,
                count,
                supports_page_status=supports_page_status,
            )

        p0_a = read_batch(0, 1)[0]
        p0_b = read_batch(0, 1)[0]
        if p0_a != p0_b:
            log("ERR: Page 0 read not deterministic! Stopping.")
            mtk.port.close()
            return 1
        p0_ascii = "".join(chr(c) if 32 <= c < 127 else "." for c in p0_a[:64])
        log(f"Page 0 deterministic check PASSED! First 64B ASCII: {p0_ascii}")

        # Full 128MB dump: 65,536 pages x 2,112 bytes
        total_pages = 65536
        batch = 64
        raw_path = args.out_dir / "dingdong_mini2_nand_raw_2112.bin"
        data_path = args.out_dir / "dingdong_mini2_nand_data_2048.bin"

        h_raw = hashlib.sha256()
        h_data = hashlib.sha256()
        t_start = time.time()
        retries = 0

        log(f"Starting full 128MB read-only dump ({total_pages} pages, {total_pages * 2112} raw bytes)...")
        with open(raw_path, "wb") as f_raw, open(data_path, "wb") as f_data:
            for base in range(0, total_pages, batch):
                for attempt in range(3):
                    try:
                        pages = read_batch(base, batch)
                        break
                    except Exception as e:
                        retries += 1
                        log(f"Retry {attempt + 1} at page {base}: {e}")
                        if attempt == 2:
                            raise
                        drained = resync_protocol(ep_out, ep_in, attempt=retries)
                        log(
                            f"Drained {drained} stale USB RX byte(s) and resynced protocol via PING before retry."
                        )
                for pg in pages:
                    f_raw.write(pg)
                    h_raw.update(pg)
                    main_part = pg[:2048]
                    f_data.write(main_part)
                    h_data.update(main_part)
                done_pages = base + batch
                if done_pages % 2048 == 0 or done_pages == total_pages:
                    dt = max(0.001, time.time() - t_start)
                    mb = (done_pages * 2112) / (1024 * 1024)
                    log(
                        f"Progress: {done_pages}/{total_pages} ({100.0 * done_pages / total_pages:5.1f}%) "
                        f"- {mb:.1f} MB @ {mb / dt:.2f} MB/s (retries={retries})"
                    )

        dt = time.time() - t_start
        sha_raw = h_raw.hexdigest()
        sha_data = h_data.hexdigest()
        log(f"DUMP COMPLETE in {dt:.1f}s! retries={retries}")
        log(f"RAW  (2112B/pg): {raw_path} ({os.path.getsize(raw_path)} bytes) SHA256={sha_raw}")
        log(f"DATA (2048B/pg): {data_path} ({os.path.getsize(data_path)} bytes) SHA256={sha_data}")

        log("Running independent spot-check re-read verification on 4 spread pages...")
        try:
            verify_spot_check(raw_path, lambda sp: read_batch(sp, 1)[0])
        except RuntimeError as e:
            log(f"ERR: {e}")
            mtk.port.close()
            return 1

        with open(args.out_dir / "checksums.sha256", "w", encoding="utf-8") as cf:
            cf.write(f"{sha_raw}  dingdong_mini2_nand_raw_2112.bin\n")
            cf.write(f"{sha_data}  dingdong_mini2_nand_data_2048.bin\n")

        mtk.port.close()
        log("ALL DONE! Safe to unplug speaker.")
        return 0
    except Exception as ex:
        log(f"EXCEPTION: {ex}")
        raise
    finally:
        if log_f is not None:
            log_f.close()
            log_f = None


if __name__ == "__main__":
    raise SystemExit(main())
