#!/usr/bin/env bash
set -uo pipefail

# ==============================================================================
# LockBit 3.0 (.DiD2KP0dE) All-in-One Ubuntu Recovery Launcher
# Runs setup/build and safe read-only batch decryption from one file.
# ==============================================================================

WORKDIR="${HOME}/ransmwarefix"
REPO_DIR="${WORKDIR}/lockbit-rescue-v2"
TOOL_DIR="${REPO_DIR}/_stream-reuse"
TOOL_BIN="${TOOL_DIR}/stream-reuse"
BATCH_SCRIPT="${WORKDIR}/batch_recover.py"
MOUNT_POINT="/mnt/infected"
DEFAULT_EXT=".DiD2KP0dE"

pause_exit() {
    echo ""
    read -rp "Press Enter to close this window..." _
}

write_batch_script() {
    mkdir -p "${WORKDIR}"
    cat << 'PYEOF' > "${BATCH_SCRIPT}"
#!/usr/bin/env python3
import csv
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

EXT = os.environ.get("LOCKBIT_EXT", ".DiD2KP0dE")
TOOL = os.path.expanduser("~/ransmwarefix/lockbit-rescue-v2/_stream-reuse/stream-reuse")


def read_footer_meta(path: Path):
    try:
        size = path.stat().st_size
        if size < 134:
            return None
        with path.open("rb") as f:
            f.seek(-134, os.SEEK_END)
            footer = f.read(134)
        fei_len = struct.unpack("<H", footer[:2])[0]
        kek_id = hashlib.sha256(footer[6:]).hexdigest()[:12]
        return fei_len, kek_id, size
    except OSError:
        return None


def file_type(path: Path) -> str:
    try:
        out = subprocess.check_output(
            ["file", "-b", str(path)], text=True, stderr=subprocess.DEVNULL
        )
        return out.split(",")[0].strip()
    except Exception:
        return "unknown"


def main():
    if len(sys.argv) != 3:
        print("Usage: python3 batch_recover.py <SOURCE_DIR> <OUTPUT_DIR>")
        sys.exit(1)

    src_root = Path(sys.argv[1]).resolve()
    dst_root = Path(sys.argv[2]).resolve()
    if dst_root == src_root or src_root in dst_root.parents:
        print("ERROR: OUTPUT_DIR must be outside SOURCE_DIR!")
        sys.exit(1)

    if not os.path.isfile(TOOL) or not os.access(TOOL, os.X_OK):
        print(f"ERROR: stream-reuse binary not found or not executable: {TOOL}")
        sys.exit(1)

    dst_root.mkdir(parents=True, exist_ok=True)
    batches = defaultdict(list)

    print(f"[*] Scanning {src_root} for *{EXT} ...")
    for root, _, files in os.walk(src_root):
        for name in files:
            if not name.endswith(EXT):
                continue
            p = Path(root) / name
            meta = read_footer_meta(p)
            if meta is None:
                continue
            fei_len, kek_id, size = meta
            batches[kek_id].append((fei_len, size, p))

    print(f"[*] Found {len(batches)} encryption batch(es).")
    if not batches:
        print("[!] No matching encrypted files found.")
        return

    report_path = dst_root / "recovery_report.csv"
    ok_count = check_count = fail_count = skip_count = 0

    with tempfile.TemporaryDirectory() as tmpdir, report_path.open(
        "w", newline="", encoding="utf-8"
    ) as rf:
        writer = csv.writer(rf)
        writer.writerow(["batch", "status", "source", "output", "fei_len", "file_type"])
        tmp_dec = Path(tmpdir) / "decrypted"

        for kek_id, items in batches.items():
            # Pick longest FEI file in this batch as oracle (including ~$ lock files)
            items.sort(key=lambda x: x[0], reverse=True)
            oracle_fei, _, oracle_path = items[0]
            oracle_name = oracle_path.name[: -len(EXT)]
            print(
                f"\n[BATCH {kek_id}] files={len(items)} | "
                f"oracle fei_len={oracle_fei} | '{oracle_name[:50]}'"
            )

            for fei_len, _, p in items:
                orig_name = p.name[: -len(EXT)]
                if orig_name.startswith("~$"):
                    continue

                rel = p.relative_to(src_root)
                out_file = dst_root / rel.parent / orig_name
                if out_file.exists() and out_file.stat().st_size > 0:
                    skip_count += 1
                    continue

                out_file.parent.mkdir(parents=True, exist_ok=True)
                if tmp_dec.exists():
                    tmp_dec.unlink()

                subprocess.run(
                    [TOOL, str(p), str(oracle_path), oracle_name],
                    cwd=tmpdir,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )

                if tmp_dec.exists() and tmp_dec.stat().st_size > 0:
                    shutil.move(str(tmp_dec), str(out_file))
                    ftype = file_type(out_file)
                    if ftype == "data":
                        status = "CHECK_DATA"
                        check_count += 1
                    else:
                        status = "OK"
                        ok_count += 1
                    writer.writerow([kek_id, status, str(p), str(out_file), fei_len, ftype])
                    print(f"  [{status}] {rel.parent / orig_name} -> {ftype}")
                else:
                    fail_count += 1
                    writer.writerow([kek_id, "FAIL", str(p), "", fei_len, ""])
                    print(f"  [FAIL] {rel.parent / orig_name} (fei_len={fei_len})")

    print(
        f"\n[DONE] OK={ok_count} | CHECK_DATA={check_count} | "
        f"FAIL={fail_count} | SKIPPED={skip_count}"
    )
    print(f"[REPORT] {report_path}")


if __name__ == "__main__":
    main()
PYEOF
    chmod +x "${BATCH_SCRIPT}"
    echo "[+] Saved batch recovery script to: ${BATCH_SCRIPT}"
}

setup_and_build() {
    echo ""
    echo "============================================================"
    echo "  Step 1: Install Packages & Build 32-bit stream-reuse"
    echo "  (Internet required for this step)"
    echo "============================================================"
    sudo apt update && sudo apt install -y build-essential gcc-multilib git python3 file ntfs-3g || {
        echo "[!] Failed to install packages. Check internet connection and try again."
        return 1
    }

    mkdir -p "${WORKDIR}"
    if [ ! -d "${REPO_DIR}/.git" ]; then
        git clone https://github.com/CLXZ4353/lockbit-rescue-v2.git "${REPO_DIR}" || {
            echo "[!] Failed to clone lockbit-rescue-v2."
            return 1
        }
    fi

    if [ ! -d "${TOOL_DIR}/.git" ]; then
        rm -rf "${TOOL_DIR}"
        git clone --depth=1 https://github.com/yohanes/lockbit-v3-linux-decryptor.git "${TOOL_DIR}" || {
            echo "[!] Failed to clone yohanes/lockbit-v3-linux-decryptor."
            return 1
        }
    fi

    echo "[*] Compiling 32-bit stream-reuse..."
    (
        cd "${TOOL_DIR}" && \
        gcc -m32 -O0 -fno-stack-protector -D_FILE_OFFSET_BITS=64 \
            -z execstack -no-pie -Wl,-z,norelro \
            -o stream-reuse stream-reuse.c aplib.a
    ) || {
        echo "[!] Compilation failed."
        return 1
    }

    echo "[+] Built binary:"
    file "${TOOL_BIN}"
    write_batch_script
    echo ""
    echo "[+] Setup complete! You can now disconnect the internet and plug in the infected USB drive."
    return 0
}

run_recovery() {
    local src_dir="$1"
    local dst_dir="$2"
    local ext="$3"

    if [ ! -x "${TOOL_BIN}" ]; then
        echo "[!] stream-reuse binary not found. Please run Option 1 (Setup & Build) first."
        return 1
    fi

    if [ ! -f "${BATCH_SCRIPT}" ]; then
        write_batch_script
    fi

    echo ""
    echo "[*] Source : ${src_dir}"
    echo "[*] Output : ${dst_dir}"
    echo "[*] Ext    : ${ext}"
    echo "[*] Free space at output:"
    df -h "$(dirname "${dst_dir}")" 2>/dev/null || df -h "${HOME}"
    echo ""

    LOCKBIT_EXT="${ext}" python3 "${BATCH_SCRIPT}" "${src_dir}" "${dst_dir}"

    if [ -f "${dst_dir}/recovery_report.csv" ]; then
        echo ""
        echo "=== Summary ==="
        tail -n +2 "${dst_dir}/recovery_report.csv" | cut -d, -f2 | sort | uniq -c
    fi
}

mount_and_recover() {
    echo ""
    echo "============================================================"
    echo "  Step 2: Mount Infected Drive (READ-ONLY) & Recover"
    echo "============================================================"
    echo "[*] Available disks and partitions:"
    lsblk -f
    echo ""

    read -rp "Enter the NTFS partition name (e.g., sdb2): " part
    part="${part#/dev/}"
    if [ -z "${part}" ] || [ ! -b "/dev/${part}" ]; then
        echo "[!] Invalid partition: /dev/${part}"
        return 1
    fi

    sudo mkdir -p "${MOUNT_POINT}"
    if mountpoint -q "${MOUNT_POINT}"; then
        echo "[*] ${MOUNT_POINT} is already mounted. Unmounting first..."
        sudo umount "${MOUNT_POINT}" || {
            echo "[!] Could not unmount ${MOUNT_POINT}. Close any open files/terminals in it."
            return 1
        }
    fi

    echo "[*] Mounting /dev/${part} READ-ONLY at ${MOUNT_POINT}..."
    sudo mount -t ntfs-3g -o ro "/dev/${part}" "${MOUNT_POINT}" || {
        echo "[!] Mount failed. Check the partition name and filesystem type."
        return 1
    }

    echo ""
    echo "[*] Top-level folders on /dev/${part}:"
    ls -la "${MOUNT_POINT}"
    echo ""

    read -rp "Subfolder to recover (e.g., Users, or press Enter for entire partition): " subfolder
    if [ -n "${subfolder}" ]; then
        src_dir="${MOUNT_POINT}/${subfolder#/}"
    else
        src_dir="${MOUNT_POINT}"
    fi

    if [ ! -d "${src_dir}" ]; then
        echo "[!] Folder not found: ${src_dir}"
        return 1
    fi

    read -rp "Output folder [${HOME}/RecoveredAll]: " dst_dir
    dst_dir="${dst_dir:-${HOME}/RecoveredAll}"

    read -rp "Encrypted extension [${DEFAULT_EXT}]: " ext
    ext="${ext:-${DEFAULT_EXT}}"

    run_recovery "${src_dir}" "${dst_dir}" "${ext}"

    echo ""
    read -rp "Unmount ${MOUNT_POINT} safely now? [Y/n]: " do_umount
    if [[ ! "${do_umount}" =~ ^[Nn]$ ]]; then
        sudo umount "${MOUNT_POINT}" && echo "[+] Safely unmounted ${MOUNT_POINT}."
    fi
}

folder_recover() {
    echo ""
    read -rp "Source folder with encrypted files: " src_dir
    if [ ! -d "${src_dir}" ]; then
        echo "[!] Folder not found: ${src_dir}"
        return 1
    fi
    read -rp "Output folder [${HOME}/RecoveredAll]: " dst_dir
    dst_dir="${dst_dir:-${HOME}/RecoveredAll}"
    read -rp "Encrypted extension [${DEFAULT_EXT}]: " ext
    ext="${ext:-${DEFAULT_EXT}}"

    run_recovery "${src_dir}" "${dst_dir}" "${ext}"
}

# ==============================================================================
# Main Menu
# ==============================================================================
clear 2>/dev/null || true
echo "============================================================"
echo "  LockBit 3.0 Recovery Launcher (Ubuntu)"
echo "============================================================"
if [ -x "${TOOL_BIN}" ]; then
    echo "  Status: [READY] stream-reuse is built"
else
    echo "  Status: [NEEDS SETUP] Run option 1 first (with internet)"
fi
echo "============================================================"
echo ""
echo "  1) Setup & Build tool (run once while internet is ON)"
echo "  2) Mount infected USB drive (Read-Only) & recover files"
echo "  3) Recover from an already-mounted/local folder"
echo "  4) Exit"
echo ""
read -rp "Choose an option [1-4]: " choice

case "${choice}" in
    1) setup_and_build ;;
    2) mount_and_recover ;;
    3) folder_recover ;;
    4) echo "Exiting." ; exit 0 ;;
    *) echo "[!] Invalid option." ;;
esac

pause_exit
