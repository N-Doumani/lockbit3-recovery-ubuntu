cat << 'EOF' > ~/ransmwarefix/batch_recover.py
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

EXT = ".DiD2KP0dE"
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
        out = subprocess.check_output(["file", "-b", str(path)], text=True, stderr=subprocess.DEVNULL)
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

    dst_root.mkdir(parents=True, exist_ok=True)
    batches = defaultdict(list)

    print(f"[*] Scanning {src_root} ...")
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
    report_path = dst_root / "recovery_report.csv"
    ok_count = fail_count = skip_count = 0

    with tempfile.TemporaryDirectory() as tmpdir, report_path.open("w", newline="", encoding="utf-8") as rf:
        writer = csv.writer(rf)
        writer.writerow(["batch", "status", "source", "output", "fei_len", "file_type"])
        tmp_dec = Path(tmpdir) / "decrypted"

        for kek_id, items in batches.items():
            items.sort(key=lambda x: x[0], reverse=True)
            oracle_fei, _, oracle_path = items[0]
            oracle_name = oracle_path.name[: -len(EXT)]
            print(f"\n[BATCH {kek_id}] files={len(items)} | oracle fei_len={oracle_fei} | '{oracle_name[:50]}'")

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
                    status = "OK" if ftype != "data" else "CHECK_DATA"
                    ok_count += 1
                    writer.writerow([kek_id, status, str(p), str(out_file), fei_len, ftype])
                    print(f"  [{status}] {rel.parent / orig_name} -> {ftype}")
                else:
                    fail_count += 1
                    writer.writerow([kek_id, "FAIL", str(p), "", fei_len, ""])
                    print(f"  [FAIL] {rel.parent / orig_name} (fei_len={fei_len})")

    print(f"\n[DONE] OK={ok_count} | FAIL={fail_count} | SKIPPED={skip_count}")
    print(f"[REPORT] {report_path}")


if __name__ == "__main__":
    main()
EOF
