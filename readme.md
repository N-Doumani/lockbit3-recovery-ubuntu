# LockBit 3.0 Keystream-Reuse Recovery Guide & Launcher

A documented troubleshooting report, setup guide, and all-in-one Ubuntu launcher (`run_lockbit_recovery.sh`) for recovering files encrypted by **LockBit 3.0 ("Black")** ransomware using the known **Salsa20 keystream-reuse vulnerability** in file footers.

> **Disclaimer:** For legitimate recovery of files on systems you own. Always check [No More Ransom](https://www.google.com/search?q=https%3A%2F%2Fwww.nomoreransom.org%2F) first in case law enforcement has released a free private RSA key for your ID.

---

## 1. Problem Overview

A Windows system was hit by **LockBit 3.0 ("Black")**, appending a random 9-character extension (in this case `.DiD2KP0dE`) and dropping a ransom note (`<ext>.README.txt`).

When attempting to use [CLXZ4353/lockbit-rescue-v2](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FCLXZ4353%2Flockbit-rescue-v2) on Ubuntu/WSL2 to exploit the footer keystream-reuse weakness, **every step initially failed** due to five specific technical issues.

---

## 2. Issues Encountered & Solutions

| # | Problem | Root Cause | Solution |
|---|---------|-----------|----------|
| 1 | `bash install.sh` failed / `git clone` into `_stream-reuse` failed | Windows `CRLF` line endings in scripts; `_stream-reuse` already existed without `aplib.a` | Strip `\r` with `sed -i 's/\r$//'`, rename existing `_stream-reuse`, and clone [yohanes/lockbit-v3-linux-decryptor](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2Fyohanes%2Flockbit-v3-linux-decryptor) cleanly |
| 2 | `ld: i386 architecture of input file aplib.a(aplib.o) is incompatible with i386:x86-64 output` | `stream-reuse.c`, `aplib.a`, and the embedded shellcode are **32-bit (i386)** | Install `gcc-multilib` and compile directly with `-m32` instead of using the 64-bit `Makefile` rule |
| 3 | Best oracle files were skipped (`0` usable long-name oracles) | `lockbit_rescue_v2.py` defaults to `--min-size 10240` (10 KiB), but the longest filenames (`fei_len` up to 231) were small Word lock files (`~$*`, ~400–527 bytes) | Lower minimum size (e.g., `--min-size 200`) or include `~$*` files during oracle selection |
| 4 | `lockbit_rescue_v2.py` reported `0 ok / 101 fail` with `stream-reuse failed (rc=0)` | `stream-reuse.c` hardcodes its output to `./decrypted` (`fopen("decrypted", "wb")`) and expects `<shortname.encrypted> <longname.encrypted> <OriginalLongName>` | Call `stream-reuse` directly inside a temporary working directory, verify `./decrypted` exists and is non-empty, then move it to the output path |
| 5 | `Checksum verification failed` printed on stderr/stdout | Footer checksum format mismatch between the specific sample and the upstream check | Non-blocking warning — `stream-reuse` still performs the XOR keystream recovery and decrypts valid file contents |

### Verified Sample Recovery Results

Tested on an isolated sample directory containing 130 files from a single encryption batch (`KEK` fingerprint shared across all encrypted files):

- **Primary user files:** 21 / 21 recovered and verified intact (`PDF`, `DOCX`, `DOC`, `XLSX`, `JPEG`)
- **Word temporary backup files (`~WRL*.tmp`):** 27 / 27 recovered and verified intact (8 `.docx` + 19 `.doc` once renamed based on `file` header detection)
- **Skipped intentionally:** 80 `~$*` Word owner/lock files (used only as long-filename oracles; no document content), 1 empty 0-byte `.docx`, and 1 ransom note

**Total user/backup data recovered:** **48 / 48 (100%)**

---

## 3. How It Works (Briefly)

1. LockBit 3.0 stores a 134-byte footer at the end of each encrypted file containing `fei_len` (2 bytes), a checksum (4 bytes), and an RSA-encrypted KEK blob (128 bytes).
2. Files encrypted in the same batch share an identical KEK blob and reuse the same Salsa20 keystream across the footer region.
3. Because the footer includes the **aPLib-compressed UTF-16LE original filename** and the ransomware leaves the filename visible before the `.DiD2KP0dE` extension, XORing the longest filename's encrypted footer with its known compressed name recovers keystream bytes.
4. Those keystream bytes unlock shorter filenames' footers in the same batch, exposing the per-file decryption key and chunking parameters (`before_chunk`, `after_chunk`).

---

## 4. Installation (Ubuntu — From Scratch)

### Option A: All-in-One Interactive Launcher (Recommended)

1. Make the launcher executable:
   ```bash
   chmod +x run_lockbit_recovery.sh
   ```
2. Run it by right-clicking → **Run as a Program**, or via terminal:
   ```bash
   ./run_lockbit_recovery.sh
   ```
3. Choose **Option 1 (`Setup & Build`)** while internet is **ON**. It installs dependencies, clones the upstream repositories, compiles 32-bit `stream-reuse`, and generates `~/ransmwarefix/batch_recover.py`.

### Option B: Manual Commands

```bash
sudo apt update && sudo apt install -y build-essential gcc-multilib git python3 file ntfs-3g
mkdir -p ~/ransmwarefix && cd ~/ransmwarefix
git clone https://github.com/CLXZ4353/lockbit-rescue-v2.git
cd lockbit-rescue-v2
rm -rf _stream-reuse
git clone --depth=1 https://github.com/yohanes/lockbit-v3-linux-decryptor.git _stream-reuse
cd _stream-reuse
gcc -m32 -O0 -fno-stack-protector -D_FILE_OFFSET_BITS=64 \
    -z execstack -no-pie -Wl,-z,norelro \
    -o stream-reuse stream-reuse.c aplib.a
file stream-reuse   # Expect: ELF 32-bit LSB executable
```

---

## 5. Full-Disk Recovery Workflow (USB + Ubuntu)

1. **Disconnect the internet** on the clean Ubuntu machine after setup finishes.
2. **Connect the infected drive via USB** and list partitions:
   ```bash
   lsblk -f
   ```
3. **Run Option 2 in `./run_lockbit_recovery.sh`**, which:
   - Mounts your chosen NTFS partition **read-only** (`ntfs-3g -o ro`) at `/mnt/infected`
   - Groups all matching encrypted files by their 128-byte **KEK fingerprint**
   - Automatically selects the longest `fei_len` file in each batch as the oracle (including `~$*` lock files)
   - Decrypts into a separate output directory while preserving the original folder hierarchy
   - Writes `recovery_report.csv` (`OK`, `CHECK_DATA`, `FAIL`) and offers to unmount safely
4. **For multi-partition drives**, run Option 2 once per partition (e.g. `Users` on partition 1 → `~/RecoveredAll_Part1`, entire partition 2 → `~/RecoveredAll_Part2`).
5. **Post-recovery safety:**
   - Scan recovered output folders with updated antivirus software before copying back.
   - Never execute `.exe`, `.bat`, `.ps1`, or `.js` files from the infected drive.
   - Wipe and clean-install the OS on the infected drive before returning recovered data to it.

---

## 6. Tip: Recovering `~WRL*.tmp` Files

Microsoft Word leaves `~WRL*.tmp` auto-save/backup files in document folders. After decryption, check their real type and rename them accordingly:

```bash
mkdir -p temp_word_backups
for f in ~WRL*.tmp; do
    [ -f "$f" ] || continue
    t=$(file -b "$f")
    base=$(basename "$f" .tmp)
    if echo "$t" | grep -q "2007+"; then
        mv "$f" "temp_word_backups/${base}.docx"
    else
        mv "$f" "temp_word_backups/${base}.doc"
    fi
done
```

---

## 7. Credits

- [Calif.io — LockBit 3.0 Decryptor Research](https://www.google.com/search?q=https%3A%2F%2Fwww.calif.io%2Fblog%2Flockbit-3.0-decryptor)
- [yohanes/lockbit-v3-linux-decryptor](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2Fyohanes%2Flockbit-v3-linux-decryptor)
- [Saddytech/lockbit-rescue](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FSaddytech%2Flockbit-rescue)
- [CLXZ4353/lockbit-rescue-v2](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FCLXZ4353%2Flockbit-rescue-v2)
