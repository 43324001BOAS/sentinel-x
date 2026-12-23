from pathlib import Path
import re
from datetime import datetime

root = Path.cwd()
files_path = root / "backend" / "scanners" / "files.py"
main_path = root / "backend" / "main.py"

files = files_path.read_text(encoding="utf-8")
main = main_path.read_text(encoding="utf-8")

# Pastikan konfigurasi executable sudah tersedia.
config_path = root / "backend" / "config.py"
config = config_path.read_text(encoding="utf-8")
required_config = [
    "CLAMSCAN_EXE", "CLAMAV_DB", "YARA_EXE", "YARA_RULES_DIR"
]
missing = [name for name in required_config if name not in config]
if missing:
    raise SystemExit("Konfigurasi belum tersedia: " + ", ".join(missing))

# Siapkan seluruh perubahan di memori terlebih dahulu.
new_files = files

new_files, count = re.subn(
    r"from \.\.config import BASE_DIR\s*\nfrom \.\.config import MAX_ARCHIVE_MEMBER_MB",
    "from ..config import (BASE_DIR, MAX_ARCHIVE_MEMBER_MB, CLAMSCAN_EXE, "
    "CLAMAV_DB, YARA_EXE, YARA_RULES_DIR)",
    new_files,
    count=1
)
if count != 1:
    raise SystemExit("Gagal menemukan import konfigurasi files.py.")

clam_function = r'''def _clam_scan(data, suffix):
    db_files = list(CLAMAV_DB.glob("*.cvd")) + list(CLAMAV_DB.glob("*.cld"))
    if not CLAMSCAN_EXE.is_file():
        return {"available": False, "note": f"Executable ClamAV tidak ditemukan: {CLAMSCAN_EXE}"}
    if not db_files:
        return {"available": False, "note": f"Database signature ClamAV tidak ditemukan: {CLAMAV_DB}"}

    path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as f:
            f.write(data)
            path = f.name

        proc = subprocess.run(
            [str(CLAMSCAN_EXE), f"--database={CLAMAV_DB}",
             "--infected", "--no-summary", path],
            capture_output=True, text=True, timeout=120
        )
        output = (proc.stdout + proc.stderr).strip()[-3000:]
        return {
            "available": True,
            "returncode": proc.returncode,
            "output": output,
            "infected": proc.returncode == 1,
            "error": output if proc.returncode not in (0, 1) else None
        }
    except Exception as e:
        return {"available": True, "error": str(e), "infected": False}
    finally:
        if path and os.path.exists(path):
            os.unlink(path)
'''

new_files, count = re.subn(
    r"def _clam_scan\(data, suffix\):.*?(?=\ndef scan_file\()",
    clam_function + "\n",
    new_files,
    count=1,
    flags=re.S
)
if count != 1:
    raise SystemExit("Gagal mengganti fungsi ClamAV.")

yara_block = r'''    rule_files = sorted(
        list(YARA_RULES_DIR.rglob("*.yar")) +
        list(YARA_RULES_DIR.rglob("*.yara"))
    ) if YARA_RULES_DIR.is_dir() else []

    yara_result = {
        "available": YARA_EXE.is_file(),
        "rules_directory": str(YARA_RULES_DIR),
        "rules_count": len(rule_files),
        "matches": []
    }

    if not YARA_EXE.is_file():
        yara_result["note"] = f"Executable YARA tidak ditemukan: {YARA_EXE}"
    elif not rule_files:
        yara_result["note"] = "Executable YARA tersedia, tetapi belum ada file aturan .yar/.yara."
    else:
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(suffix=ext or ".bin", delete=False) as f:
                f.write(data)
                temp_path = f.name

            proc = subprocess.run(
                [str(YARA_EXE), *[str(rule) for rule in rule_files], temp_path],
                capture_output=True, text=True, timeout=60
            )
            yara_result["returncode"] = proc.returncode
            yara_result["matches"] = [
                line.strip() for line in proc.stdout.splitlines() if line.strip()
            ]

            if proc.stderr:
                yara_result["stderr"] = proc.stderr[-2000:]

            if proc.returncode == 2:
                yara_result["error"] = proc.stderr[-2000:] or proc.stdout[-2000:] or "YARA gagal menjalankan pemindaian."
            elif yara_result["matches"]:
                result["score"] = min(100, result["score"] + 35)
                extra.append("YARA rule match: " + "; ".join(yara_result["matches"][:10]))

        except Exception as e:
            yara_result["error"] = str(e)
        finally:
            if temp_path and os.path.exists(temp_path):
                os.unlink(temp_path)
'''

new_files, count = re.subn(
    r"    yara_exe=shutil\.which\(\"yara\"\).*?(?=    result\[\"findings\"\])",
    yara_block + "\n",
    new_files,
    count=1,
    flags=re.S
)
if count != 1:
    raise SystemExit("Gagal menemukan blok integrasi YARA.")

# Perbarui status engine di dashboard.
new_main = main
new_main, count = re.subn(
    r"from \.config import APP_NAME, MAX_UPLOAD_MB, QUARANTINE_DIR, REPORT_DIR",
    "from .config import (APP_NAME, MAX_UPLOAD_MB, QUARANTINE_DIR, REPORT_DIR, "
    "CLAMSCAN_EXE, CLAMAV_DB, YARA_EXE, YARA_RULES_DIR)",
    new_main,
    count=1
)
if count != 1:
    raise SystemExit("Gagal memperbarui import konfigurasi main.py.")

new_main, count = re.subn(
    r'    s\["engines"\]=\{"clamav":bool\(shutil\.which\("clamscan"\)\),"yara":bool\(shutil\.which\("yara"\)\)\}',
    '''    clam_db = list(CLAMAV_DB.glob("*.cvd")) + list(CLAMAV_DB.glob("*.cld"))
    yara_rules = list(YARA_RULES_DIR.rglob("*.yar")) + list(YARA_RULES_DIR.rglob("*.yara"))
    s["engines"] = {
        "clamav": CLAMSCAN_EXE.is_file() and bool(clam_db),
        "yara": YARA_EXE.is_file() and bool(yara_rules)
    }''',
    new_main,
    count=1
)
if count != 1:
    raise SystemExit("Gagal menemukan status engine pada dashboard.")

# Validasi perubahan sebelum menyentuh file asli.
if "shutil.which(\"yara\")" in new_files or "shutil.which(\"clamscan\")" in new_files:
    raise SystemExit("Masih ditemukan pencarian executable melalui PATH.")
if "CLAMAV_DB" not in new_files or "YARA_RULES_DIR" not in new_files:
    raise SystemExit("Validasi integrasi gagal.")

backup = root / ("backup-engine-final-" + datetime.now().strftime("%Y%m%d-%H%M%S"))
backup.mkdir()
(backup / "files.py").write_text(files, encoding="utf-8")
(backup / "main.py").write_text(main, encoding="utf-8")

files_path.write_text(new_files, encoding="utf-8")
main_path.write_text(new_main, encoding="utf-8")

print("Integrasi ClamAV dan YARA berhasil diperbarui.")
print("Backup:", backup)
print("ClamAV:", "D:\\Tools\\ClamAV\\clamscan.exe")
print("YARA:", "D:\\Tools\\YARA\\yara64.exe")
