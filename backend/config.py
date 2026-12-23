import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR.parent / ".env")
APP_NAME = os.getenv("APP_NAME", "SENTINEL-X")
DB_PATH = BASE_DIR / "sentinel.db"
UPLOAD_DIR = BASE_DIR / "uploads"
QUARANTINE_DIR = BASE_DIR / "quarantine"
REPORT_DIR = BASE_DIR / "reports"
MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "100"))
MAX_ARCHIVE_MEMBER_MB = int(os.getenv("MAX_ARCHIVE_MEMBER_MB", "25"))
URL_TIMEOUT = int(os.getenv("URL_TIMEOUT_SECONDS", "8"))
for p in (UPLOAD_DIR, QUARANTINE_DIR, REPORT_DIR):
    p.mkdir(parents=True, exist_ok=True)

# External malware scanning engines (Windows local installation).
CLAMSCAN_EXE = Path(os.getenv("CLAMSCAN_EXE", r"D:\Tools\ClamAV\clamscan.exe"))
CLAMAV_DB = Path(os.getenv("CLAMAV_DB", r"D:\Tools\ClamAV\db"))
YARA_EXE = Path(os.getenv("YARA_EXE", r"D:\Tools\YARA\yara64.exe"))
YARA_RULES_DIR = Path(os.getenv("YARA_RULES_DIR", str(BASE_DIR.parent / "yara_rules")))
