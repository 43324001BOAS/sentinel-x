import io, os, zipfile, tarfile, tempfile, subprocess, shutil
from pathlib import Path, PurePosixPath
from PIL import Image
import fitz
from docx import Document
from .common import analyze_bytes, sha256, verdict
from ..config import (BASE_DIR, MAX_ARCHIVE_MEMBER_MB, CLAMSCAN_EXE, CLAMAV_DB, YARA_EXE, YARA_RULES_DIR)

def _clam_scan(data, suffix):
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


def scan_file(name, data):
    ext = Path(name).suffix.lower()
    result = analyze_bytes(name,data)
    extra=[]
    try:
        if ext == ".pdf":
            doc=fitz.open(stream=data,filetype="pdf")
            text=" ".join(page.get_text() for page in doc)
            if doc.is_encrypted: extra.append("PDF is encrypted.")
            if doc.page_count > 500: extra.append("Unusually high page count.")
            if any(x in text.lower() for x in ("javascript","/openaction","/launch","/embeddedfile")):
                result["score"]=min(100,result["score"]+30); extra.append("PDF contains active-content indicators.")
            result["metadata"]={"pages":doc.page_count,"encrypted":doc.is_encrypted}
            doc.close()
        elif ext in (".png",".jpg",".jpeg",".gif",".bmp",".webp",".tiff"):
            im=Image.open(io.BytesIO(data))
            result["metadata"]={"format":im.format,"dimensions":im.size,"mode":im.mode}
            if im.width*im.height > 100_000_000:
                result["score"]=min(100,result["score"]+20); extra.append("Extremely large image dimensions.")
        elif ext in (".zip",".jar",".apk",".docx",".xlsx",".pptx"):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names=z.namelist()
                if len(names)>10000: extra.append("Archive has a very large number of entries.")
                total=0; member_findings=[]
                for info in z.infolist()[:5000]:
                    p=PurePosixPath(info.filename)
                    if p.is_absolute() or ".." in p.parts:
                        member_findings.append(f"Unsafe archive path: {info.filename[:120]}")
                    if info.file_size > MAX_ARCHIVE_MEMBER_MB*1024*1024:
                        member_findings.append(f"Large archive member: {info.filename[:120]}")
                    if not info.is_dir() and info.file_size <= MAX_ARCHIVE_MEMBER_MB*1024*1024:
                        try:
                            raw=z.read(info)
                            sub=analyze_bytes(info.filename,raw,"archive_member")
                            if sub["score"]>=35: member_findings.append(f"{info.filename}: {sub['verdict']} ({sub['score']})")
                            total += len(raw)
                        except Exception: member_findings.append(f"Could not inspect: {info.filename[:120]}")
                if member_findings:
                    result["score"]=min(100,result["score"]+min(50,10*len(member_findings)))
                    extra.extend(member_findings[:100])
                result["metadata"]={"entries":len(names),"inspected_bytes":total}
        elif ext in (".doc",".docx"):
            if ext==".docx":
                doc=Document(io.BytesIO(data))
                txt=" ".join(p.text for p in doc.paragraphs).lower()
                if "http://" in txt or "https://" in txt: extra.append("Document contains URL references.")
        elif ext in (".exe",".dll",".sys",".scr"):
            if data[:2] != b"MZ": extra.append("Extension suggests PE executable but MZ header is absent.")
            else:
                result["metadata"]={"pe_header":"MZ present"}
                for marker in (b"powershell",b"wininet",b"virtualalloc",b"writeprocessmemory"):
                    if marker in data.lower(): extra.append(f"PE contains indicator string: {marker.decode()}")
        elif ext==".apk":
            result["metadata"]={"container":"ZIP-based APK; inspect manifest and DEX indicators"}
    except Exception as e:
        extra.append(f"Format parser warning: {str(e)[:250]}")
        result["score"]=min(100,result["score"]+5)
    clam=_clam_scan(data,ext or ".bin")
    if clam.get("infected"):
        result["score"]=100
        extra.append("ClamAV reported an infection.")
    rule_files = sorted(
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

    result["findings"] += extra
    result["engines"]["clamav"]=clam
    result["engines"]["yara"]=yara_result
    result["verdict"]=verdict(result["score"])
    return result

def scan_archive(name,data):
    return scan_file(name,data)
