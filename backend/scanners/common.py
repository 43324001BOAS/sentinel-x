import hashlib, shutil, subprocess
from pathlib import Path

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def run_engine(command, args, timeout=30):
    exe = shutil.which(command)
    if not exe:
        return {"available":False,"output":f"{command} tidak ditemukan pada PATH."}
    try:
        p = subprocess.run([exe,*args], capture_output=True, text=True, timeout=timeout)
        return {"available":True,"returncode":p.returncode,"output":(p.stdout+"\n"+p.stderr).strip()[-8000:]}
    except Exception as e:
        return {"available":True,"error":str(e)}

def verdict(score):
    return "MALICIOUS" if score >= 80 else "SUSPICIOUS" if score >= 35 else "NO_KNOWN_THREAT"

def analyze_bytes(name, data, category="file"):
    score, findings = 0, []
    digest = sha256(data)
    if EICAR in data:
        score += 100
        findings.append("EICAR antivirus test signature detected (test string, not live malware).")
    lower = data.lower()
    for token, points, label in [
        (b"powershell -enc",25,"Encoded PowerShell command string"),
        (b"wscript.shell",20,"Windows Script Host automation string"),
        (b"createobject(",10,"COM object creation string"),
        (b"cmd.exe /c",15,"Command shell invocation string"),
        (b"rundll32",15,"Rundll32 reference"),
        (b"javascript:",10,"Embedded javascript URI"),
        (b"eval(",8,"Dynamic eval reference"),
    ]:
        if token in lower:
            score += points
            findings.append(label)
    clam = {"available": bool(shutil.which("clamscan")), "note":"Run clamscan against the quarantined temporary file for full signature scanning."}
    yara = {"available": bool(shutil.which("yara")), "note":"YARA rule execution is performed by the file-specific scanner when configured."}
    score = min(score,100)
    return {"name":name,"category":category,"sha256":digest,"size":len(data),
            "score":score,"verdict":verdict(score),"findings":findings,
            "engines":{"clamav":clam,"yara":yara},
            "disclaimer":"Heuristic result only; absence of findings does not prove a file is safe."}
