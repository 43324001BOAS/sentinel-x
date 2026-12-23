import json, hashlib, shutil, uuid
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from .config import (APP_NAME, MAX_UPLOAD_MB, QUARANTINE_DIR, REPORT_DIR, CLAMSCAN_EXE, CLAMAV_DB, YARA_EXE, YARA_RULES_DIR)
from .database import init_db, save_scan, list_scans, stats, connect
from .scanners.files import scan_file
from .scanners.urls import scan_url, authenticity_check
from .scanners.spyware import analyze_spyware_artifact
from .scanners.email import analyze_email
from .scanners.ioc import extract_iocs
from .scanners.processes import process_inventory
from .scanners.qr import decode_qr

app=FastAPI(title=APP_NAME,version="1.0.0",description="Defensive malware and threat triage platform")
app.add_middleware(CORSMiddleware,allow_origins=["http://localhost:3000"],allow_credentials=True,
                   allow_methods=["*"],allow_headers=["*"])

@app.on_event("startup")
def startup(): init_db()

class URLRequest(BaseModel):
    url:str=Field(min_length=3,max_length=2048)
class IOCRequest(BaseModel):
    text:str=Field(max_length=2_000_000)
class SpywareRequest(BaseModel):
    indicators:list[str]=Field(default_factory=list,max_length=100)

@app.get("/api/health")
def health(): return {"status":"online","name":APP_NAME}
@app.get("/api/dashboard")
def dashboard():
    s=stats()
    s["recent"]=list_scans(8)
    clam_db = list(CLAMAV_DB.glob("*.cvd")) + list(CLAMAV_DB.glob("*.cld"))
    yara_rules = list(YARA_RULES_DIR.rglob("*.yar")) + list(YARA_RULES_DIR.rglob("*.yara"))
    s["engines"] = {
        "clamav": CLAMSCAN_EXE.is_file() and bool(clam_db),
        "yara": YARA_EXE.is_file() and bool(yara_rules)
    }
    return s

@app.post("/api/files/scan")
async def file_scan(file:UploadFile=File(...)):
    data=await file.read(MAX_UPLOAD_MB*1024*1024+1)
    if len(data)>MAX_UPLOAD_MB*1024*1024: raise HTTPException(413,"File melebihi batas upload.")
    result=scan_file(file.filename or "upload.bin",data)
    result["scan_id"]=save_scan("file",file.filename or "upload.bin",result)
    return result

@app.post("/api/qr/scan")
async def qr_scan(file:UploadFile=File(...)):
    data=await file.read(MAX_UPLOAD_MB*1024*1024+1)
    if len(data)>MAX_UPLOAD_MB*1024*1024: raise HTTPException(413,"File melebihi batas upload.")
    result=decode_qr(data)
    if result.get("decoded") and result.get("type")=="url":
        result["url_analysis"]=scan_url(result["content"],fetch=False)
    result["scan_id"]=save_scan("qr",file.filename or "qr-image",result)
    return result

@app.post("/api/spyware/analyze")
async def spyware_scan(file:UploadFile=File(...), indicators:str=""):
    data=await file.read(MAX_UPLOAD_MB*1024*1024+1)
    if len(data)>MAX_UPLOAD_MB*1024*1024: raise HTTPException(413,"File melebihi batas upload.")
    iocs=[x.strip() for x in indicators.split(",") if x.strip()] or None
    result=analyze_spyware_artifact(file.filename or "artifact.bin",data,iocs)
    result["scan_id"]=save_scan("spyware",file.filename or "artifact.bin",result)
    return result

@app.post("/api/url/scan")
def url_scan(req:URLRequest):
    result=scan_url(req.url)
    result["scan_id"]=save_scan("url",req.url,result)
    return result
@app.post("/api/link/check")
def link_check(req:URLRequest):
    result=authenticity_check(req.url)
    result["scan_id"]=save_scan("link",req.url,result)
    return result
@app.post("/api/email/analyze")
async def email_scan(file:UploadFile=File(...)):
    data=await file.read(5*1024*1024)
    result=analyze_email(data)
    result["scan_id"]=save_scan("email",file.filename or "email.eml",result)
    return result
@app.post("/api/ioc/extract")
def ioc_scan(req:IOCRequest): return extract_iocs(req.text)
@app.get("/api/processes")
def processes(): return process_inventory()
@app.get("/api/history")
def history(limit:int=100):
    return list_scans(max(1,min(limit,500)))
@app.get("/api/history/{scan_id}")
def history_detail(scan_id:int):
    with connect() as con:
        row=con.execute("SELECT * FROM scans WHERE id=?",(scan_id,)).fetchone()
        if not row: raise HTTPException(404,"Scan tidak ditemukan.")
        d=dict(row); d["result"]=json.loads(d.pop("result_json")); return d
@app.post("/api/quarantine")
async def quarantine_upload(file:UploadFile=File(...)):
    data=await file.read(MAX_UPLOAD_MB*1024*1024+1)
    if len(data)>MAX_UPLOAD_MB*1024*1024: raise HTTPException(413,"File melebihi batas upload.")
    digest=hashlib.sha256(data).hexdigest()
    stored=f"{uuid.uuid4().hex}.quarantined"
    path=QUARANTINE_DIR/stored
    path.write_bytes(data)
    try:
        import os
        os.chmod(path,0o600)
    except Exception: pass
    with connect() as con:
        cur=con.execute("INSERT INTO quarantined(original_name,stored_name,sha256,created_at) VALUES(?,?,?,datetime('now'))",
                        (file.filename or "upload.bin",stored,digest))
        qid=cur.lastrowid
    return {"id":qid,"original_name":file.filename,"sha256":digest,"status":"quarantined",
            "note":"Stored under SENTINEL-X quarantine; do not execute."}

@app.get("/api/quarantine")
def quarantine_list():
    with connect() as con:
        return [dict(r) for r in con.execute("SELECT id,original_name,sha256,created_at FROM quarantined ORDER BY id DESC")]
@app.get("/api/reports/export")
def export_report():
    data={"stats":stats(),"history":list_scans(500)}
    name=f"sentinel-report-{uuid.uuid4().hex[:8]}.json"
    path=REPORT_DIR/name
    path.write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding="utf-8")
    return {"filename":name,"download_url":f"/api/reports/download/{name}"}
from fastapi.responses import FileResponse
@app.get("/api/reports/download/{name}")
def download_report(name:str):
    if Path(name).name!=name: raise HTTPException(400,"Nama file tidak valid.")
    path=REPORT_DIR/name
    if not path.exists(): raise HTTPException(404,"Laporan tidak ditemukan.")
    return FileResponse(path,media_type="application/json",filename=name)
@app.get("/api/settings")
def get_settings():
    with connect() as con:
        return {r["key"]:r["value"] for r in con.execute("SELECT * FROM settings")}
@app.put("/api/settings")
def put_settings(values:dict):
    with connect() as con:
        for k,v in values.items():
            if len(k)>80: continue
            con.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(k,str(v)[:2000]))
    return {"status":"saved"}
