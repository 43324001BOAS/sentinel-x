"use client";
import {useEffect,useState} from "react";
const API="http://127.0.0.1:8000";
export default function Quarantine(){
 const [file,setFile]=useState<File|null>(null),[rows,setRows]=useState<any[]>([]),[msg,setMsg]=useState("");
 async function load(){try{setRows(await (await fetch(API+"/api/quarantine")).json())}catch{}}
 useEffect(()=>{load()},[]);
 async function submit(){if(!file)return;const fd=new FormData();fd.append("file",file);setMsg("Mengisolasi file...");
  try{const r=await fetch(API+"/api/quarantine",{method:"POST",body:fd});const d=await r.json();if(!r.ok)throw new Error(d.detail||"Gagal");setMsg("File berhasil dimasukkan ke quarantine. SHA256: "+d.sha256);setFile(null);load()}catch(e:any){setMsg(e.message)}}
 return <div className="space-y-5"><div><h1 className="text-2xl font-bold">Quarantine Manager</h1><p className="muted mt-2 text-sm">Simpan salinan file mencurigakan ke direktori isolasi SENTINEL-X. File tidak dieksekusi.</p></div>
 <section className="panel space-y-3"><input className="field" type="file" onChange={e=>setFile(e.target.files?.[0]||null)}/><button className="btn" disabled={!file} onClick={submit}>Isolate file</button>{msg&&<p className="muted break-all text-sm">{msg}</p>}</section>
 <section className="panel"><h2 className="mb-3 font-bold">Quarantined files</h2>{rows.map(x=><div key={x.id} className="border-t border-slate-800 py-3 text-sm"><div className="font-semibold">{x.original_name}</div><div className="muted break-all text-xs">SHA256: {x.sha256}</div><div className="muted text-xs">{x.created_at}</div></div>)}{!rows.length&&<p className="muted text-sm">Belum ada file yang dikarantina.</p>}</section></div>
}
