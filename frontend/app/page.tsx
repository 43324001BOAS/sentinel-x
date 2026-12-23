"use client";
import {useEffect,useState} from "react";
import Link from "next/link";
const API="http://127.0.0.1:8000";
export default function Dashboard(){
 const [data,setData]=useState<any>(null),[err,setErr]=useState("");
 useEffect(()=>{fetch(API+"/api/dashboard").then(r=>r.json()).then(setData).catch(()=>setErr("Backend belum berjalan. Jalankan start.ps1."))},[]);
 const cards=[["File Malware Scanner","/file-scanner","Analisis PDF, gambar, arsip, dokumen, executable, APK."],["Website & URL Scanner","/url-scanner","Periksa DNS, HTTPS, dan respons URL."],["Link Authenticity","/link-checker","Identifikasi domain tiruan dan pola phishing."],["Spyware Forensics","/spyware","Triage artefak dan IOC spyware."],["Email Analyzer","/email-analyzer","Analisis header email dan tautan."],["IOC Analyzer","/ioc-analyzer","Ekstrak indikator kompromi dari teks."]];
 return <div className="space-y-7"><header className="flex flex-wrap items-end justify-between gap-3"><div><div className="text-xs font-bold tracking-[.2em] text-blue-400">SECURITY OPERATIONS CENTER</div><h1 className="mt-2 text-3xl font-black">Threat Overview</h1><p className="muted mt-2">Pusat pemantauan dan analisis keamanan SENTINEL-X.</p></div><span className="pill good">LOCAL INSTANCE</span></header>
 {err&&<div className="panel bad">{err}</div>}
 <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">{[["Total scans",data?.total_scans??"—"],["Malicious",data?.malicious??"—"],["Suspicious",data?.suspicious??"—"],["No known threat",data?.clean??"—"]].map(([k,v])=><div className="panel" key={k}><div className="muted text-sm">{k}</div><div className="mt-3 text-3xl font-bold">{v}</div></div>)}</div>
 <section><h2 className="mb-3 text-lg font-bold">Security modules</h2><div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">{cards.map(([name,href,desc])=><Link href={href} key={href} className="panel transition hover:border-blue-500"><div className="font-bold">{name}</div><p className="muted mt-2 text-sm">{desc}</p><div className="mt-4 text-sm text-blue-400">Open module →</div></Link>)}</div></section>
 <section className="panel"><div className="mb-3 flex justify-between"><h2 className="font-bold">Recent scans</h2><Link className="text-sm text-blue-400" href="/history">View history →</Link></div>{data?.recent?.length?data.recent.map((x:any)=><div key={x.id} className="flex flex-wrap justify-between gap-2 border-t border-slate-800 py-3 text-sm"><span>{x.kind} · {x.target}</span><span className={x.verdict==="MALICIOUS"?"bad":x.verdict==="SUSPICIOUS"?"warn":"good"}>{x.verdict} ({x.score})</span></div>):<p className="muted text-sm">Belum ada pemeriksaan tersimpan.</p>}</section>
 <p className="muted text-xs">Engines: ClamAV {data?.engines?.clamav?"available":"not detected"} · YARA {data?.engines?.yara?"available":"not detected"}. A clean heuristic result is not proof of safety.</p>
 </div>
}
