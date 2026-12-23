"use client";
import {useState} from "react";
export default function Reports(){const [msg,setMsg]=useState("");async function make(){try{const r=await fetch("http://127.0.0.1:8000/api/reports/export");const d=await r.json();setMsg("Laporan dibuat: "+d.download_url);window.open("http://127.0.0.1:8000"+d.download_url,"_blank")}catch(e){setMsg("Backend tidak tersedia.")}}
return <div className="space-y-4"><h1 className="text-2xl font-bold">Reports</h1><div className="panel"><p className="muted mb-4">Ekspor statistik dan maksimal 500 riwayat scan ke JSON.</p><button className="btn" onClick={make}>Generate JSON report</button>{msg&&<p className="mt-3 text-sm">{msg}</p>}</div></div>}
