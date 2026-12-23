"use client";
import {useEffect,useState} from "react";
export default function Processes(){const [data,setData]=useState<any>(null);useEffect(()=>{fetch("http://127.0.0.1:8000/api/processes").then(r=>r.json()).then(setData).catch(()=>setData({error:"Backend tidak tersedia"}))},[]);
return <div className="space-y-4"><h1 className="text-2xl font-bold">Process Inventory</h1><p className="muted text-sm">Inventaris proses read-only; tidak melakukan kill atau perubahan proses.</p><div className="panel"><pre className="max-h-[70vh] overflow-auto whitespace-pre-wrap text-xs">{JSON.stringify(data,null,2)}</pre></div></div>}
