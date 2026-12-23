"use client";
import {useState} from "react";
const API="http://127.0.0.1:8000";
export default function ScanTool({title,description,endpoint,accept,mode="file",extraField}:{title:string;description:string;endpoint:string;accept?:string;mode?:"file"|"url"|"text";extraField?:string}){
 const [file,setFile]=useState<File|null>(null),[value,setValue]=useState(""),[extra,setExtra]=useState(""),[busy,setBusy]=useState(false),[result,setResult]=useState<any>(null),[error,setError]=useState("");
 async function submit(){
  setBusy(true);setError("");setResult(null);
  try{
   let res:Response;
   if(mode==="file"||mode==="text"){
    const fd=new FormData();
    if(file)fd.append("file",file);
    if(mode==="text")fd.append("file",new File([value],"input.txt",{type:"text/plain"}));
    if(extraField)fd.append(extraField,extra);
    res=await fetch(API+endpoint,{method:"POST",body:fd});
   }else res=await fetch(API+endpoint,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url:value})});
   const data=await res.json();if(!res.ok)throw new Error(data.detail||"Request gagal");setResult(data);
  }catch(e:any){setError(e.message||"Tidak dapat terhubung ke backend.");}
  finally{setBusy(false)}
 }
 return <div className="space-y-5"><header><h1 className="text-2xl font-bold">{title}</h1><p className="muted mt-2 text-sm">{description}</p></header>
  <section className="panel space-y-4">
   {mode==="url"?<input className="field" placeholder="https://example.com" value={value} onChange={e=>setValue(e.target.value)}/>:mode==="text"?<textarea className="field min-h-40" placeholder="Tempel teks atau IOC..." value={value} onChange={e=>setValue(e.target.value)}/>:<input className="field" type="file" accept={accept||"*/*"} onChange={e=>setFile(e.target.files?.[0]||null)}/>}
   {extraField&&<input className="field" placeholder="Custom IOC, pisahkan dengan koma (opsional)" value={extra} onChange={e=>setExtra(e.target.value)}/>}
   <button className="btn" disabled={busy||(!file&&!value)} onClick={submit}>{busy?"Memeriksa...":"Mulai Analisis"}</button>
   {error&&<p className="bad text-sm">{error}</p>}
  </section>
  {result&&<section className="panel space-y-3"><div className="flex flex-wrap items-center justify-between gap-3"><h2 className="text-lg font-bold">Hasil pemeriksaan</h2><span className={`pill ${result.verdict==="MALICIOUS"?"bad":result.verdict==="SUSPICIOUS"?"warn":"good"}`}>{result.verdict||"ANALYZED"} · {result.score??0}/100</span></div><pre className="max-h-[520px] overflow-auto whitespace-pre-wrap break-words rounded-lg bg-[#080d17] p-4 text-xs text-slate-300">{JSON.stringify(result,null,2)}</pre></section>}
 </div>
}
