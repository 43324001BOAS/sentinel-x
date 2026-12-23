"use client";
import Link from "next/link";
import {usePathname} from "next/navigation";
import {Shield,LayoutDashboard,FileSearch,Globe,Link2,ScanEye,Mail,QrCode,Database,Activity,History,FileBarChart,Settings,FolderSearch} from "lucide-react";
const groups=[
 {title:"OVERVIEW",items:[["Dashboard","/","LayoutDashboard"]]},
 {title:"SCANNERS",items:[["File Malware Scanner","/file-scanner","FileSearch"],["Website & URL Scanner","/url-scanner","Globe"],["Link Authenticity","/link-checker","Link2"],["Spyware Forensics","/spyware","ScanEye"],["Email Analyzer","/email-analyzer","Mail"],["QR Analyzer","/qr-scanner","QrCode"],["IOC Analyzer","/ioc-analyzer","Database"],["Process Inventory","/process-analyzer","Activity"]]},
 {title:"MANAGEMENT",items:[["Scan History","/history","History"],["Reports","/reports","FileBarChart"],["Quarantine","/quarantine","FolderSearch"],["Settings","/settings","Settings"]]}
];
const icons:any={LayoutDashboard,FileSearch,Globe,Link2,ScanEye,Mail,QrCode,Database,Activity,History,FileBarChart,FolderSearch,Settings};
export default function Sidebar(){
 const path=usePathname();
 return <aside className="w-full shrink-0 border-b border-slate-800 bg-[#0b1422] p-4 md:min-h-screen md:w-64 md:border-b-0 md:border-r">
  <div className="mb-7 flex items-center gap-3"><div className="rounded-xl bg-blue-600 p-2"><Shield size={23}/></div><div><div className="font-black tracking-wider">SENTINEL-X</div><div className="text-xs text-slate-400">THREAT INTELLIGENCE</div></div></div>
  <nav className="grid grid-cols-2 gap-1 md:block">{groups.map(g=><section key={g.title} className="mb-4"><div className="mb-2 mt-3 text-[10px] font-bold tracking-[.18em] text-slate-500">{g.title}</div>{g.items.map(([label,href,icon])=>{const I=icons[icon];return <Link key={href} href={href} className={`mb-1 flex items-center gap-3 rounded-lg px-3 py-2 text-sm ${path===href?"bg-blue-600/20 text-blue-300":"text-slate-300 hover:bg-slate-800"}`}><I size={16}/>{label}</Link>})}</section>)}</nav>
  <div className="mt-5 hidden rounded-xl border border-slate-800 p-3 text-xs text-slate-400 md:block"><span className="good">●</span> Local platform<br/>API: 127.0.0.1:8000</div>
 </aside>
}
