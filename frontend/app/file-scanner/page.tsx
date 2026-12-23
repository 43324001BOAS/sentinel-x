import ScanTool from "../../components/ScanTool";
export default function Page(){return <ScanTool title={"File Malware Scanner"} description={"Pemeriksaan file statis, hash, metadata, format, signature, dan indikator mencurigakan."} endpoint={"/api/files/scan"} accept={"*/*"} mode={"file"} extraField={undefined}/>;}
