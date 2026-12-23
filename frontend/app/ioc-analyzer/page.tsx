import ScanTool from "../../components/ScanTool";
export default function Page(){return <ScanTool title={"IOC Analyzer"} description={"Ekstrak URL, domain, IP publik, dan hash dari teks atau catatan insiden."} endpoint={"/api/ioc/extract"} accept={undefined} mode={"text"} extraField={undefined}/>;}
