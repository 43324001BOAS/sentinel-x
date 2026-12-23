import ScanTool from "../../components/ScanTool";
export default function Page(){return <ScanTool title={"Website & URL Malware Scanner"} description={"Periksa konfigurasi URL, DNS, HTTPS, dan respons awal. Request dibatasi dan tidak mengikuti redirect."} endpoint={"/api/url/scan"} accept={undefined} mode={"url"} extraField={undefined}/>;}
