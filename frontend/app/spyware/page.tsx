import ScanTool from "../../components/ScanTool";
export default function Page(){return <ScanTool title={"Spyware & Mobile Forensics"} description={"Triage indikator dari artefak yang diperoleh secara sah. Tidak memberikan klaim deteksi Pegasus/Ghost definitif."} endpoint={"/api/spyware/analyze"} accept={"*/*"} mode={"file"} extraField={"indicators"}/>;}
