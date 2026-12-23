import ScanTool from "../../components/ScanTool";
export default function Page(){return <ScanTool title={"Link Authenticity Checker"} description={"Cari indikator domain tiruan, URL shortener, punycode, dan pola phishing."} endpoint={"/api/link/check"} accept={undefined} mode={"url"} extraField={undefined}/>;}
