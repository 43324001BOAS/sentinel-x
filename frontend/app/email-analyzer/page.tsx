import ScanTool from "../../components/ScanTool";
export default function Page(){return <ScanTool title={"Email Phishing Analyzer"} description={"Analisis header email, Reply-To, hasil autentikasi, dan URL yang tertanam."} endpoint={"/api/email/analyze"} accept={".eml,.txt"} mode={"file"} extraField={undefined}/>;}
