import ScanTool from "../../components/ScanTool";
export default function Page(){return <ScanTool title="QR Code Analyzer" description="Decode QR code dari gambar. Jika berisi URL, lakukan pemeriksaan URL tanpa mengikuti redirect." endpoint="/api/qr/scan" accept="image/*" mode="file"/>;}
