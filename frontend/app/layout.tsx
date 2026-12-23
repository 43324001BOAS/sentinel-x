import "./globals.css";
import type { Metadata } from "next";
import Sidebar from "../components/Sidebar";
export const metadata: Metadata = { title: "SENTINEL-X", description: "Malware and threat intelligence platform" };
export default function RootLayout({children}:{children:React.ReactNode}) {
 return <html lang="id"><body><div className="min-h-screen md:flex"><Sidebar/><main className="min-w-0 flex-1 p-5 md:p-8">{children}</main></div></body></html>;
}
