# SENTINEL-X
Advanced Malware & Threat Intelligence Platform

## Requirements
- Windows 10/11 64-bit
- Python 3.11+
- Node.js 20+
- npm
- Optional: ClamAV installed and `clamscan` available on PATH
- Optional: YARA installed and `yara` available on PATH

## Quick start (PowerShell)
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\setup.ps1
.\start.ps1
```
Frontend: http://localhost:3000
Backend API: http://127.0.0.1:8000
API docs: http://127.0.0.1:8000/docs

The setup script creates a Python virtual environment, installs dependencies,
creates the SQLite database, and installs frontend dependencies.

## Modules
- Dashboard
- File scanner: PDF, image, archive, folder, executable, document, APK, generic files
- URL / website reputation and configuration checks
- Link authenticity / phishing heuristic checks
- Spyware indicator triage (including user-supplied Pegasus/Ghost IOC indicators)
- Email header analyzer
- QR image decoder and URL analyzer
- IOC lookup
- Process inventory (read-only, local machine)
- Scan history, reports, quarantine, settings

## Safety model
SENTINEL-X performs static and reputation-oriented analysis. It does not execute
uploaded files, exploit websites, bypass authentication, or claim definitive
Pegasus/Ghost detection. Archive extraction is not performed; members are inspected
in memory with size and path safeguards. URL checks make limited HTTP requests and
must only be used on systems you are authorized to assess. Do not upload confidential
files to third-party reputation services.

ClamAV/YARA are optional external engines. If absent, the platform reports that
they are unavailable and continues with built-in heuristics. No scanner can guarantee
a file or device is clean.
