# GuardianX

GuardianX is a defensive, read only Windows endpoint posture monitor. It gathers local operating system facts, explains rule based findings, and stores scans and alerts in SQLite. It does not claim to detect all malware, change system settings, stop processes, or upload files.

## Install and run

Use Python 3.12+ on Windows 10/11:

```powershell
cd guardianx
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py
```

Some checks use built in PowerShell commands. Run normally first; unavailable or permission limited checks are shown as “Unable to verify.” No administrator rights are required for the basic views.

## Features

- Dashboard with a transparent score based on available firewall, antivirus, and process evidence.
- Quick and full scans run off the UI thread and persist history and findings.
- Process inventory and transparent risk indicators (temporary path, excessive CPU/RAM); no process termination.
- Network connections with owning process when accessible; unfamiliar/private addresses are not called malicious.
- Startup inventory from Windows Run keys and Startup folders.
- Read only UAC, Windows Update service, and BitLocker checks where Windows APIs are available.
- File SHA-256 baseline, verification, and optional Watchdog monitoring for add/change/delete events.
- Selected file/folder review for script-like extensions and unusual locations, explicitly labeled as heuristic indicators.
- Installed software inventory, marked for review rather than called vulnerable without verified vulnerability data.
- Security alert history, settings, and PDF report export.
- SQLite database and rotating local log under the user's local application data directory.

## Architecture

`guardianx_app/modules` contains independent read only collectors; `core` handles persistence, scoring, scanning, and monitoring; `reports` creates PDF summaries; `ui` provides the PySide6 desktop application. The database is initialized on first launch outside the source tree.

## Tests

Run the harmless local unit suite from the project directory with `python -m pytest -q`.

## Limitations

Windows Security Center and PowerShell cmdlet availability vary by Windows edition, policy, and permissions. Those checks return unavailable when they cannot be confirmed. The score uses only verified weighted categories and displays check coverage; a partial score is not an all clear. Software inventory is not a vulnerability feed and does not establish that old software is vulnerable. Publisher/signature verification and VirusTotal are not enabled; file hashes stay local. Live monitoring currently observes process starts and Watchdog file events only, while the application is open; startup, network, and system security changes are scan-time/manual checks. Detailed PDF data is generated from the current session's latest scan; old scan summaries remain in SQLite. Scan scope depends on accessible paths and selected baseline directories.

## Privacy

All checks are local. No files or system details are transmitted. The optional intelligence integration and credential storage described in the original product brief are not included in this baseline. API secrets are not collected or stored.
