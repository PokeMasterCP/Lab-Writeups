# Cybersecurity Lab Write-ups

A growing collection of cybersecurity lab notes and walkthroughs from platforms such as Hack The Box, TryHackMe, CyberDefenders, and other hands-on training environments.

The goal of this repository is to document repeatable methodology, explain the reasoning behind each step, and keep a practical reference for future labs.

> [!IMPORTANT]
> These write-ups are for educational use in authorized lab environments only. Some entries may contain spoilers. Active machines, flags, credentials, and other restricted platform content should not be published.

## Featured Write-up

### [Threat Analysis & Detection Engineering Case Studies](blue_team/threat_analysis_detection_engineering_case_studies.md)

The most in-depth write-up in this repository—a sanitized four-part technical assessment completed for a Sr. SOC Analyst interview covering threat analysis, malware deobfuscation, detection engineering, and ransomware forensics:

1. **[Fileless PowerShell & Living-off-the-Land (LotL) Analysis](blue_team/threat_analysis_detection_engineering_case_studies.md#case-study-1-fileless-powershell--living-off-the-land-lotl-analysis):** Traces a multi-stage infection chain across encoded PowerShell, `regsvr32.exe` (Squiblydoo), `bitsadmin.exe` payload staging, and in-memory Meterpreter injection in `cscript.exe`.
2. **[PowerShell Worm Deobfuscation & Attribution (LitterDrifter)](blue_team/threat_analysis_detection_engineering_case_studies.md#case-study-2-powershell-worm-deobfuscation--attribution-litterdrifter):** Breaks down a Gamaredon removable-media worm with `HKCU\...\Run` persistence, `.lnk` propagation, Telegram dead-drop C2 resolution, DNS fallback, and hunting recommendations.
3. **[Threat Hunting & Detection Engineering (IcedID)](blue_team/threat_analysis_detection_engineering_case_studies.md#case-study-3-threat-hunting--detection-engineering-icedid):** Develops three behavioral Sigma rules (`rundll32.exe` from user-writeable paths, remote WMIC process creation, and Kerberoasting) with triage guidance.
4. **[Ransomware Behavioral Analysis via Procmon](blue_team/threat_analysis_detection_engineering_case_studies.md#case-study-4-ransomware-behavioral-analysis-via-procmon):** Reconstructs a 4-minute ransomware timeline covering `csrss.exe` masquerading, Tor staging, `vssadmin.exe` shadow copy enumeration, and `.no_more_ransom` encryption.

## Write-ups

### Blue Team

| Lab | Platform | Difficulty | Focus | Summary |
| --- | --- | --- | --- | --- |
| **[Threat Analysis & Detection Engineering Case Studies](blue_team/threat_analysis_detection_engineering_case_studies.md)** | Technical Assessment (Sanitized) | Sr. SOC | Threat analysis, malware deobfuscation, detection engineering, and ransomware forensics | Four-part case study covering fileless PowerShell/LotL execution, LitterDrifter worm deobfuscation and hunting, IcedID Sigma rules, and Procmon ransomware forensics. |
| [Malicious VBA](blue_team/malicious_vba.md) | Hack The Box | Easy | Static malware analysis | Hex-encoded VBA strings reveal a staged payload download, disk write through `ADODB.Stream`, and WMI-based execution. |

### DFIR

| Lab | Platform | Difficulty | Focus | Summary |
| --- | --- | --- | --- | --- |
| [BFT](dfir/bft.md) | Hack The Box | Very Easy | MFT forensics | A downloaded Google Drive archive drops `invoice.bat`; the script body is recovered straight from its resident `$MFT` record, exposing the C2 address. |
| [MangoBleed](dfir/mangobleed.md) | Hack The Box | Very Easy | Linux triage | MongoDB 8.0.16 exposed to CVE-2025-14847; connection floods followed by SSH reuse of `mongoadmin`, LinPEAS enumeration, and suspected database exfiltration. |
| [RomCom](dfir/romcom.md) | Hack The Box | Very Easy | Windows triage | A malicious RAR exploits WinRAR path traversal (CVE-2025-8088) to write a backdoor and a Startup shortcut outside the extraction directory. |
| [JetBrains](dfir/jetbrains.md) | CyberDefenders | Easy | Network forensics | TeamCity 2023.11.3 auth bypass (CVE-2024-27198) creates an admin account, uploads a plugin web shell, tampers with stored credentials, and attempts a container escape. |
| [Phishing Email](dfir/phishing_email.md) | Hack The Box | Very Easy | Phishing investigation | Email header and body review identifies a PayPal impersonation message, its sender IP, and a suspicious link on `storage[.]googleapis[.]com`. |
| [Operation Blackout 2025: Phantom Check](dfir/operation_blackout_2025_phantom_check.md) | Hack The Box | Very Easy | Windows event log analysis and virtualization detection | PowerShell logs show WMI queries, registry checks, and process comparisons used for virtualization detection. |
| [SSHole](dfir/sshole.md) | Hack The Box | Very Easy | Linux triage | Alpine Linux 3.24.3 jumpbox exposed to OpenSSH auth bypass (CVE-2026-123158); `adminsvc` login followed by internal `nc` network scanning and exfiltration to `hxxps://devv[.]coding[.]eu/process`. |

### Offensive Security

| Lab | Platform | Difficulty | Focus | Summary |
| --- | --- | --- | --- | --- |
| [Nexus](offensive_security/nexus.md) | Hack The Box | Easy | Web exploitation and Linux privilege escalation | Reused credentials and an authenticated Krayin file-upload flaw provide the foothold; a Gitea template-sync path traversal leads to root. |

## Starting a new write-up

Copy a starter template into the matching workflow folder and replace its prompts with your own notes:

- [Blue Team template](templates/blue_team.md)
- [DFIR template](templates/dfir.md)
- [Offensive Security template](templates/offensive_security.md)

See the [template guide](templates/README.md) for section selection, defanging, and publication checks.

## Repository structure

Write-ups are grouped by their primary workflow:

```
blue_team/
  malicious_vba.md
  threat_analysis_detection_engineering_case_studies.md
dfir/
  bft.md
  jetbrains.md
  mangobleed.md
  operation_blackout_2025_phantom_check.md
  phishing_email.md
  romcom.md
  sshole.md
offensive_security/
  nexus.md
templates/
  README.md
  blue_team.md
  dfir.md
  offensive_security.md
```
