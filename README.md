# LSASS DFIR Reference

**Digital Forensics and Incident Response Analysis of the Local Security Authority Subsystem Service (LSASS)**

> Author: Amin Jlassi — Yeshiva University, M.S. in Cybersecurity (October 2025)

---

## Overview

LSASS is one of the highest-value targets on Windows because it processes and stores authentication material: tokens, Kerberos tickets, and NTLM hashes. This repository serves as a compact, actionable technical reference for DFIR practitioners covering:

- LSASS internals and architecture
- Common offensive tools and their forensic artifacts
- Detection tooling (Sysmon, Credential Guard)
- A production-ready Sigma detection rule
- An incident triage playbook

---

## Contents

```
.
├── README.md
└── rules/
    └── lsass_suspicious_process_access.yml   # Sigma rule (Sysmon EventID 10)
```

---

## 1. LSASS Internals

### Process Context

| Attribute | Expected Value |
|-----------|---------------|
| Parent Process | `wininit.exe` |
| Executable Path | `%SystemRoot%\System32\lsass.exe` |
| Session ID | `0` |
| Integrity Level | SYSTEM |
| Protection Level | PPL (Windows 8.1+) |

Any deviation from these characteristics may indicate process spoofing, masquerading, or injection.

### Key DLLs Loaded by LSASS

| DLL | Purpose |
|-----|---------|
| `lsasrv.dll` | Core functionality and policy enforcement |
| `msv1_0.dll` | NTLM authentication and local hash caching |
| `kerberos.dll` | Kerberos tickets and key exchanges |
| `wdigest.dll` | Legacy SSO (historically stored plaintext credentials) |
| `tspkg.dll` | Remote Desktop authentication |
| `cloudap.dll` | Azure AD / cloud authentication |
| `samsrv.dll` | SAM database interface |
| `lsadb.dll` | Internal LSA database operations |

### Core LSA APIs

- `LsaLogonUser()` — Main authentication entry point
- `LsaCallAuthenticationPackage()` — Invokes specific auth providers
- `LsaRegisterLogonProcess()` — Registers trusted logon processes
- `LsaEnumerateLogonSessions()` — Enumerates active logon sessions
- `LsaGetLogonSessionData()` — Retrieves session metadata

Calls occur over **ALPC channels**, limiting interaction to trusted, high-privilege processes.

### Memory and Handle Semantics

Credential material is organized by **LUID** (Locally Unique Identifier) per logon session. Accessing it requires handles with `PROCESS_VM_READ` or `PROCESS_QUERY_INFORMATION`, which typically demands `SeDebugPrivilege`.

Relevant audit event: **Event ID 4656** (Object Access Auditing must be enabled).

---

## 2. Attacker Tool Survey

### 2.1 Mimikatz

- **What it does:** Parses LSASS memory to extract plaintext passwords, NTLM hashes, Kerberos tickets via modules like `sekurlsa::logonpasswords`.
- **Key artifacts:** `mimikatz.exe`, `mimidrv.sys`, `mimilib.dll`; characteristic command strings in process memory.
- **Detection events:** Event ID 4688, 4656/4663; Sysmon EventID 10 (ProcessAccess), EventID 1.
- **Risk:** High — yields credentials enabling lateral movement and persistence.
- **Reference:** https://github.com/gentilkiwi/mimikatz

### 2.2 ProcDump (Sysinternals)

- **What it does:** Microsoft-signed utility abused to produce full LSASS memory dumps (`-ma lsass.exe`) for offline extraction.
- **Key artifacts:** `procdump.exe` / `procdump64.exe` with LSASS-targeting command lines; `.dmp` files in non-standard paths.
- **Detection events:** Event ID 4688; Sysmon EventID 10, 11 (FileCreate).
- **Risk:** High — signed binary increases evasion likelihood.
- **Reference:** https://learn.microsoft.com/en-us/sysinternals/downloads/procdump

### 2.3 Cobalt Strike (Beacon)

- **What it does:** Commercial post-exploitation framework providing in-memory reflective loading, process injection, and credential harvesting orchestration.
- **Key artifacts:** Unbacked executable memory regions in LSASS; remote thread creation (Sysmon EventID 8); C2 beacon traffic.
- **Detection events:** Sysmon EventID 8, 10; network egress to C2 infrastructure.
- **Risk:** Very High — full post-exploitation platform; pivoting to LSASS yields comprehensive compromise.
- **Reference:** https://www.cobaltstrike.com/

---

## 3. Defensive Tooling

### 3.1 Sysmon

Key events for LSASS monitoring:

| Event ID | Description | Use Case |
|----------|-------------|----------|
| 10 | ProcessAccess | Detect handle open to `lsass.exe` |
| 8 | CreateRemoteThread | Detect injection into LSASS |
| 11 | FileCreate | Identify `.dmp` file creation |
| 7 | ImageLoad | Detect suspicious DLLs loaded into LSASS |
| 1 | ProcessCreate | Full command-line capture |

**Limitations:** High event volume; records that access occurred but not what was read; must be deployed before compromise; advanced attackers may tamper with the driver.

### 3.2 Windows Defender Credential Guard

Uses **Virtualization Based Security (VBS)** to isolate LSASS secrets inside `LSAIso`, running at a higher Virtual Trust Level (VTL). Traditional LSASS dumping yields only encrypted or inaccessible data.

**Verify status:**
```powershell
Get-ComputerInfo | Select-Object -Property DeviceGuard*
```

**Limitations:** Requires TPM 2.0, UEFI, Hyper-V. Does not prevent domain-level attacks (DCSync, Golden Ticket). Not available on older/virtualized legacy systems.

### 3.3 Defense-in-Depth Summary

| Layer | Tool | Role |
|-------|------|------|
| Detection | Sysmon | Telemetry and forensic correlation |
| Prevention | Credential Guard | Hardware-backed memory isolation |
| Response | EDR (CrowdStrike, SentinelOne, etc.) | Real-time alerting and cross-host correlation |

---

## 4. Sigma Detection Rule

See [`rules/lsass_suspicious_process_access.yml`](rules/lsass_suspicious_process_access.yml).

Detects non-system processes opening handles to `lsass.exe` with memory-read permissions. Maps to **MITRE ATT&CK T1003.001** (OS Credential Dumping: LSASS Memory).

**Key access masks flagged:**

| Mask | Meaning |
|------|---------|
| `0x1410` | `VM_READ` + `QUERY_INFORMATION` |
| `0x1010` | `VM_READ` |
| `0x1438` / `0x143a` | Vendor/tool-specific combinations |

---

## 5. Triage Playbook

### Step 1 — Log Collection

**Windows Security Events:**
- `4656` — Handle to LSASS
- `4663` — Object access attempt
- `4688` — Process creation
- `4672` — SeDebugPrivilege assigned
- `4624/4625` — Logon events (timeframe correlation)

**Sysmon Events:**
- `10` — LSASS process access
- `1` — Process creation (full command-line)
- `3` — Network connection (C2)
- `8` — CreateRemoteThread into LSASS
- `11` — `.dmp` file creation

**File System:**
- Search for `*.dmp` in `C:\Windows\Temp\`, `C:\Users\*\AppData\Local\Temp\`
- Check for `mimikatz.exe`, `procdump.exe`, renamed variants
- Inspect file metadata: creation time, hash, digital signature

### Step 2 — Immediate Containment

1. Isolate host from network (maintain power for memory forensics)
2. Force password resets for all accounts logged on during incident window
3. Revoke Kerberos tickets: `klist purge` or domain-level revocation (if Golden Ticket suspected)
4. Check persistence: scheduled tasks, services, registry Run keys, WMI subscriptions
5. Preserve memory — **do not reboot**
6. Escalate to SOC/CSIRT

### Step 3 — Memory Analysis (Volatility)

```bash
# Identify running processes
vol -f memory.dmp windows.pslist

# Find hidden/terminated processes
vol -f memory.dmp windows.psscan

# Enumerate open handles to LSASS
vol -f memory.dmp windows.handles

# Detect injected code / unbacked memory
vol -f memory.dmp windows.malfind

# List DLLs in LSASS (check for malicious SSPs)
vol -f memory.dmp windows.dlllist
```

### Step 4 — Registry Checks

```
HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages
→ Verify no malicious SSPs registered

HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential
→ Should be 0; value of 1 = WDigest enabled (attacker configuration)

HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options
→ Check for debugger persistence
```

### Step 5 — Timeline Reconstruction

1. Initial access vector (phishing, exploit, RDP brute force)
2. Privilege escalation (Event ID 4672, 4624 with elevated logon)
3. Credential access (Event ID 4656, Sysmon ID 10)
4. Lateral movement (Event ID 4624 Type 3; network connections)
5. Exfiltration or impact

---

## 6. Modern Protections and Detection Challenges

Credential Guard, LSASS PPL, and ASR rules have made direct LSASS dumping significantly harder. Attackers have adapted by targeting **identity infrastructure** directly:

- SAM / `NTDS.dit` database theft
- DCSync (Active Directory replication abuse)
- Golden / Silver Ticket attacks (Kerberos forgery)

**Detection must expand beyond LSASS** to cover:
- Active Directory replication logs
- Unusual Kerberos ticket requests
- Privileged account behavior baselines
- Azure AD sign-in logs and Defender for Identity alerts (hybrid environments)

Treat LSASS hardening as one component of a larger **identity-centric defense strategy** that unifies endpoint, network, and authentication telemetry.

---

## References

- Delpy, B. (2023). *Mimikatz*. https://github.com/gentilkiwi/mimikatz
- Metcalf, S. (2015). *Unofficial guide to Mimikatz & command reference*. https://adsecurity.org/?page_id=1821
- Microsoft. (2023). *Credential Guard overview*. https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard
- Microsoft. (2023). *Protected Process Light (PPL) for LSASS*. https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-process-light
- Microsoft Sysinternals. (2025). *ProcDump v11.0*. https://learn.microsoft.com/en-us/sysinternals/downloads/procdump
- MITRE ATT&CK. (2025). *T1003.001 — OS Credential Dumping: LSASS Memory*. https://attack.mitre.org/techniques/T1003/001/
- Russinovich, M., & Garnier, T. (2021). *Sysmon v14.0*. https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

---

## License

MIT
