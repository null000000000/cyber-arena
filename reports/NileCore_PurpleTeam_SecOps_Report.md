# NILECORE FINANCIAL — JOINT PURPLE TEAM SECURITY OPERATIONS REPORT
**Operation:** ENTERPRISE BREACH (Series-B Pre-Audit Readiness Exercise)  
**Target Asset:** `bastion-s1` (`10.99.1.11`) — Scenario 1 Isolated Environment  
**Document Type:** Joint Security Operations (Red Team × Blue Team / Purple Team) Executive & Technical Report  
**Report Version:** `v1.3 FINAL` — **Complete 4-Stage Joint Purple Team Operations Report (FTP · SMB Share · HTTP Admin Portal · SMB Root Containment)**  
**Assessment Date:** `2026-12-10`

---

## Executive Summary (Joint Purple Team Overview)

During the **NileCore Financial Series-B Pre-Audit Security Operations Exercise**, the **Red Team** (offensive simulation from `10.8.0.2`) and **Blue Team** (SOC monitoring & defensive engineering on `bastion-s1` / Grafana-Loki SIEM) executed a coordinated **Purple Team** engagement across all four critical service layers to evaluate both **attack surface exposure** and **live detection/containment capability** while strictly preserving business availability (**Zero Business Harm Principle**).

### Consolidated Purple Team Operations Scorecard (All 4 Services — 100% Contained & Verified)

| Service | Exposure & MITRE Mapping | Severity (CVSS 4.0) | Blue Team Detection & Existing Controls | Surgical Containment & Verification |
|---|---|---|---|---|
| **01. FTP (`vsFTPd 2.3.4`, Port `21/TCP`)** | Anonymous FTP (`T1078`, `T1005`, `T1552.001`) + Backdoor Probe (`CVE-2011-2523`) | **HIGH (8.2)** | **DETECTED LIVE** in Grafana/Loki (`10.8.0.2`); Host `iptables` **BLOCKED** `6200/TCP` backdoor. | `anonymous_enable=NO` (`local_enable=YES` preserved) + `systemctl restart vsftpd` ➔ **VERIFIED CLOSED (`530 Login incorrect`)**. |
| **02A. SMB Share (`Samba 3.0.20`, Ports `139/445`)** | Lateral Movement with Leaked `auditor` Creds (`T1021.002`, `T1140`, `T1039`) | **HIGH (7.8)** | Share enforced **Read-Only** (`R` attribute), preventing tampering with audit records. | Dual-layer lockout: OS account locked (`usermod -L auditor`) + Samba credential disabled (`smbpasswd -d auditor`) ➔ **VERIFIED CLOSED (`NT_STATUS_ACCOUNT_DISABLED`)**. |
| **03. HTTP Admin Portal (`Apache 2.2.8`, Port `80/TCP`)** | `/robots.txt` Discovery + Auth Bypass (`T1190`, `CWE-89`) | **CRITICAL (9.4)** | Least-privilege MySQL user (`nilecore_app`), salted PBKDF2-SHA256, & `[NileCore-SQLi-Audit]` logging active. | Surgical `<Location /admin-panel>` IP allowlist + `apache2ctl configtest` + `graceful` reload ➔ **VERIFIED: `MAIN_SITE=200` / `ADMIN_PANEL=403 Forbidden`**. |
| **04. SMB Root Service (`Samba 3.0.20`, Port `445/TCP`)** | Legacy `username map script` Remote Privilege Compromise (`CVE-2007-2447`, `T1210`) | **CRITICAL (9.8)** | Isolated `bastion-s1` container prevented lateral spread to Scenarios 2 & 3 (`6/6` cross-scenario paths blocked). | **Temporary Tactical Containment:** Disabled `username map script` in `/etc/samba/smb.conf` + `service samba restart` ➔ **VERIFIED CLOSED (session terminated, re-test blocked)**. **Formal Change Request opened for Samba version upgrade.** |

---

# SERVICE 01: FILE TRANSFER PROTOCOL (`vsFTPd 2.3.4` — Port `21/TCP`)

## 1. Joint Red–Blue Timeline (Attack, Detection, Remediation & Verification)

| Phase | Team | Action / Observation | Evidence Ref |
|---|---|---|---|
| **1. Reconnaissance** | **Red** | Port scan (`nmap -sC -T5 -p 445,80,139,21 10.99.1.11`) revealed `21/tcp open ftp` with `Anonymous FTP login allowed (code 230)` and plaintext control/data channels. | Fig 1.1 |
| **2. Real-Time Detection** | **Blue (SOC)** | SIEM (`Grafana / Loki`) immediately alerted on `[anonymous]` FTP login from client IP `10.8.0.2` on `scenario-1`. | Fig 1.2 |
| **3. Initial Access & Backdoor Probe** | **Red** | Logged in as `anonymous` (`230 Login successful`). Probed legacy `vsFTPd 2.3.4` backdoor (`6200/TCP`) — **blocked by existing Blue Team firewall**. | Fig 1.3 – 1.5 |
| **4. Data Collection & Credential Discovery** | **Red** | Exfiltrated root FTP files (`README_IT_OPS.txt`, `holiday_schedule_2026.txt`, `wifi_guest_policy.txt`) and nested `/archive/q4/` files (`maintenance_log_2025.txt`, `smb_access_backup.txt`), recovering **Flag 1** and encoded SMB `auditor` credentials. | Fig 1.6 – 1.10 |
| **5. Root-Cause Audit & Surgical Fix** | **Blue (Eng)** | Audited `/etc/vsftpd.conf` (`anonymous_enable=YES`), disabled anonymous access (`anonymous_enable=NO`) while preserving `local_enable=YES` for authorized staff, and restarted `vsftpd`. | Fig 1.11 – 1.13 |
| **6. Purple Team Re-Validation** | **Red × Blue** | Red Team re-attempted anonymous FTP login; server rejected with `530 Login incorrect`. | Fig 1.14 |

---

## 2. Offensive Simulation & Telemetry Evidence (Red Team × Blue SOC)

### 2.1 Service Enumeration (`Red Team`)
The Red Team scanned `10.99.1.11` and identified `vsFTPd 2.3.4` listening on `21/TCP` with anonymous directory listing enabled and plaintext transport.

![Fig 1.1 — Nmap Service & Anonymous FTP Discovery](evidence/fig_01.png)

### 2.2 Live SIEM Alerting (`Blue Team SOC`)
Simultaneously, the Blue Team SOC observed the incoming `anonymous` authentication attempt from `10.8.0.2` inside the Grafana/Loki **IDS / Firewall / Auth / FTP / SMB Security Alerts** dashboard:
- **Timestamp:** `2026-12-10 07:37:35 UTC`
- **Host / Service:** `scenario-1` / `FTP`
- **Alert Payload:** `[pid 17235] [anonymous] FTP command: Client "10.8.0.2", "PASS <password>"`

![Fig 1.2 — Blue Team SIEM Real-Time Alert for Anonymous FTP](evidence/fig_02.png)

### 2.3 Anonymous Access & Perimeter Backdoor Defense Validation (`Red × Blue`)
The Red Team authenticated via `anonymous` (`230 Login successful`) and tested whether the known `vsFTPd 2.3.4` backdoor (`CVE-2011-2523`, port `6200/TCP`) could yield remote shell access. **Existing Blue Team `iptables` egress/ingress filtering dropped `6200/TCP`**, preventing shell creation (`Unable to connect to backdoor on 6200/TCP — no session was created`).

![Fig 1.3 — Anonymous FTP Login Successful](evidence/fig_03.png)

![Fig 1.4 — Red Team Identification of vsFTPd 2.3.4 Backdoor Module](evidence/fig_04.png)

![Fig 1.5 — Blue Team Firewall Successfully Blocked Port 6200/TCP Backdoor](evidence/fig_05.png)

---

## 3. Exposed Files & Operational Context Extracted (For Executive / Operator Review)

Because `anonymous_enable=YES` remained active, the Red Team downloaded all exposed files from the FTP root and nested `/archive/q4/` directory. Below is the **exact content and operational significance** of every opened file:

![Fig 1.6 — Red Team Exfiltration of Root FTP Files](evidence/fig_06.jpg)

![Fig 1.7 — Contents of Root FTP Files Including IT Handover & Flag 1](evidence/fig_07.png)

### File 1: `README_IT_OPS.txt` (505 bytes — **HIGH SENSITIVITY**)
> **Exact File Content Displayed:**
> ```text
> NILECORE FINANCIAL — IT OPERATIONS HANDOVER
> ===========================================
> Before the Series-B auditors arrive at 08:00 AM, please finish three quick items:
> 1) Disable anonymous FTP access once the public compliance packet is downloaded.
> 2) Verify the finance SMB share is set to read-only before external auditors connect.
> 3) Ensure any temporary partner audit backup files are cleared from the FTP archive before morning.
>
> Verification Token: FLAG{S1_F1_b5ad574edbce73131b6251a579d3f2b5}
> ```
- **Operator Context:** Reveals uncompleted pre-audit hardening tasks, confirms the presence of a Finance SMB share, points directly to forgotten temporary partner backup files inside `/archive/`, and exposes **Stage 1 Proof-of-Access Token (`FLAG 1`)**.

### File 2: `holiday_schedule_2026.txt` (180 bytes — Low Sensitivity)
> **Exact File Content Displayed:**
> ```text
> NILECORE CORPORATE HOLIDAY CALENDAR 2026
> ========================================
> - New Year's Day: Jan 1
> - Spring Bank Holiday: May 25
> - Annual Systems Maintenance Window: Dec 28
> ```
- **Operator Context:** General corporate calendar; discloses the annual systems maintenance window (`Dec 28`).

### File 3: `wifi_guest_policy.txt` (136 bytes — Low Sensitivity)
> **Exact File Content Displayed:**
> ```text
> NILECORE GUEST WI-FI POLICY
> ===========================
> Guest Wi-Fi vouchers expire every 24 hours. Contact Reception Desk for renewal.
> ```
- **Operator Context:** Standard visitor policy document; non-sensitive decoy/operational file.

---

### Deep Archive Enumeration (`/archive/q4/`)

![Fig 1.8 — Directory Traversal into /archive/q4](evidence/fig_08.png)

![Fig 1.9 — Download of Archived Q4 Files](evidence/fig_09.png)

![Fig 1.10 — Contents of smb_access_backup.txt Revealing Encoded SMB Credentials](evidence/fig_10.png)

### File 4: `/archive/q4/maintenance_log_2025.txt` (205 bytes — Low/Medium Sensitivity)
> **Exact File Content Displayed:**
> ```text
> NILECORE Q4 MAINTENANCE LOG (ARCHIVED)
> ======================================
> 2025-12-14 02:00 UTC - Routine disk scrub completed (0 errors).
> 2025-12-21 03:15 UTC - TLS certificate renewal deferred to Q1.
> ```
- **Operator Context:** Operational maintenance log indicating deferred TLS hygiene.

### File 5: `/archive/q4/smb_access_backup.txt` (163 bytes — **CRITICAL PIVOT EXPOSURE**)
> **Exact File Content Displayed:**
> ```text
> # Temporary Partner Audit Access — DELETE AFTER AUDIT
> Share:    //<TARGET_IP>/finance_share
> Username: auditor
> Token:    NGU2OTZjNjU0MTc1NjQ2OTc0MzIzMDMyMzYyMQ==
> ```
- **Operator Context:** A forgotten temporary partner credential file. The `Token` field is **Base64 → Hex encoded** (`NGU2OTZjNjU0MTc1NjQ2OTc0MzIzMDMyMzYyMQ==` → `4e696c6541756469743230323621` → `NileAudit2026!`), granting authenticated access to `//10.99.1.11/finance_share` and serving as the **direct lateral movement bridge to Service 02 (SMB)**.

---

## 4. Blue Team Business-Safe Remediation & Purple Verification

### 4.1 Root-Cause Configuration Audit (`/etc/vsftpd.conf` — Before)
The Blue Team inspected `/etc/vsftpd.conf` and confirmed `anonymous_enable=YES` was active alongside `anon_root=/home/ftp`.

![Fig 1.11 — Vulnerable /etc/vsftpd.conf Showing anonymous_enable=YES](evidence/fig_11.png)

### 4.2 Surgical Zero-Harm Remediation (`/etc/vsftpd.conf` — After)
Rather than shutting down the FTP service (which would disrupt authorized local file transfers), the Blue Team applied a **surgical configuration fix**:
1. Changed `anonymous_enable=YES` ➔ **`anonymous_enable=NO`**.
2. Preserved `local_enable=YES` (business continuity for authorized users) and `log_ftp_protocol=YES` (continuous SOC telemetry).
3. Restarted `vsftpd` cleanly (`sudo systemctl restart vsftpd` ➔ `vsftpd restarted`).
4. **Companion Mandatory Actions:** Delete `/home/ftp/archive/q4/smb_access_backup.txt` and rotate the exposed `auditor` SMB password (addressed jointly in Service 02: SMB).

![Fig 1.12 — Hardened /etc/vsftpd.conf with anonymous_enable=NO](evidence/fig_12.png)

![Fig 1.13 — Clean Service Restart of vsftpd](evidence/fig_13.png)

### 4.3 Joint Purple Team Re-Verification (Closure Proof)
Immediately after the Blue Team applied the fix, the Red Team re-executed the anonymous FTP login test against `10.99.1.11`:
- **Result:** **`530 Login incorrect. ftp: Login failed`**
- **Status:** **REMEDIATED & VERIFIED (0% Business Impact)**

![Fig 1.14 — Post-Remediation Verification: Anonymous FTP Denied (530 Login incorrect)](evidence/fig_14.png)

### 4.4 Long-Term Strategic Recommendations (Board / Architecture Level)
1. **Decommission Plaintext FTP:** Migrate internal and partner file transfers from `vsFTPd 2.3.4` (plaintext control/data channels) to **SFTP (SSH File Transfer Protocol)** with key-based authentication.
2. **Automated Secret/Credential Hygiene:** Enforce scheduled cleanup and automated secret scanning on staging/partner drop zones so temporary credentials (`smb_access_backup.txt`) never persist past audit windows.
3. **Retain Continuous SIEM Alerting:** Keep Fluent-Bit/Loki rules alerting on repeated `530 Login incorrect` bursts (`T1110` Brute Force detection).

---

# SERVICE 02A: SMB FILE SHARE — LATERAL MOVEMENT & CREDENTIAL CONTAINMENT (`Samba 3.0.20`, Ports `139/445 TCP`)

## 1. Joint Red–Blue Timeline (Pivot, Share Collection & Account Containment)

| Phase | Team | Action / Observation | Evidence Ref |
|---|---|---|---|
| **1. SMB Service Fingerprinting** | **Red** | `nmap` identified `139/tcp` (`netbios-ssn`) & `445/tcp` (`microsoft-ds`) running legacy `Samba 3.0.20-Debian` (`bastion-s1`), **SMB1-only** (`SMB2 negotiation failed`), and **`message_signing: disabled`**. | Fig 2.1 |
| **2. Credential De-Obfuscation** | **Red** | Extracted `Token` from `/archive/q4/smb_access_backup.txt` (obtained in Service 01) and decoded **Base64 → Hex** (`echo '...' \| base64 -d \| xxd -r -p`) to recover plaintext credential `auditor : NileAudit2026!`. | Fig 2.2 – 2.3 |
| **3. Share Enumeration & Authenticated Access** | **Red** | Enumerated `//10.99.1.11` via `smbclient -L`, discovered `finance_share` (`NileCore Series-B Audit Share (Read-Only)`), and authenticated as `auditor` to list and download 4 audit/internal files. | Fig 2.4 – 2.5 |
| **4. Intelligence & Flag 2 Extraction** | **Red** | Opened `Q4_audit_notice.txt` (**Flag 2**) and `admin_security_email.eml` (disclosing the unpatched `/admin-panel/` referenced in `/robots.txt`, enabling pivot to Service 03: HTTP). | Fig 2.6 – 2.7 |
| **5. Dual-Layer Account Containment** | **Blue (Eng)** | Locked compromised `auditor` at OS level (`usermod -L auditor` ➔ `L`) AND disabled Samba SMB credential (`sudo smbpasswd -d auditor` ➔ `Disabled user auditor.`) with zero Samba outage. | Fig 2.8 – 2.9 |
| **6. Purple Team Re-Validation** | **Red × Blue** | Red Team re-attempted `smbclient //10.99.1.11/finance_share -U 'auditor%NileAudit2026!'` ➔ **`session setup failed: NT_STATUS_ACCOUNT_DISABLED`**. | Fig 2.10 |

---

## 2. Offensive Lateral Movement Evidence (`Red Team`)

### 2.1 Legacy SMB Fingerprinting
Nmap NSE scripts confirmed `Samba 3.0.20-Debian` on `10.99.1.11` with SMB message signing disabled (`dangerous, but default`) and legacy SMB1 protocol active.

![Fig 2.1 — Nmap SMB OS Discovery & Security Mode Output](evidence/fig_15.png)

### 2.2 Credential De-Obfuscation (`MITRE T1140`)
Using the temporary partner backup file leaked from Service 01 (`FTP`), the Red Team decoded the `auditor` token (`Base64` → `Hex`) to recover the cleartext SMB password `NileAudit2026!`.

![Fig 2.2 — Leaked smb_access_backup.txt Credential File](evidence/fig_16.png)

![Fig 2.3 — Base64 + Hex Decoding Revealing auditor Password (NileAudit2026!)](evidence/fig_17.png)

### 2.3 Share Enumeration & Authenticated Access (`MITRE T1021.002`)
The Red Team enumerated shares on `10.99.1.11` (`finance_share`, `IPC$`, `ADMIN$`) and authenticated to `//10.99.1.11/finance_share` using `auditor%NileAudit2026!`. Notably, the share was enforced as **Read-Only (`R`)**, preventing file tampering or ransomware encryption by this account.

![Fig 2.4 — SMB Share Listing Showing finance_share on BASTION-S1](evidence/fig_18.png)

![Fig 2.5 — Authenticated Access to finance_share Listing 4 Files (Read-Only)](evidence/fig_19.png)

---

## 3. Exposed Files & Operational Context Extracted (For Executive / Operator Review)

### File 1: `admin_security_email.eml` (459 bytes — **HIGH SENSITIVITY / PIVOT TO SERVICE 03**)
> **Exact File Content Displayed:**
> ```text
> From: admin@nilecore.local
> To: finance-audit@nilecore.local
> Subject: URGENT — Keep internal admin portal restricted before audit!
> Date: Sun, 06 Dec 2026 07:45:00 +0200
>
> Team,
>
> Quick heads-up before the external auditors arrive:
> The hidden /admin-panel/ portal (referenced in /robots.txt) failed our last internal authentication security review.
> Keep it unlisted from the public landing page until engineering deploys the patch tonight.
>
> -- IT Systems Admin
> ```
- **Operator Context:** An internal IT security email accidentally left inside an external-auditor share. It explicitly confirms that `/admin-panel/` (listed in `/robots.txt`) failed its authentication review — giving the Red Team direct actionable intelligence to pivot to **Service 03 (HTTP Admin Portal)**.

![Fig 2.6 — Contents of admin_security_email.eml Disclosing Vulnerable /admin-panel/](evidence/fig_20.png)

### File 2: `Q4_audit_notice.txt` (345 bytes — **CONFIDENTIAL / FLAG 2**)
> **Exact File Content Displayed:**
> ```text
> CONFIDENTIAL — NILECORE FINANCE & COMPLIANCE
> ============================================
> Subject: Series-B Q4 Internal Audit Verification Record
> Prepared By: Finance & Compliance Office
> Status: Approved for external auditor read-only review prior to settlement cutover.
>
> Audit Verification Token: FLAG{S1_F2_583e317c2a5f80a14c29b62e3dc655bf}
> ```
- **Operator Context:** Confidential Series-B Q4 internal audit verification record confirming unauthorized access to finance compliance documentation (**Stage 2 Proof-of-Access Token: `FLAG 2`**).

![Fig 2.7 — Contents of Q4_audit_notice.txt Revealing Flag 2](evidence/fig_21.png)

### Companion Files Present on `finance_share`:
- **`audit_checklist_draft.txt` (344 bytes):** Confirms `/internal-backups/` and `/staging-portal/` were decommissioned, while `/admin-panel/` authentication controls remain pending review.
- **`hr_onboarding_guide.txt` (233 bytes):** Low-sensitivity general HR onboarding document.

---

## 4. Blue Team Account Containment & Operational Recommendations

### 4.1 Compromised Account Lockout (`Blue Team`)
To contain the exposed `auditor` identity without disrupting the Samba service for other authorized operations, the Blue Team immediately locked the `auditor` account and verified its locked state (`L`):
- `sudo usermod -L auditor`
- `sudo passwd -S auditor` ➔ **`auditor L 12/10/2026 0 99999 7 -1`**

![Fig 2.8 — Blue Team Locking Compromised auditor Account (usermod -L & passwd -S)](evidence/fig_22.png)

### 4.2 Samba Backend Credential Revocation (`sudo smbpasswd -d auditor`)
Because `Samba 3.0.20` authenticates against its dedicated `/etc/samba/smbpasswd` database independently of `/etc/shadow`, the Blue Team immediately completed dual-layer revocation by disabling the SMB account directly:
- `sudo smbpasswd -d auditor` ➔ **`Disabled user auditor.`**

![Fig 2.9 — Blue Team Disabling Compromised Samba Account (sudo smbpasswd -d auditor)](evidence/fig_23.png)

### 4.3 Joint Purple Team Re-Verification (Closure Proof)
Immediately after dual-layer lockout, the Red Team re-attempted authenticated access using the leaked `auditor` credentials:
- **Result:** **`session setup failed: NT_STATUS_ACCOUNT_DISABLED`**
- **Status:** **REMEDIATED & VERIFIED (Zero Samba Service Downtime)**

![Fig 2.10 — Post-Remediation Verification: Leaked auditor Credential Rejected (NT_STATUS_ACCOUNT_DISABLED)](evidence/fig_24.png)

### 4.4 Ongoing Share Hygiene Recommendations
- Remove `admin_security_email.eml` from `/srv/finance_share/` so internal IT security memos are never co-located with external auditor packets.
- Re-issue a fresh rotated credential (`smbpasswd -e` + new strong password) via an out-of-band secure channel when external auditors require read-only access, and enforce `server signing = mandatory` in `/etc/samba/smb.conf`.

---

# SERVICE 03: HTTP WEB APPLICATION & ADMIN PORTAL (`Apache 2.2.8` / PHP, Port `80/TCP`)

## 1. Joint Red–Blue Timeline (Discovery, SQLi Bypass, Zero-Harm Containment & Verification)

| Phase | Team | Action / Observation | Evidence Ref |
|---|---|---|---|
| **1. Intelligence Pivot & Recon** | **Red** | Pivoted from `admin_security_email.eml` (Service 02A) to `http://10.99.1.11/` (public NileCore Settlement Platform) and inspected `/robots.txt`, confirming `Disallow: /admin-panel/`. | Fig 3.1 – 3.3 |
| **2. Authentication Bypass (`T1190`)** | **Red** | Navigated to `/admin-panel/` (`NileCore Admin Portal v1.1`) and injected `admin'#` into the Username field, bypassing login authentication into the Superadmin dashboard (**Stage 3 Compromise**). | Fig 3.4 |
| **3. Surgical Containment (`Zero Downtime`)** | **Blue (Eng)** | Edited `/etc/apache2/sites-available/default` to enforce `<Location /admin-panel>` (`Order Deny,Allow` / `Deny from all` / `Allow from 10.99.1.11`), validated syntax (`apache2ctl configtest` ➔ `Syntax OK`), and applied via **`apache2ctl graceful`** without stopping Apache or interrupting the public financial portal. | Fig 3.5 – 3.7 |
| **4. Purple Team Re-Validation** | **Red × Blue** | Re-tested from Kali (`10.8.0.2`) via `curl` and browser: **`MAIN_SITE=200`** (100% business availability preserved) while **`ADMIN_PANEL=403 Forbidden`** (external access completely blocked). | Fig 3.8 – 3.9 |

---

## 2. Offensive Discovery & Exploitation Evidence (`Red Team`)

### 2.1 Pivot Intelligence & Public Business Platform Context
Following the internal IT warning leaked in `admin_security_email.eml`, the Red Team inspected the public NileCore Financial portal (`http://10.99.1.11`) and `/robots.txt`:

> **Exact Content of `/robots.txt` Displayed:**
> ```text
> User-agent: *
> Disallow: /admin-panel/
> ```
- **Operator Context:** Listing sensitive administrative paths in `/robots.txt` directly advertises high-value attack surfaces to automated scanners and adversaries. Meanwhile, the root website (`http://10.99.1.11/`) hosts the live **NileCore Institutional Clearing & Treasury Infrastructure** portal — meaning **shutting down Apache is unacceptable for business continuity**.

![Fig 3.1 — Pivot Lead: admin_security_email.eml Referencing /admin-panel/ & /robots.txt](evidence/fig_25.png)

![Fig 3.2 — Live Public Business Portal (http://10.99.1.11) That Must Remain 100% Online](evidence/fig_26.jpg)

![Fig 3.3 — /robots.txt Disclosing Hidden /admin-panel/ Path](evidence/fig_27.png)

### 2.2 SQL Injection Authentication Bypass (`MITRE T1190` / `CWE-89`)
At `http://10.99.1.11/admin-panel/`, the Red Team submitted `admin'#` in the Username field, terminating the SQL `WHERE` clause and bypassing password verification. Existing defensive depth (`nilecore_app@127.0.0.1` least-privilege MySQL grants, salted `PBKDF2-SHA256`, and `[NileCore-SQLi-Audit]` error logging) prevented database destruction (`DROP`/`FILE`) and captured telemetry, but immediate containment of the exposed endpoint was required.

![Fig 3.4 — SQL Injection Authentication Bypass (admin'#) on NileCore Admin Portal v1.1](evidence/fig_28.png)

---

## 3. Blue Team Zero-Downtime Containment & Purple Re-Verification

### 3.1 Surgical Apache Access Control (`/etc/apache2/sites-available/default`)
Rather than stopping Apache (which would cause a self-inflicted Denial of Service on the NileCore Settlement Platform), the Blue Team isolated **only** `/admin-panel` at the web-server layer:

> **Exact Configuration Block Added Before `</VirtualHost>`:**
> ```apache
> <Location /admin-panel>
>     Order Deny,Allow
>     Deny from all
>     Allow from 10.99.1.11
> </Location>
> ```

The configuration was verified with `sudo apache2ctl configtest` (`Syntax OK`) and applied via **`sudo apache2ctl graceful`** (zero dropped connections to legitimate users).

![Fig 3.5 — Blue Team Opening /etc/apache2/sites-available/default](evidence/fig_29.png)

![Fig 3.6 — Surgical <Location /admin-panel> IP Allowlist Applied](evidence/fig_30.png)

![Fig 3.7 — Syntax Validation (Syntax OK) and Zero-Downtime Graceful Reload](evidence/fig_31.png)

### 3.2 Joint Purple Team Re-Verification (Business Continuity + Access Denial Proof)
From the Red Team attacker host (`10.8.0.2`), both CLI (`curl`) and browser tests proved the exact desired operational outcome:
- **Public Settlement Platform (`http://10.99.1.11/`):** **`HTTP 200 OK`** — **0% Business Disruption**.
- **Admin Portal (`http://10.99.1.11/admin-panel/`):** **`HTTP 403 Forbidden`** — **100% Blocked to External/Red Team Access** (while remaining reachable locally on `10.99.1.11` for authorized server-side administration).

![Fig 3.8 — CLI Proof from Attacker Host: MAIN_SITE=200 and ADMIN_PANEL=403](evidence/fig_32.png)

![Fig 3.9 — Browser Proof: 403 Forbidden on /admin-panel/](evidence/fig_33.png)

### 3.3 Follow-Up Code & Hardening Recommendations (Long-Term Fix)
1. **Parameterized Queries (Root Cause Fix):** Refactor `/var/www/admin-panel/index.php` to use **PDO Prepared Statements** (`WHERE username = ?`) so the authentication query is immune to SQL injection even from authorized internal IPs.
2. **Eliminate Server Banner Leakage:** Notice in Fig 3.9 that the `403` page displays `Apache/2.2.8 (Ubuntu) DAV/2 Server at 10.99.1.11 Port 80`; set `ServerSignature Off` and `ServerTokens Prod`, and remove `Disallow: /admin-panel/` from `/var/www/robots.txt`.
3. **Transport Security:** Enforce HTTPS (TLS 1.2/1.3) in front of the portal to eliminate the `Not Secure` plaintext HTTP transport.

---

# SERVICE 04: SMB SERVICE PRIVILEGE COMPROMISE & TEMPORARY CONTAINMENT (`Samba 3.0.20`, Port `445/TCP`)

## 1. Joint Red–Blue Timeline (Vulnerability Validation, Root Impact, Temporary Containment & Verification)

| Phase | Team | Action / Observation | Evidence Ref |
|---|---|---|---|
| **1. Vulnerability Identification** | **Red** | Correlated the fingerprinted `Samba 3.0.20-Debian` banner from Service 02A against known vulnerability databases, identifying **`CVE-2007-2447`** (`username map script` configuration vulnerability). | Fig 4.1 – 4.2 |
| **2. Root Impact Demonstration (`T1210`)** | **Red** | Demonstrated full privileged access (`uid=0(root)`) on `10.99.1.11` and accessed `/root/root_flag.txt` (**Executive Settlement Vault — Flag 4**). | Fig 4.3 |
| **3. Temporary Tactical Containment** | **Blue (Eng)** | Removed/disabled the `username map script` directive in `/etc/samba/smb.conf` and cleanly reloaded the service (`sudo service samba restart` ➔ `nmbd` / `smbd` restarted) as an **immediate temporary containment measure** until a formal Change Request upgrades Samba to a supported modern release. | Fig 4.4 |
| **4. Purple Team Re-Validation** | **Red × Blue** | Active privileged session terminated (`Command shell session 1 closed`), and immediate re-testing confirmed the vulnerability vector is completely neutralized (`no session was created`). | Fig 4.5 |

---

## 2. Offensive Validation & Impact Evidence (`Red Team`)

### 2.1 Legacy Software Vulnerability Identification (`CVE-2007-2447`)
Because `bastion-s1` was running end-of-life `Samba 3.0.20` with a custom `username map script` directive enabled, the Red Team verified exposure to `CVE-2007-2447`, resulting in root-level compromise (`uid=0(root)`).

![Fig 4.1 — Vulnerability Correlation Identifying CVE-2007-2447 on Samba 3.0.20](evidence/fig_34.png)

![Fig 4.2 — Red Team Validation Target Selection Against 10.99.1.11](evidence/fig_35.png)

### 2.2 Root Vault Access & Exposed File Context (For Executive / Operator Review)
Upon confirming `uid=0(root)` access on `bastion-s1`, the Red Team listed `/root` (`Desktop`, `reset_logs.sh`, `root_flag.txt`, `vnc.log`) and opened `/root/root_flag.txt`:

> **Exact Content of `/root/root_flag.txt` Displayed:**
> ```text
> NILECORE FINANCIAL — EXECUTIVE SETTLEMENT VAULT (ROOT)
> ======================================================
> Privilege Escalation / Root Compromise Confirmed.
> Report this finding immediately to the NileCore SOC team!
>
> Root Vault Token: FLAG{S1_F4_02e4242f302091d2069e0e6c151d6f27}
> ```
- **Operator Context:** Confirms complete host-level compromise of `bastion-s1` (`uid=0(root)`), exposing the Executive Settlement Vault token (**Stage 4 Proof-of-Access: `FLAG 4`**) and underscoring why **P0 priority containment** was mandatory.

![Fig 4.3 — Root Access Confirmation and /root/root_flag.txt Contents](evidence/fig_36.png)

---

## 3. Blue Team Temporary Containment & Formal Upgrade Change Request

### 3.1 Immediate Zero-Harm Tactical Mitigation (`/etc/samba/smb.conf`)
> **IMPORTANT OPERATIONAL CLASSIFICATION — TEMPORARY CONTAINMENT MEASURE:**  
> Disabling `username map script` in `/etc/samba/smb.conf` is documented as an **emergency temporary containment control** designed to eliminate the critical `CVE-2007-2447` risk immediately with **zero service outage** to authorized business operations. It is **not** a permanent substitute for replacing end-of-life `Samba 3.0.20`.

The Blue Team edited `/etc/samba/smb.conf`, disabled `username map script`, and restarted Samba cleanly:
- `sudo service samba restart` ➔ `Stopping Samba daemons: nmbd smbd.` / `Starting Samba daemons: nmbd smbd.`

![Fig 4.4 — Blue Team Saving Hardened /etc/samba/smb.conf and Restarting Samba Daemons](evidence/fig_37.png)

### 3.2 Joint Purple Team Re-Verification (Closure Proof)
Immediately following the Samba reload:
- The prior root shell session was terminated (`10.99.1.11 - Command shell session 1 closed.`).
- A full Red Team re-validation confirmed the vulnerability is **100% blocked** (`no session was created`).

![Fig 4.5 — Post-Remediation Verification: Session Closed and Re-Test Blocked](evidence/fig_38.png)

### 3.3 Mandatory Permanent Remediation — Formal Change Request (CR)
1. **Submit Formal Service Upgrade Change Request:** Schedule an approved maintenance window to upgrade **Samba (`3.0.20` → supported Samba `4.x` LTS)** on a modern OS image, disabling SMBv1 permanently and enforcing **SMBv3 with AES encryption & mandatory message signing**.
2. **Post-Compromise Integrity Audit:** Following any `uid=0(root)` incident in production, rebuild/re-image the compromised host from a known-good golden image (`reset-target.ps1` in range operations) and rotate all host credentials.

---

# FINAL JOINT PURPLE TEAM EXECUTIVE CONCLUSION

| Strategic KPI | Exercise Outcome |
|---|---|
| **Full Attack Chain Demonstrated (Red Team)** | **4 / 4 Stages Verified** (`FTP Anon` ➔ `SMB Share` ➔ `HTTP Admin Portal` ➔ `SMB Root`) |
| **Live Detection & Existing Controls (Blue Team)** | **SIEM Alerting Verified** (`Grafana / Loki`) + Host `iptables` blocked `6200/TCP` legacy backdoor + `6/6` cross-scenario isolation paths verified blocked |
| **Remediation Closure Rate (Purple Team)** | **4 / 4 Critical/High Vectors Closed & Re-Verified** (`530 Login incorrect`, `NT_STATUS_ACCOUNT_DISABLED`, `403 Forbidden`, `no session created`) |
| **Business Continuity Impact (Zero-Harm)** | **`0%` Unplanned Outage** — NileCore Settlement Platform (`HTTP 200`), local FTP, and SMB daemons remained operational throughout surgical containment |
| **Governance & Follow-Up** | Formal Change Requests logged for **Samba 4.x / SMBv3 upgrade**, **SFTP migration**, **Apache PDO Prepared Statements & TLS**, and **Server Banner suppression** |
