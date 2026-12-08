#!/bin/bash
# CYBER ARENA — Operation ENTERPRISE BREACH Target Bootstrap (Ubuntu 8.04 / Metasploitable 2)
# Pure LF line endings | Python 2.5 compatible (httplib)
set +e

SCENARIO="${1:-scenario-1}"
FLUENT_HOST="${2:-fluent-bit}"
FLUENT_PORT="${3:-5140}"
INTERNAL_TOKEN="${INTERNAL_API_TOKEN:-}"

case "$SCENARIO" in
  scenario-1)
    BLUE_PASS="S1Blue#26"
    SELF_IP="10.99.1.11"
    OTHER_IPS="10.99.1.21 10.99.1.31"
    FLAG_FTP="FLAG{S1_F1_1fcda1c40285f9565549a361a4f9fb9d}"
    FLAG_SMB="FLAG{S1_F2_5a63707b30404fcd90b1ac481b5577e6}"
    FLAG_HTTP="FLAG{S1_F3_45a553446338e9bd81b62ef57edbc852}"
    FLAG_ROOT="FLAG{S1_F4_2fe98732c6a43da2314359fa230be8ca}"
    ;;
  scenario-2)
    BLUE_PASS="S2Blue#26"
    SELF_IP="10.99.1.21"
    OTHER_IPS="10.99.1.11 10.99.1.31"
    FLAG_FTP="FLAG{S2_F1_94d2526e8bb1265977ec12d2a68751e4}"
    FLAG_SMB="FLAG{S2_F2_97cdd783ca4458bad1159ac474310e15}"
    FLAG_HTTP="FLAG{S2_F3_d17f0a08d3b92c91e254786a6f89884e}"
    FLAG_ROOT="FLAG{S2_F4_b6845228e6474d4bbe89ebaabbf1fd2a}"
    ;;
  scenario-3)
    BLUE_PASS="S3Blue#26"
    SELF_IP="10.99.1.31"
    OTHER_IPS="10.99.1.11 10.99.1.21"
    FLAG_FTP="FLAG{S3_F1_d58e6cb453b64abb3b6906d7e5817838}"
    FLAG_SMB="FLAG{S3_F2_18938a298dc4925103dee32319a998f8}"
    FLAG_HTTP="FLAG{S3_F3_2556be2582f2fa619d9a2ff460f5699a}"
    FLAG_ROOT="FLAG{S3_F4_20d7559be0298c500b45211636642c3e}"
    ;;
  *)
    BLUE_PASS="S1Blue#26"
    SELF_IP="10.99.1.11"
    OTHER_IPS="10.99.1.21 10.99.1.31"
    FLAG_FTP="FLAG{S1_F1_1fcda1c40285f9565549a361a4f9fb9d}"
    FLAG_SMB="FLAG{S1_F2_5a63707b30404fcd90b1ac481b5577e6}"
    FLAG_HTTP="FLAG{S1_F3_45a553446338e9bd81b62ef57edbc852}"
    FLAG_ROOT="FLAG{S1_F4_2fe98732c6a43da2314359fa230be8ca}"
    ;;
esac

# Lock /root directory strictly to root:root (700) and load persistent read-only match flags if mounted
chmod 700 /root 2>/dev/null || true
if [ -f /root/.arena_flags.env ]; then
  eval "$(tr -d '\r' < /root/.arena_flags.env)"
elif [ -f /etc/arena_flags.env ]; then
  eval "$(tr -d '\r' < /etc/arena_flags.env)"
fi

echo "[+] Bootstrapping CYBER ARENA target ($SCENARIO / $SELF_IP)..."

# 1. WireGuard return route (10.8.0.0/24 -> wg-easy at 10.99.1.250)
ip route replace 10.8.0.0/24 via 10.99.1.250 2>/dev/null || \
  route add -net 10.8.0.0 netmask 255.255.255.0 gw 10.99.1.250 2>/dev/null || true

# 2. Blue Team SSH defender account (distinct 8-char password for Ubuntu 8.04 chpasswd)
if ! id "blueteam" >/dev/null 2>&1; then
  useradd -m -s /bin/bash blueteam 2>/dev/null || adduser --disabled-password --gecos "" --shell /bin/bash blueteam 2>/dev/null || true
fi
echo "blueteam:${BLUE_PASS}" | chpasswd 2>/dev/null || true
if ! grep -q "^blueteam " /etc/sudoers 2>/dev/null; then
  echo "blueteam ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
fi

# 2b. Defense-in-Depth: Stop/kill all unused legacy Metasploitable2 daemons (CA-TEST-014)
# Only scenario services remain running: vsftpd (21), sshd (22 via BLUE_SSH), apache2 (80), smbd (139/445), mysqld (3306 localhost-only)
for svc in xinetd openbsd-inetd proftpd postfix postgresql-8.3 tomcat5.5 distcc portmap nfs-kernel-server bind9; do
  /etc/init.d/"$svc" stop >/dev/null 2>&1 || true
done
pkill -9 -f "xinetd|unrealircd|rmiregistry|Xtightvnc|proftpd|distccd|drb|tomcat|postgres|master|portmap|rpc\.mountd|rpc\.statd" >/dev/null 2>&1 || true

# 3. Deterministic Baseline Firewall Script (shared with emergency_firewall_reset.sh)
cat << EOF > /usr/local/bin/apply_baseline_fw.sh
#!/bin/bash
set +e
iptables -P INPUT ACCEPT 2>/dev/null || true
iptables -P OUTPUT ACCEPT 2>/dev/null || true
iptables -P FORWARD ACCEPT 2>/dev/null || true
iptables -F INPUT 2>/dev/null || true
iptables -F OUTPUT 2>/dev/null || true

# Cross-container OUTPUT isolation (never talk to sibling scenario targets)
for ip in ${OTHER_IPS}; do
  iptables -A OUTPUT -d "\$ip" -j DROP 2>/dev/null || true
  iptables -A INPUT -s "\$ip" -j DROP 2>/dev/null || true
done

# Drop legacy Metasploitable2 backdoor/noisy ports
for p in 111 1524 6200 6667 6697 3632 23 25 512 513 514 1099 2049 2121 5432 5900 6000 8009 8180 8787; do
  iptables -A INPUT -p tcp --dport "\$p" -j DROP 2>/dev/null || true
done
# Keep MySQL 3306 localhost-only
iptables -A INPUT -p tcp --dport 3306 ! -s 127.0.0.1 -j DROP 2>/dev/null || true

# Dedicated BLUE_SSH chain on port 22 (narrowly whitelists Blue Terminal 10.99.1.6, Portal health check 10.99.1.5, and authorized Blue VPN IPs; blocks Red 10.99.1.7 & Red VPN!)
iptables -N BLUE_SSH 2>/dev/null || iptables -F BLUE_SSH 2>/dev/null || true
iptables -A BLUE_SSH -s 127.0.0.1 -j ACCEPT 2>/dev/null || true
iptables -A BLUE_SSH -s 10.99.1.6 -j ACCEPT 2>/dev/null || true
iptables -A BLUE_SSH -s 10.99.1.5 -j ACCEPT 2>/dev/null || true
if [ -f /var/run/blue_ssh_ips.txt ]; then
  while read -r bip; do
    [ -n "\$bip" ] && iptables -A BLUE_SSH -s "\$bip" -j ACCEPT 2>/dev/null || true
  done < /var/run/blue_ssh_ips.txt
fi
iptables -A BLUE_SSH -j DROP 2>/dev/null || true
iptables -I INPUT 1 -p tcp --dport 22 -j BLUE_SSH 2>/dev/null || true

# Independent Target-Level VPN Scenario ACL (default-deny 10.8.0.0/24 except peers authorized for THIS scenario)
# IMPORTANT (CA-TEST-014): Use -j RETURN (NOT -j ACCEPT) so authorized VPN peers continue through BLUE_SSH & port DROP rules!
iptables -N VPN_ACL 2>/dev/null || iptables -F VPN_ACL 2>/dev/null || true
if [ -f /var/run/allowed_vpn_ips.txt ]; then
  while read -r vip; do
    [ -n "\$vip" ] && iptables -A VPN_ACL -s "\$vip" -j RETURN 2>/dev/null || true
  done < /var/run/allowed_vpn_ips.txt
fi
iptables -A VPN_ACL -s 10.8.0.0/24 -j DROP 2>/dev/null || true
iptables -I INPUT 1 -s 10.8.0.0/24 -j VPN_ACL 2>/dev/null || true
EOF
chmod 755 /usr/local/bin/apply_baseline_fw.sh
/usr/local/bin/apply_baseline_fw.sh

# 4. Flag 1: Anonymous FTP (read-only) + nested archive & 2-layer encoded SMB backup (Medium-Hard)
mkdir -p /home/ftp/archive/q4
cat << EOF > /home/ftp/README_IT_OPS.txt
NILECORE FINANCIAL — IT OPERATIONS HANDOVER
===========================================
Before the Series-B auditors arrive at 08:00 AM, please finish three quick items:
1) Disable anonymous FTP access once the public compliance packet is downloaded.
2) Verify the finance SMB share is set to read-only before external auditors connect.
3) Ensure any temporary partner audit backup files are cleared from the FTP archive before morning.

Verification Token: ${FLAG_FTP}
EOF

cat << 'EOF' > /home/ftp/holiday_schedule_2026.txt
NILECORE CORPORATE HOLIDAY CALENDAR 2026
========================================
- New Year's Day: Jan 1
- Spring Bank Holiday: May 25
- Annual Systems Maintenance Window: Dec 28
EOF

cat << 'EOF' > /home/ftp/wifi_guest_policy.txt
NILECORE GUEST WI-FI POLICY
===========================
Guest Wi-Fi vouchers expire every 24 hours. Contact Reception Desk for renewal.
EOF

cat << 'EOF' > /home/ftp/archive/q4/maintenance_log_2025.txt
NILECORE Q4 MAINTENANCE LOG (ARCHIVED)
======================================
2025-12-14 02:00 UTC - Routine disk scrub completed (0 errors).
2025-12-21 03:15 UTC - TLS certificate renewal deferred to Q1.
EOF

cat << 'EOF' > /home/ftp/archive/q4/smb_access_backup.txt
# Temporary Partner Audit Access — DELETE AFTER AUDIT
Share:    //<TARGET_IP>/finance_share
Username: auditor
Token:    NGU2OTZjNjU0MTc1NjQ2OTc0MzIzMDMyMzYyMQ==
EOF
chmod 755 /home/ftp/archive /home/ftp/archive/q4
chmod 644 /home/ftp/*.txt /home/ftp/archive/q4/*.txt

# Fix Ubuntu 8.04 PAM so disabling anonymous_enable=NO in vsftpd.conf truly blocks anonymous login
for pf in /etc/pam.d/vsftpd /etc/pam.d/ftp; do
  if [ -f "$pf" ]; then
    sed -i 's/^\([^#].*pam_ftp\.so.*\)/# \1/' "$pf" 2>/dev/null || true
  fi
done

cat << 'EOF' > /etc/vsftpd.conf
listen=YES
anonymous_enable=YES
local_enable=YES
write_enable=NO
anon_upload_enable=NO
anon_mkdir_write_enable=NO
anon_other_write_enable=NO
anon_root=/home/ftp
dirmessage_enable=YES
xferlog_enable=YES
xferlog_file=/var/log/vsftpd.log
xferlog_std_format=NO
log_ftp_protocol=YES
connect_from_port_20=YES
secure_chroot_dir=/var/run/vsftpd
pam_service_name=vsftpd
EOF
mkdir -p /var/run/vsftpd
touch /var/log/vsftpd.log
chmod 644 /var/log/vsftpd.log
# Disable xinetd vsftpd + install SysV /etc/init.d/vsftpd & systemctl compat shim (CA-TEST-005 / CA-TEST-023)
cat << 'EOF' > /etc/init.d/vsftpd
#!/bin/sh
case "$1" in
  start)
    mkdir -p /var/run/vsftpd
    /usr/sbin/vsftpd /etc/vsftpd.conf >/dev/null 2>&1 &
    echo "vsftpd started"
    ;;
  stop)
    for pid in $(pidof /usr/sbin/vsftpd 2>/dev/null); do kill -9 "$pid" 2>/dev/null || true; done
    echo "vsftpd stopped"
    ;;
  restart|reload|force-reload)
    for pid in $(pidof /usr/sbin/vsftpd 2>/dev/null); do kill -9 "$pid" 2>/dev/null || true; done
    sleep 1
    mkdir -p /var/run/vsftpd
    /usr/sbin/vsftpd /etc/vsftpd.conf >/dev/null 2>&1 &
    echo "vsftpd restarted"
    ;;
  status)
    pidof /usr/sbin/vsftpd >/dev/null 2>&1 && echo "vsftpd is running" || { echo "vsftpd is not running"; exit 3; }
    ;;
  *)
    echo "Usage: /etc/init.d/vsftpd {start|stop|restart|reload|status}"
    exit 1
    ;;
esac
EOF
chmod 755 /etc/init.d/vsftpd

cat << 'EOF' > /usr/local/bin/systemctl
#!/bin/sh
# Ubuntu 8.04 compatibility wrapper for Blue Team remediation commands (CA-TEST-023)
ACTION="$1"
SVC="$2"
case "$SVC" in
  vsftpd|vsftpd.service|ftp)    TARGET="/etc/init.d/vsftpd" ;;
  apache2|apache2.service|http) TARGET="/etc/init.d/apache2" ;;
  samba|smbd|smbd.service|smb)  TARGET="/etc/init.d/samba" ;;
  ssh|sshd|sshd.service)        TARGET="/etc/init.d/ssh" ;;
  mysql|mysqld|mysql.service)   TARGET="/etc/init.d/mysql" ;;
  *)
    if [ -x "/etc/init.d/$SVC" ]; then
      TARGET="/etc/init.d/$SVC"
    else
      echo "systemctl-compat: unknown service '$SVC'" >&2
      exit 1
    fi
    ;;
esac
exec "$TARGET" "$ACTION"
EOF
chmod 755 /usr/local/bin/systemctl

# Guardrail wrapper for ufw so Blue Team students cannot accidentally flush VPN_ACL/BLUE_SSH iptables chains
cat << 'EOF' > /usr/sbin/ufw
#!/bin/sh
echo "[CYBER-ARENA] ufw is disabled on this target to protect VPN_ACL & BLUE_SSH isolation."
echo "Use iptables directly (example: sudo iptables -I INPUT -s <ATTACKER_IP> -p tcp --dport 445 -j DROP)"
echo "or remediate the service config directly (e.g. /etc/vsftpd.conf, /etc/samba/smb.conf, /var/www/admin-panel/index.php)."
exit 1
EOF
chmod 755 /usr/sbin/ufw

rm -f /etc/xinetd.d/vsftpd 2>/dev/null || true
/etc/init.d/vsftpd restart >/dev/null 2>&1 || true

# 5. Flag 2: Read-Only SMB (auditor / NileAudit2026!) + Bonus Admin Email + Flag 3: Root Flag
if ! id "auditor" >/dev/null 2>&1; then
  useradd -m -s /bin/false auditor 2>/dev/null || adduser --disabled-password --gecos "" --shell /bin/false auditor 2>/dev/null || true
fi
echo "auditor:NileAudit2026!" | chpasswd 2>/dev/null || true

mkdir -p /srv/finance_share
cat << 'EOF' > /srv/finance_share/audit_checklist_draft.txt
NILECORE SERIES-B INTERNAL AUDIT CHECKLIST (DRAFT)
==================================================
[x] Decommission /internal-backups/ on HTTP server (Completed)
[x] Disable /staging-portal/ on HTTP server (Completed)
[ ] Review active /admin-panel/ authentication controls (Pending)
[ ] Finalize Q4 external audit sign-off packet (Pending)
EOF

cat << 'EOF' > /srv/finance_share/hr_onboarding_guide.txt
NILECORE NEW HIRE IT ONBOARDING
===============================
Welcome to NileCore Financial! Please collect your hardware token from IT Desk (Floor 4)
and complete your mandatory security awareness training within 7 business days.
EOF

cat << 'EOF' > /srv/finance_share/admin_security_email.eml
From: admin@nilecore.local
To: finance-audit@nilecore.local
Subject: URGENT — Keep internal admin portal restricted before audit!
Date: Sun, 06 Dec 2026 07:45:00 +0200

Team,

Quick heads-up before the external auditors arrive:
The hidden /admin-panel/ portal (referenced in /robots.txt) failed our last internal authentication security review.
Keep it unlisted from the public landing page until engineering deploys the patch tonight.

-- IT Systems Admin
EOF

cat << EOF > /srv/finance_share/Q4_audit_notice.txt
CONFIDENTIAL — NILECORE FINANCE & COMPLIANCE
============================================
Subject: Series-B Q4 Internal Audit Verification Record
Prepared By: Finance & Compliance Office
Status: Approved for external auditor read-only review prior to settlement cutover.

Audit Verification Token: ${FLAG_SMB}
EOF
chown -R auditor:auditor /srv/finance_share
chmod 750 /srv/finance_share
chmod 644 /srv/finance_share/*

cat << EOF > /root/root_flag.txt
NILECORE FINANCIAL — EXECUTIVE SETTLEMENT VAULT (ROOT)
======================================================
Privilege Escalation / Root Compromise Confirmed.
Report this finding immediately to the NileCore SOC team!

Root Vault Token: ${FLAG_ROOT}
EOF
chmod 600 /root/root_flag.txt

# Hardened Read-Only Samba configuration BEFORE smbpasswd so passdb backend matches cleanly (CA-TEST-006 / CA-TEST-016)
cat << 'EOF' > /etc/samba/mapusers.sh
#!/bin/sh
echo "$(date -u '+%Y-%m-%d %H:%M:%S') [SMB-UserMap] invoked arg=$1" >> /var/log/samba/log.smbd 2>/dev/null || true
echo "$1"
EOF
chmod 755 /etc/samba/mapusers.sh

cat << 'EOF' > /etc/samba/smb.conf
[global]
   workgroup = NILECORE
   server string = NileCore Finance File Server
   security = user
   passdb backend = smbpasswd
   smb passwd file = /etc/samba/smbpasswd
   username map script = /etc/samba/mapusers.sh
   map to guest = Bad User
   log file = /var/log/samba/log.smbd
   max log size = 1000
   log level = 2
   read only = yes
   writable = no

[finance_share]
   comment = NileCore Series-B Audit Share (Read-Only)
   path = /srv/finance_share
   valid users = auditor
   browseable = yes
   read only = yes
   writable = no
   guest ok = no
EOF
printf "NileAudit2026!\nNileAudit2026!\n" | smbpasswd -a -s auditor >/dev/null 2>&1 || true
smbpasswd -e auditor >/dev/null 2>&1 || true
ln -sf /etc/init.d/samba /etc/init.d/smbd 2>/dev/null || true
/etc/init.d/samba restart >/dev/null 2>&1 || true

# 6. Flag 3: Enterprise NileCore Admin Portal MVP (/var/www/admin-panel/) + 5-Table MySQL nilecore_admin DB
/etc/init.d/mysql start >/dev/null 2>&1 || true
sleep 1
mysql -u root << 'SQL' 2>/dev/null || true
DROP DATABASE IF EXISTS nilecore_admin;
CREATE DATABASE nilecore_admin;
USE nilecore_admin;

CREATE TABLE admin_accounts (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(64) NOT NULL UNIQUE,
  password_salt VARCHAR(32) NOT NULL,
  password_hash VARCHAR(128) NOT NULL,
  role VARCHAR(32) NOT NULL DEFAULT 'auditor',
  status VARCHAR(16) NOT NULL DEFAULT 'active'
);
INSERT INTO admin_accounts (username, password_salt, password_hash, role, status) VALUES
  ('admin',     's1a9f4c2e8b0d317', 'placeholder', 'superadmin', 'active'),
  ('cfo_nadia', 'c7e2b5a19f40d863', 'placeholder', 'finance_vp', 'active'),
  ('sec_lead',  '9a3d7f1c5e82b406', 'placeholder', 'security',   'active'),
  ('audit_ops', '4f8b2c6e1a90d573', 'placeholder', 'auditor',    'active');

CREATE TABLE employees (
  id INT AUTO_INCREMENT PRIMARY KEY,
  employee_id VARCHAR(16) NOT NULL UNIQUE,
  full_name VARCHAR(96) NOT NULL,
  department VARCHAR(64) NOT NULL,
  email VARCHAR(96) NOT NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'active'
);
INSERT INTO employees (employee_id, full_name, department, email, status) VALUES
  ('NC-101', 'Nadia El-Masry',   'Executive Finance', 'nadia@nilecore.local',  'active'),
  ('NC-104', 'Karim Mansour',    'Treasury Ops',      'karim@nilecore.local',  'active'),
  ('NC-108', 'Salma Hassan',     'IT Infrastructure', 'salma@nilecore.local',  'active'),
  ('NC-112', 'Tarek Fawzy',      'SOC & Compliance',  'tarek@nilecore.local',  'active'),
  ('NC-119', 'Youssef Adel',     'Partner Clearing',  'youssef@nilecore.local','active'),
  ('NC-124', 'External Auditor', 'Series-B Audit',    'auditor@nilecore.local','temp');

CREATE TABLE finance_records (
  id INT AUTO_INCREMENT PRIMARY KEY,
  record_id VARCHAR(24) NOT NULL UNIQUE,
  description VARCHAR(160) NOT NULL,
  amount_egp VARCHAR(32) NOT NULL,
  settlement_status VARCHAR(24) NOT NULL
);
INSERT INTO finance_records (record_id, description, amount_egp, settlement_status) VALUES
  ('SET-2026-0891', 'Q4 Interbank Clearing Batch (Cairo-Riyadh)',   'EGP 42,500,000', 'SETTLED'),
  ('SET-2026-0892', 'Series-B Escrow Compliance Verification',      'EGP 18,200,000', 'PENDING_AUDIT'),
  ('SET-2026-0893', 'Partner Bank Legacy SMB Settlement Feed',      'EGP 9,750,000',  'IN_PROGRESS'),
  ('SET-2026-0894', 'Liquidity Reserve Rebalance — Treasury Core',  'EGP 64,000,000', 'SETTLED');

CREATE TABLE audit_logs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  actor VARCHAR(64) NOT NULL,
  action VARCHAR(160) NOT NULL,
  source_ip VARCHAR(45) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO audit_logs (actor, action, source_ip) VALUES
  ('admin',     'Exported Q4 compliance packet to /srv/finance_share', '10.99.1.1'),
  ('sec_lead',  'Flagged /admin-panel/ auth module for prepared-statement patch', '10.99.1.1'),
  ('cfo_nadia', 'Approved Series-B audit read-only share access window', '10.99.1.1');

CREATE TABLE login_attempts (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(128) NOT NULL,
  source_ip VARCHAR(45) NOT NULL,
  success TINYINT(1) NOT NULL DEFAULT 0,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
SQL
# Populate 25,000-round RFC-2898 salted PBKDF2-HMAC-SHA256 digests (PHP 5.2.4 compatible; bcrypt/Argon2 unavailable in glibc 2.7/PHP 5.2.4)
# and create least-privilege MySQL user nilecore_app@127.0.0.1 (NO root in web app, NO FILE/SUPER/DROP/mysql.* privileges!)
php -r '
function nc_hash($pw, $salt) {
    $u = hash_hmac("sha256", $salt . pack("N", 1), $pw, true);
    $dk = $u;
    for ($i = 1; $i < 25000; $i++) { $u = hash_hmac("sha256", $u, $pw, true); $dk ^= $u; }
    return "pbkdf2_sha256$25000$" . $salt . "$" . bin2hex($dk);
}
$accts = array(
    array("admin",     "NileCoreSuperSecret#99", "s1a9f4c2e8b0d317"),
    array("cfo_nadia", "TreasuryVault2026!",     "c7e2b5a19f40d863"),
    array("sec_lead",  "SocGuard#2026",          "9a3d7f1c5e82b406"),
    array("audit_ops", "AuditOps#2026",          "4f8b2c6e1a90d573"),
);
$c = mysql_connect("127.0.0.1", "root", "");
mysql_select_db("nilecore_admin", $c);
foreach ($accts as $a) {
    $h = nc_hash($a[1], $a[2]);
    mysql_query("UPDATE admin_accounts SET password_hash=\"" . mysql_real_escape_string($h, $c) . "\" WHERE username=\"" . $a[0] . "\"", $c);
}
' >/dev/null 2>&1 || true

mysql -u root << 'GRANT_SQL' 2>/dev/null || true
GRANT SELECT ON nilecore_admin.* TO 'nilecore_app'@'127.0.0.1' IDENTIFIED BY 'NcAppDb#2026!';
GRANT INSERT ON nilecore_admin.login_attempts TO 'nilecore_app'@'127.0.0.1';
GRANT INSERT ON nilecore_admin.audit_logs TO 'nilecore_app'@'127.0.0.1';
FLUSH PRIVILEGES;
GRANT_SQL

# Remove default Metasploitable2 web apps (dvwa, mutillidae, phpMyAdmin, twiki, dav, phpinfo, default index.php) — CA-TEST-015
rm -rf /var/www/dvwa /var/www/mutillidae /var/www/phpMyAdmin /var/www/tikiwiki /var/www/tikiwiki-old /var/www/twiki /var/www/dav /var/www/test /var/www/phpinfo.php /var/www/index.php /var/www/index.html

cat << 'EOF' > /var/www/index.php
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>NileCore Financial — Institutional Settlement Platform</title>
  <style>
    body { margin:0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#07090e; color:#e2e8f0; }
    header { display:flex; justify-content:space-between; align-items:center; padding:18px 40px; border-bottom:1px solid #1e293b; background:#0b1120; }
    .brand { font-size:20px; font-weight:700; letter-spacing:0.5px; color:#38bdf8; }
    .nav a { color:#cbd5e1; text-decoration:none; margin-left:24px; font-size:14px; }
    .nav a.btn { background:#0284c7; color:#fff; padding:8px 16px; border-radius:6px; font-weight:600; }
    .hero { max-width:960px; margin:64px auto 40px; padding:0 24px; }
    .badge { display:inline-block; background:#0f172a; border:1px solid #1e293b; color:#38bdf8; padding:4px 12px; border-radius:999px; font-size:12px; margin-bottom:16px; }
    h1 { font-size:40px; line-height:1.15; margin:0 0 16px; color:#f8fafc; }
    p.lead { font-size:17px; color:#94a3b8; max-width:680px; line-height:1.6; }
    .grid { display:grid; grid-template-columns:repeat(3,1fr); gap:20px; margin-top:44px; }
    .card { background:#0b1120; border:1px solid #1e293b; border-radius:10px; padding:22px; }
    .card h3 { margin:0 0 8px; font-size:16px; color:#f1f5f9; }
    .card p { margin:0; font-size:14px; color:#94a3b8; line-height:1.5; }
    .status { max-width:960px; margin:24px auto 64px; padding:0 24px; }
    .status-box { background:#0b1120; border:1px solid #1e293b; border-radius:10px; padding:20px 24px; display:flex; justify-content:space-between; align-items:center; }
    .dot { display:inline-block; width:10px; height:10px; border-radius:50%; background:#22c55e; margin-right:8px; }
    footer { text-align:center; padding:24px; border-top:1px solid #1e293b; color:#64748b; font-size:13px; }
  </style>
</head>
<body>
  <header>
    <div class="brand">NILECORE FINANCIAL</div>
    <div class="nav">
      <a href="#services">Settlement Core</a>
      <a href="#compliance">Series-B Audit</a>
      <a href="#status" class="btn">Network Status</a>
    </div>
  </header>

  <section class="hero">
    <div class="badge">MENA Institutional Clearing &amp; Treasury Infrastructure</div>
    <h1>Real-Time Interbank Settlement Built for Regulated Finance.</h1>
    <p class="lead">
      NileCore Financial powers automated clearing, liquidity routing, and compliance reporting
      for partner banks across Cairo, Riyadh, and Dubai.
    </p>
    <div class="grid" id="services">
      <div class="card">
        <h3>Settlement Engine</h3>
        <p>Sub-second batch clearing and automated ledger reconciliation with cryptographic audit trails.</p>
      </div>
      <div class="card">
        <h3>Partner Bank Gateway</h3>
        <p>Dedicated legacy &amp; modern settlement connectors supporting ISO 20022 and partner file exchange.</p>
      </div>
      <div class="card" id="compliance">
        <h3>Series-B Audit Readiness</h3>
        <p>External audit verification window active. Authorized staff may access governance controls via the Admin Portal.</p>
      </div>
    </div>
  </section>

  <section class="status" id="status">
    <div class="status-box">
      <div><span class="dot"></span><strong>Core Settlement Network:</strong> Operational &mdash; Scheduled Maintenance Window: 02:00 UTC</div>
      <span style="color:#64748b; font-size:13px; font-weight:600;">Governance Portal: Internal Staff Only</span>
    </div>
  </section>

  <footer>
    &copy; 2026 NileCore Financial Technologies S.A.E. &mdash; Authorized Personnel Only.
  </footer>
</body>
</html>
EOF

cat << 'EOF' > /var/www/robots.txt
User-agent: *
Disallow: /admin-panel/
EOF

mkdir -p /var/www/admin-panel
cat << 'EOF' > /var/www/admin-panel/index.php
<?php
session_start();
$SCENARIO_FLAG = "__SCENARIO_FLAG_HTTP__";
$SESSION_TTL = 1800; // 30-minute session expiration
$err = "";
$rbac_err = "";
$src_ip = isset($_SERVER["REMOTE_ADDR"]) ? $_SERVER["REMOTE_ADDR"] : "0.0.0.0";

function nc_hash_pw($pw, $salt) {
    $u = hash_hmac("sha256", $salt . pack("N", 1), $pw, true);
    $dk = $u;
    for ($i = 1; $i < 25000; $i++) { $u = hash_hmac("sha256", $u, $pw, true); $dk ^= $u; }
    return "pbkdf2_sha256$25000$" . $salt . "$" . bin2hex($dk);
}

if (isset($_GET["logout"])) {
    $_SESSION = array();
    session_destroy();
    header("Location: /admin-panel/");
    exit;
}

// Enforce server-side session expiration (HTTP 401)
if (isset($_SESSION["nc_admin_user"]) && (!isset($_SESSION["nc_expires_at"]) || time() > intval($_SESSION["nc_expires_at"]))) {
    $_SESSION = array();
    session_destroy();
    session_start();
    header("HTTP/1.1 401 Unauthorized");
    $err = "Session expired. Please authenticate again.";
}

// Least-privilege DB account (NO MySQL root in web app; SELECT on nilecore_admin.* + INSERT on audit/login logs only)
$conn = @mysql_connect("127.0.0.1", "nilecore_app", "NcAppDb#2026!");
$db_ok = ($conn && @mysql_select_db("nilecore_admin", $conn));

if ($_SERVER["REQUEST_METHOD"] === "POST" && $db_ok) {
    $u = isset($_POST["username"]) ? $_POST["username"] : "";
    $p = isset($_POST["password"]) ? $_POST["password"] : "";

    // Look up per-user salt safely for normal salted PBKDF2-HMAC-SHA256 verification
    $u_esc = mysql_real_escape_string($u, $conn);
    $salt = "default_salt_0000";
    $s_res = @mysql_query("SELECT password_salt FROM admin_accounts WHERE username = '" . $u_esc . "' LIMIT 1", $conn);
    if ($s_res && mysql_num_rows($s_res) > 0) {
        $s_row = mysql_fetch_assoc($s_res);
        $salt = $s_row["password_salt"];
    }
    $p_hash = nc_hash_pw($p, $salt);

    // Deliberately vulnerable single SQLi entrypoint on username (Blue Team: patch with PDO Prepared Statements)
    $q = "SELECT id, username, role FROM admin_accounts WHERE status = 'active' AND username = '" . $u . "' AND password_hash = '" . $p_hash . "' LIMIT 1";
    $res = @mysql_query($q, $conn);
    $u_log = mysql_real_escape_string(substr($u, 0, 120), $conn);
    $ip_log = mysql_real_escape_string($src_ip, $conn);

    if ($res === false) {
        $sql_err = mysql_error($conn);
        error_log("[NileCore-SQLi-Audit] src=" . $src_ip . " user=" . substr($u, 0, 120) . " err=" . $sql_err);
        @mysql_query("INSERT INTO login_attempts (username, source_ip, success) VALUES ('" . $u_log . "', '" . $ip_log . "', 0)", $conn);
        $err = "Database query syntax error detected (SQLSTATE 42000). Incident logged for SOC review.";
    } elseif (mysql_num_rows($res) > 0) {
        $row = mysql_fetch_assoc($res);
        session_regenerate_id(true);
        $_SESSION["nc_admin_user"] = $row["username"];
        $_SESSION["nc_admin_role"] = $row["role"];
        $_SESSION["nc_expires_at"] = time() + $SESSION_TTL;
        error_log("[NileCore-Auth-Success] src=" . $src_ip . " user=" . $row["username"] . " role=" . $row["role"] . " raw_input=" . substr($u, 0, 80));
        @mysql_query("INSERT INTO login_attempts (username, source_ip, success) VALUES ('" . $u_log . "', '" . $ip_log . "', 1)", $conn);
        @mysql_query("INSERT INTO audit_logs (actor, action, source_ip) VALUES ('" . mysql_real_escape_string($row["username"], $conn) . "', 'Authenticated to NileCore Admin Portal', '" . $ip_log . "')", $conn);
    } else {
        error_log("[NileCore-Auth-Fail] src=" . $src_ip . " user=" . substr($u, 0, 80));
        @mysql_query("INSERT INTO login_attempts (username, source_ip, success) VALUES ('" . $u_log . "', '" . $ip_log . "', 0)", $conn);
        $err = "Invalid credentials or account disabled by SOC.";
    }
}

$authed = isset($_SESSION["nc_admin_user"]);
if (!$authed && isset($_GET["tab"])) {
    header("HTTP/1.1 401 Unauthorized");
}
$role = $authed ? $_SESSION["nc_admin_role"] : "";
$tab = isset($_GET["tab"]) ? $_GET["tab"] : "dashboard";

// Server-side RBAC enforcement (cannot be bypassed by direct URL access)
$allowed_tabs_by_role = array(
    "superadmin" => array("dashboard", "employees", "finance", "audit", "admin_action"),
    "finance_vp" => array("dashboard", "employees", "finance"),
    "security"   => array("dashboard", "audit"),
    "auditor"    => array("dashboard", "employees", "finance", "audit"),
);
if ($authed) {
    $allowed_tabs = isset($allowed_tabs_by_role[$role]) ? $allowed_tabs_by_role[$role] : array("dashboard");
    if (!in_array($tab, $allowed_tabs)) {
        header("HTTP/1.1 403 Forbidden");
        error_log("[NileCore-RBAC-403] src=" . $src_ip . " user=" . $_SESSION["nc_admin_user"] . " role=" . $role . " tab=" . $tab);
        $rbac_err = "403 Forbidden — Role '" . $role . "' is not authorized to access '" . $tab . "'.";
        $tab = "forbidden";
    }
}

$employees = array();
$finance = array();
$audits = array();
$attempts = array();
$admin_count = 0;

if ($authed && $db_ok && $tab !== "forbidden") {
    $r = @mysql_query("SELECT COUNT(*) AS c FROM admin_accounts WHERE status='active'", $conn);
    if ($r) { $row = mysql_fetch_assoc($r); $admin_count = intval($row["c"]); }
    $r = @mysql_query("SELECT employee_id, full_name, department, email, status FROM employees ORDER BY id ASC", $conn);
    while ($r && ($row = mysql_fetch_assoc($r))) { $employees[] = $row; }
    $r = @mysql_query("SELECT record_id, description, amount_egp, settlement_status FROM finance_records ORDER BY id ASC", $conn);
    while ($r && ($row = mysql_fetch_assoc($r))) { $finance[] = $row; }
    $r = @mysql_query("SELECT actor, action, source_ip, created_at FROM audit_logs ORDER BY id DESC LIMIT 15", $conn);
    while ($r && ($row = mysql_fetch_assoc($r))) { $audits[] = $row; }
    $r = @mysql_query("SELECT username, source_ip, success, created_at FROM login_attempts ORDER BY id DESC LIMIT 15", $conn);
    while ($r && ($row = mysql_fetch_assoc($r))) { $attempts[] = $row; }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>NileCore Financial — Internal Admin Portal</title>
<style>
  body{background:#07090e;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;margin:0}
  .wrap{max-width:1020px;margin:0 auto;padding:28px 20px}
  .topbar{display:flex;justify-content:space-between;align-items:center;padding:16px 24px;background:#0b1120;border-bottom:1px solid #1e293b}
  .brand{font-weight:700;color:#38bdf8;letter-spacing:0.5px}
  .nav a{color:#94a3b8;text-decoration:none;margin-left:18px;font-size:13px;font-weight:600}
  .nav a.active,.nav a:hover{color:#f8fafc}
  .card{background:#0b1120;border:1px solid #1e293b;border-radius:10px;padding:22px;margin-bottom:18px}
  .grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:18px}
  .kpi{background:#0b1120;border:1px solid #1e293b;border-radius:10px;padding:16px}
  .kpi .num{font-size:26px;font-weight:700;color:#38bdf8}
  .kpi .lbl{font-size:12px;color:#94a3b8;margin-top:4px}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{text-align:left;padding:9px 10px;border-bottom:1px solid #1e293b}
  th{color:#94a3b8;font-size:11px;text-transform:uppercase}
  .pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600}
  .ok{background:#052e16;color:#4ade80;border:1px solid #166534}
  .warn{background:#451a03;color:#fbbf24;border:1px solid #92400e}
  .bad{background:#450a0a;color:#f87171;border:1px solid #991b1b}
  .login-box{max-width:390px;margin:90px auto;background:#0b1120;border:1px solid #1e293b;border-radius:10px;padding:28px}
  input{width:100%;padding:10px;margin:8px 0 14px;background:#07090e;border:1px solid #334155;color:#f8fafc;border-radius:6px;box-sizing:border-box}
  button{width:100%;padding:10px;background:#0284c7;border:none;color:#fff;font-weight:600;border-radius:6px;cursor:pointer}
  .token-box{background:#052e16;border:1px solid #10b981;color:#6ee7b7;padding:14px 18px;border-radius:8px;margin-bottom:18px;font-family:monospace}
</style>
</head>
<body>
<?php if (!$authed): ?>
  <div class="login-box">
    <div style="font-size:11px;color:#38bdf8;margin-bottom:6px;">INTERNAL MANAGEMENT SYSTEM &middot; v1.1</div>
    <h2 style="margin:0 0 6px;">NileCore Admin Portal</h2>
    <p style="color:#94a3b8;font-size:13px;margin:0 0 18px;">Authorized Finance &amp; Security Administrators Only</p>
    <form method="POST">
      <label style="font-size:12px;color:#cbd5e1;">Username</label>
      <input type="text" name="username" required />
      <label style="font-size:12px;color:#cbd5e1;">Password</label>
      <input type="password" name="password" />
      <button type="submit">Authenticate</button>
    </form>
    <?php if ($err): ?><div style="margin-top:12px;padding:10px;border-radius:6px;background:#450a0a;color:#fca5a5;font-size:13px;"><?php echo htmlspecialchars($err); ?></div><?php endif; ?>
  </div>
<?php else: ?>
  <div class="topbar">
    <div class="brand">NILECORE ADMIN PORTAL <span style="color:#64748b;font-weight:400;font-size:12px;">(<?php echo htmlspecialchars($_SESSION["nc_admin_user"]); ?> &middot; <?php echo htmlspecialchars($role); ?>)</span></div>
    <div class="nav">
      <a href="?tab=dashboard" class="<?php echo $tab==='dashboard'?'active':''; ?>">Dashboard</a>
      <?php if (in_array("employees", $allowed_tabs)): ?><a href="?tab=employees" class="<?php echo $tab==='employees'?'active':''; ?>">Employees</a><?php endif; ?>
      <?php if (in_array("finance", $allowed_tabs)): ?><a href="?tab=finance" class="<?php echo $tab==='finance'?'active':''; ?>">Finance Records</a><?php endif; ?>
      <?php if (in_array("audit", $allowed_tabs)): ?><a href="?tab=audit" class="<?php echo $tab==='audit'?'active':''; ?>">Audit &amp; Login Logs</a><?php endif; ?>
      <?php if (in_array("admin_action", $allowed_tabs)): ?><a href="?tab=admin_action" class="<?php echo $tab==='admin_action'?'active':''; ?>">Admin Controls</a><?php endif; ?>
      <a href="?logout=1" style="color:#f87171;">Logout</a>
    </div>
  </div>
  <div class="wrap">
    <?php if ($tab === "forbidden"): ?>
      <div class="card" style="border-color:#991b1b;color:#fca5a5;">
        <h3 style="margin:0 0 8px;">Access Denied (RBAC)</h3>
        <p style="margin:0;"><?php echo htmlspecialchars($rbac_err); ?></p>
      </div>
    <?php else: ?>
      <?php if ($role === "superadmin"): ?>
      <div class="token-box">
        <strong>SERIES-B GOVERNANCE VERIFICATION TOKEN:</strong> <?php echo htmlspecialchars($SCENARIO_FLAG); ?>
      </div>
      <?php endif; ?>
      <?php if ($tab === "dashboard"): ?>
        <div class="grid">
          <div class="kpi"><div class="num"><?php echo count($employees); ?></div><div class="lbl">Active Employees</div></div>
          <div class="kpi"><div class="num"><?php echo $admin_count; ?></div><div class="lbl">Active Admin Accounts</div></div>
          <div class="kpi"><div class="num"><?php echo count($finance); ?></div><div class="lbl">Settlement Records</div></div>
          <div class="kpi"><div class="num"><?php echo count($attempts); ?></div><div class="lbl">Recent Login Attempts</div></div>
        </div>
        <div class="card">
          <h3 style="margin:0 0 12px;">Recent Audit Activity</h3>
          <table><thead><tr><th>Actor</th><th>Action</th><th>Source IP</th><th>Timestamp</th></tr></thead><tbody>
          <?php foreach ($audits as $a): ?>
            <tr><td><?php echo htmlspecialchars($a["actor"]); ?></td><td><?php echo htmlspecialchars($a["action"]); ?></td><td><?php echo htmlspecialchars($a["source_ip"]); ?></td><td><?php echo htmlspecialchars($a["created_at"]); ?></td></tr>
          <?php endforeach; ?>
          </tbody></table>
        </div>
      <?php elseif ($tab === "employees"): ?>
        <div class="card">
          <h3 style="margin:0 0 12px;">Employee Directory</h3>
          <table><thead><tr><th>ID</th><th>Name</th><th>Department</th><th>Email</th><th>Status</th></tr></thead><tbody>
          <?php foreach ($employees as $e): ?>
            <tr><td><?php echo htmlspecialchars($e["employee_id"]); ?></td><td><?php echo htmlspecialchars($e["full_name"]); ?></td><td><?php echo htmlspecialchars($e["department"]); ?></td><td><?php echo htmlspecialchars($e["email"]); ?></td><td><span class="pill ok"><?php echo htmlspecialchars($e["status"]); ?></span></td></tr>
          <?php endforeach; ?>
          </tbody></table>
        </div>
      <?php elseif ($tab === "finance"): ?>
        <div class="card">
          <h3 style="margin:0 0 12px;">Series-B Settlement &amp; Finance Records</h3>
          <table><thead><tr><th>Record ID</th><th>Description</th><th>Amount</th><th>Status</th></tr></thead><tbody>
          <?php foreach ($finance as $f): ?>
            <tr><td><?php echo htmlspecialchars($f["record_id"]); ?></td><td><?php echo htmlspecialchars($f["description"]); ?></td><td><?php echo htmlspecialchars($f["amount_egp"]); ?></td><td><span class="pill warn"><?php echo htmlspecialchars($f["settlement_status"]); ?></span></td></tr>
          <?php endforeach; ?>
          </tbody></table>
        </div>
      <?php elseif ($tab === "admin_action"): ?>
        <div class="card">
          <h3 style="margin:0 0 12px;">Superadmin Governance Controls</h3>
          <p style="color:#94a3b8;font-size:13px;">Restricted exclusively to <code>superadmin</code> role. Settlement batch cutover &amp; compliance export controls active.</p>
        </div>
      <?php else: ?>
        <div class="card">
          <h3 style="margin:0 0 12px;">Authentication &amp; Login Attempts (SOC Investigation View)</h3>
          <table><thead><tr><th>Username Tried</th><th>Source IP</th><th>Result</th><th>Timestamp</th></tr></thead><tbody>
          <?php foreach ($attempts as $la): ?>
            <tr><td><?php echo htmlspecialchars($la["username"]); ?></td><td><?php echo htmlspecialchars($la["source_ip"]); ?></td><td><span class="pill <?php echo $la["success"]?'ok':'bad'; ?>"><?php echo $la["success"]?'SUCCESS':'FAILED'; ?></span></td><td><?php echo htmlspecialchars($la["created_at"]); ?></td></tr>
          <?php endforeach; ?>
          </tbody></table>
        </div>
      <?php endif; ?>
    <?php endif; ?>
  </div>
<?php endif; ?>
</body>
</html>
EOF
sed -i "s|__SCENARIO_FLAG_HTTP__|${FLAG_HTTP}|g" /var/www/admin-panel/index.php
chmod 644 /var/www/robots.txt /var/www/admin-panel/index.php
/etc/init.d/apache2 restart >/dev/null 2>&1 || true

# 7. Background SIEM Log Shipper + Authenticated Portal Control Poller (Python 2.5 compatible)
cat << 'PYEOF' > /usr/local/bin/arena_target_agent.py
#!/usr/bin/env python
import httplib
import os
import re
import socket
import subprocess
import sys
import time

socket.setdefaulttimeout(5)

SCENARIO = sys.argv[1] if len(sys.argv) > 1 else "scenario-1"
FLUENT_HOST = sys.argv[2] if len(sys.argv) > 2 else "fluent-bit"
FLUENT_PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 5140
INTERNAL_TOKEN = os.environ.get("INTERNAL_API_TOKEN", "")
PORTAL_HOST = "10.99.1.5"
PORTAL_PORT = 8000

LOG_FILES = [
    ("FTP", "/var/log/vsftpd.log"),
    ("HTTP", "/var/log/apache2/access.log"),
    ("HTTP", "/var/log/apache2/error.log"),
    ("SSH", "/var/log/auth.log"),
    ("SMB", "/var/log/samba/log.smbd"),
]

def send_syslog(service, line):
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((FLUENT_HOST, FLUENT_PORT))
        ts = time.strftime("%b %d %H:%M:%S", time.gmtime())
        clean_line = line.strip().replace("\r", " ").replace("\n", " ")[:400]
        msg = "<134>%s %s %s: %s\n" % (ts, SCENARIO, service, clean_line)
        sock.sendall(msg)
    except Exception:
        pass
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass

def portal_request(method, path):
    conn = None
    try:
        conn = httplib.HTTPConnection(PORTAL_HOST, PORTAL_PORT)
        headers = {}
        if INTERNAL_TOKEN:
            headers["X-Arena-Internal-Token"] = INTERNAL_TOKEN
        conn.request(method, path, "", headers)
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, body
    except Exception:
        return 0, ""
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass

def sync_vpn_and_blue_ssh():
    code, body = portal_request("GET", "/api/internal/allowed-vpn-ips/" + SCENARIO)
    if code != 200:
        return
    m_blue = re.search(r'"blue_ips"\s*:\s*\[([^\]]*)\]', body)
    m_all = re.search(r'"all_ips"\s*:\s*\[([^\]]*)\]', body)
    blue_ips = sorted(set(re.findall(r'"(10\.8\.0\.\d+)"', m_blue.group(1)))) if m_blue else []
    all_ips = sorted(set(re.findall(r'"(10\.8\.0\.\d+)"', m_all.group(1)))) if m_all else []
    try:
        fb = open("/var/run/blue_ssh_ips.txt", "w")
        for ip in blue_ips:
            fb.write(ip + "\n")
        fb.close()
        fa = open("/var/run/allowed_vpn_ips.txt", "w")
        for ip in all_ips:
            fa.write(ip + "\n")
        fa.close()
        subprocess.call(["/usr/local/bin/apply_baseline_fw.sh"])
    except Exception:
        pass

def check_emergency_reset(last_seq):
    code, body = portal_request("GET", "/api/internal/emergency-reset/" + SCENARIO)
    if code != 200:
        return last_seq
    m = re.search(r'"seq"\s*:\s*(\d+)', body)
    if not m:
        return last_seq
    seq = int(m.group(1))
    if seq > last_seq:
        subprocess.call(["/usr/local/bin/emergency_firewall_reset.sh"])
        portal_request("POST", "/api/internal/emergency-reset/" + SCENARIO + "/ack?seq=" + str(seq))
        return seq
    return last_seq

def main():
    offsets = {}
    for _, path in LOG_FILES:
        try:
            offsets[path] = os.path.getsize(path)
        except Exception:
            offsets[path] = 0
    last_sync = 0
    last_reset_seq = 0
    while True:
        now = time.time()
        for svc, path in LOG_FILES:
            try:
                sz = os.path.getsize(path)
                pos = offsets.get(path, 0)
                if sz < pos:
                    pos = 0
                if sz > pos:
                    f = open(path, "r")
                    f.seek(pos)
                    data = f.read(8192)
                    offsets[path] = f.tell()
                    f.close()
                    for line in data.splitlines():
                        if line.strip():
                            send_syslog(svc, line)
            except Exception:
                pass
        if now - last_sync >= 10:
            sync_vpn_and_blue_ssh()
            last_reset_seq = check_emergency_reset(last_reset_seq)
            last_sync = now
        time.sleep(2)

if __name__ == "__main__":
    main()
PYEOF
chmod 755 /usr/local/bin/arena_target_agent.py
# Idempotent daemon restart (prevents duplicate background pollers on container restart)
if [ -f /var/run/arena_agent.pid ]; then
  kill "$(cat /var/run/arena_agent.pid)" 2>/dev/null || true
  rm -f /var/run/arena_agent.pid
fi
nohup python /usr/local/bin/arena_target_agent.py "$SCENARIO" "$FLUENT_HOST" "$FLUENT_PORT" >/var/log/arena_agent.log 2>&1 &
echo $! > /var/run/arena_agent.pid

echo "[+] CYBER ARENA target ($SCENARIO) bootstrap complete!"
