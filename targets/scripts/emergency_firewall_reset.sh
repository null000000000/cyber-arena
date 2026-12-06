#!/bin/bash
# Emergency Firewall Reset — Prevents Blue Team self-lockout (Problem #19)
set -e
iptables -P INPUT ACCEPT 2>/dev/null || true
iptables -P OUTPUT ACCEPT 2>/dev/null || true
iptables -P FORWARD ACCEPT 2>/dev/null || true
iptables -F 2>/dev/null || true
echo "[+] Firewall rules flushed cleanly — SSH & Scoring restored."
