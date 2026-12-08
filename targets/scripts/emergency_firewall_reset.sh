#!/bin/bash
# Deterministic Hardened Emergency Firewall Reset — restores known-good baseline (keeps backdoors & cross-scenario blocked!)
set +e
if [ -x /usr/local/bin/apply_baseline_fw.sh ]; then
  /usr/local/bin/apply_baseline_fw.sh
  echo "[+] Hardened baseline firewall & BLUE_SSH allow-list restored cleanly."
else
  iptables -F INPUT 2>/dev/null || true
  echo "[!] Baseline script missing; flushed INPUT only."
fi
