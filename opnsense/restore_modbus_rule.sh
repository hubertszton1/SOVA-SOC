#!/bin/sh
# Restores the custom Suricata rule (Modbus FC6 write detection).
# Run this after "Download & Update Rules" in the OPNsense GUI if the rule disappears.

RULE='alert tcp any any -> 192.168.40.10 502 (msg:"OT UNAUTHORIZED Modbus Write FC6"; flow:to_server,established; content:"|06|"; offset:7; depth:1; sid:9000001; rev:1;)'
LOCAL="/usr/local/etc/suricata/opnsense.rules/local.rules"
YAML="/usr/local/etc/suricata/installed_rules.yaml"

# 1. Write the rule
echo "$RULE" > "$LOCAL"

# 2. Register the rule file (only if not already listed)
grep -q "local.rules" "$YAML" || echo " - local.rules" >> "$YAML"

# 3. Hot-reload Suricata without a full restart
kill -USR2 `cat /var/run/suricata.pid`

echo "[OK] Modbus FC6 rule restored and reloaded."
