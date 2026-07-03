#!/bin/bash
# Sync Suricata eve.json from OPNsense to the local monitoring host.
# Scheduled via cron every minute:  * * * * * /root/monitoring/sync_eve.sh
scp -i /root/.ssh/opnsense_key -o StrictHostKeyChecking=no \
  root@192.168.77.86:/var/log/suricata/eve.json \
  /root/monitoring/suricata_logs/eve.json
