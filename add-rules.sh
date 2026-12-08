#!/bin/bash
set -e

cat << 'EOF' | sudo tee /var/lib/suricata/rules/local.rules
alert tcp any any -> 192.168.50.10 any (msg:"LOCAL Nmap SYN Scan Detected Against Honeypot"; flags:S,12; detection_filter:track by_src, count 10, seconds 5; sid:1000001; rev:1;)
alert tcp any any -> 192.168.50.10 22 (msg:"LOCAL SSH Brute Force Attempt on Honeypot"; flags:S; flow:stateless; detection_filter:track by_src, count 5, seconds 30; sid:1000002; rev:1;)
alert tcp any any -> 192.168.50.10 23 (msg:"LOCAL Telnet Session Attempt on Honeypot"; flags:S; flow:stateless; sid:1000003; rev:1;)
EOF

sudo sed -i '/- suricata.rules/a \  - local.rules' /etc/suricata/suricata.yaml
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo systemctl restart suricata
