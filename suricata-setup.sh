#!/bin/bash
set -e

# 2. Install Suricata and jq
sudo apt update
sudo apt install -y suricata jq

# 3. Enable promiscuous mode on internal interface enp0s3
sudo ip link set enp0s3 promisc on

# 4. Point Suricata to enp0s3 and 192.168.50.0/24
sudo cp /etc/suricata/suricata.yaml /etc/suricata/suricata.yaml.bak
sudo sed -i 's|HOME_NET: "\[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12\]"|HOME_NET: "[192.168.50.0/24]"|' /etc/suricata/suricata.yaml
sudo sed -i 's/interface: eth0/interface: enp0s3/' /etc/suricata/suricata.yaml

# 5. Download Emerging Threats Open rules and validate config
sudo suricata-update
sudo suricata -T -c /etc/suricata/suricata.yaml

# 6. Enable and start Suricata
sudo systemctl enable --now suricata
