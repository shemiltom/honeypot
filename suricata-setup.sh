#!/bin/bash
set -e

# 1. Sync system clock so apt accepts Ubuntu repository timestamps
sudo timedatectl set-ntp true
sudo systemctl restart systemd-timesyncd || true

# 2. Assign static IP 192.168.50.20/24 to Adapter 1 (enp0s3) and DHCP to Adapter 2 (enp0s8)
cat << 'EOF' | sudo tee /etc/netplan/01-lab-net.yaml
network:
  version: 2
  ethernets:
    enp0s3:
      dhcp4: no
      addresses:
        - 192.168.50.20/24
    enp0s8:
      dhcp4: true
      optional: true
EOF
sudo chmod 600 /etc/netplan/01-lab-net.yaml
sudo netplan apply

# 3. Install Suricata, jq, and UFW
sudo apt update
sudo apt install -y suricata jq ufw

# 4. Enable promiscuous mode and point Suricata to enp0s3 and 192.168.50.0/24
sudo ip link set enp0s3 promisc on
sudo cp /etc/suricata/suricata.yaml /etc/suricata/suricata.yaml.bak
sudo sed -i 's|HOME_NET: "\[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12\]"|HOME_NET: "[192.168.50.0/24]"|' /etc/suricata/suricata.yaml
sudo sed -i 's/interface: eth0/interface: enp0s3/g' /etc/suricata/suricata.yaml

# 5. Download Emerging Threats rules, validate config, and start Suricata
sudo suricata-update
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo systemctl enable --now suricata

# 6. Prepare folder and firewall rule for Cowrie logs from honeypot-vm (192.168.50.10)
sudo mkdir -p /var/log/cowrie-remote
sudo chown $USER:$USER /var/log/cowrie-remote
sudo ufw default deny incoming
sudo ufw allow from 192.168.50.10 to any port 22 proto tcp
sudo ufw --force enable
