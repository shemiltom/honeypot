#!/bin/bash
set -e

# 1. Sync clock and assign static IP 192.168.50.20/24 to internal Adapter 1 (enp0s3)
sudo timedatectl set-ntp true
cat << 'EOF' | sudo tee /etc/netplan/01-lab-net.yaml
network:
  version: 2
  ethernets:
    enp0s3:
      dhcp4: no
      addresses:
        - 192.168.50.20/24
EOF
sudo netplan apply

# 2. Install Elasticsearch 8.x, Kibana 8.x, and UFW (forcing IPv4 for VirtualBox NAT)
sudo apt update
sudo apt install -y curl gnupg apt-transport-https ufw
curl -4 -fsSL https://artifacts.elastic.co/GPG-KEY-elasticsearch | sudo gpg --dearmor --yes -o /usr/share/keyrings/elastic-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/elastic-keyring.gpg] https://artifacts.elastic.co/packages/8.x/apt stable main" | sudo tee /etc/apt/sources.list.d/elastic-8.x.list
sudo apt update
sudo apt install -y elasticsearch kibana

# 3. Configure single-node Elasticsearch and Kibana
cat << 'EOF' | sudo tee -a /etc/elasticsearch/elasticsearch.yml
network.host: 0.0.0.0
http.port: 9200
discovery.type: single-node
xpack.security.enabled: false
EOF

cat << 'EOF' | sudo tee -a /etc/kibana/kibana.yml
server.port: 5601
server.host: "0.0.0.0"
elasticsearch.hosts: ["http://127.0.0.1:9200"]
EOF

# 4. Enable services and lock down firewall rules
sudo systemctl daemon-reload
sudo systemctl enable --now elasticsearch kibana

sudo ufw default deny incoming
sudo ufw allow from 192.168.50.10 to any port 9200 proto tcp
sudo ufw allow from 127.0.0.1 to any port 5601 proto tcp
sudo ufw --force enable
