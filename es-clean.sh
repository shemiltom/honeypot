#!/bin/bash
sudo rm -f /etc/elasticsearch/elasticsearch.keystore

cat << 'EOF' | sudo tee /etc/elasticsearch/elasticsearch.yml
path.data: /var/lib/elasticsearch
path.logs: /var/log/elasticsearch
network.host: 0.0.0.0
http.port: 9200
discovery.type: single-node
xpack.security.enabled: false
xpack.ml.enabled: false
EOF

sudo systemctl restart elasticsearch
curl http://127.0.0.1:9200
sudo systemctl start kibana
