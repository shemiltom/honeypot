#!/bin/bash
echo "xpack.ml.enabled: false" | sudo tee -a /etc/elasticsearch/elasticsearch.yml
sudo mkdir -p /etc/systemd/system/elasticsearch.service.d
printf "[Service]\nTimeoutStartSec=300\n" | sudo tee /etc/systemd/system/elasticsearch.service.d/timeout.conf
sudo systemctl daemon-reload
sudo systemctl start elasticsearch
curl http://127.0.0.1:9200
sudo systemctl start kibana
