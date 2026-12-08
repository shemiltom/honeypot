#!/bin/bash
printf "network.host: 0.0.0.0\nhttp.port: 9200\ndiscovery.type: single-node\nxpack.security.enabled: false\n" | sudo tee /etc/elasticsearch/elasticsearch.yml
printf -- "-Xms1g\n-Xmx1g\n" | sudo tee /etc/elasticsearch/jvm.options.d/heap.options

sudo systemctl restart elasticsearch kibana

sudo ufw default deny incoming
sudo ufw allow from 192.168.50.10 to any port 9200 proto tcp
sudo ufw allow from 127.0.0.1 to any port 5601 proto tcp
sudo ufw --force enable
