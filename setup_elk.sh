#!/usr/bin/env bash
set -e

echo "[1/6] Expanding LVM root volume to claim all available disk space..."
sudo lvextend -l +100%FREE -r /dev/mapper/ubuntu--vg-ubuntu--lv || true

echo "[2/6] Configuring static IP 192.168.50.20/24 on internal interface..."
IFACE1=$(ip -o link show | awk -F': ' '$2 != "lo" {print $2; exit}')
IFACE2=$(ip -o link show | awk -F': ' '$2 != "lo" {print $2}' | sed -n '2p')

sudo bash -c "cat << EOF > /etc/netplan/99-siem-lab.yaml
network:
  version: 2
  ethernets:
    ${IFACE1}:
      dhcp4: false
      addresses: [192.168.50.20/24]
    ${IFACE2}:
      dhcp4: true
EOF"
sudo chmod 600 /etc/netplan/99-siem-lab.yaml
sudo netplan apply

echo "[3/6] Setting vm.max_map_count and installing Docker + Suricata..."
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-elasticsearch.conf
sudo sysctl --system

sudo apt-get update
sudo apt-get install -y docker.io suricata curl python3
sudo apt-get install -y docker-compose-v2 || sudo apt-get install -y docker-compose
sudo systemctl enable --now docker

sudo sed -i "s/interface: eth0/interface: ${IFACE1}/" /etc/suricata/suricata.yaml
sudo suricata-update
sudo systemctl enable --now suricata
sudo systemctl restart suricata

echo "[4/6] Writing Elasticsearch 8.15.0 + Kibana 8.15.0 Docker Compose file..."
mkdir -p ~/elk
cat << 'EOF' > ~/elk/docker-compose.yml
services:
  elasticsearch:
    image: docker.elastic.co/elasticsearch/elasticsearch:8.15.0
    restart: unless-stopped
    environment:
      - discovery.type=single-node
      - xpack.security.enabled=false
      - xpack.ml.enabled=false
      - ES_JAVA_OPTS=-Xms1g -Xmx1g
    ulimits:
      memlock:
        soft: -1
        hard: -1
    ports:
      - "9200:9200"
    volumes:
      - es_data:/usr/share/elasticsearch/data

  kibana:
    image: docker.elastic.co/kibana/kibana:8.15.0
    restart: unless-stopped
    depends_on:
      - elasticsearch
    environment:
      - ELASTICSEARCH_HOSTS=["http://elasticsearch:9200"]
    ports:
      - "5601:5601"

volumes:
  es_data:
EOF

echo "[5/6] Creating Suricata & Cowrie Elasticsearch bulk shipper..."
cat << 'EOF' > ~/ship_to_elk.py
#!/usr/bin/env python3
import json, os, time, urllib.error, urllib.request

ES_URL = "http://127.0.0.1:9200"
INDEX = "siem-logs"

FILES = {
    "suricata": "/var/log/suricata/eve.json",
    "cowrie": "/var/log/cowrie-remote/cowrie.json",
}

def to_int(val):
    try:
        return int(val)
    except (TypeError, ValueError):
        return None

def ensure_index():
    mapping = {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "log_source": {"type": "keyword"},
                "host": {"type": "keyword"},
                "src_ip": {"type": "keyword"},
                "dest_ip": {"type": "keyword"},
                "dest_port": {"type": "integer"},
                "signature": {"type": "keyword"},
                "severity": {"type": "integer"},
                "eventid": {"type": "keyword"},
                "username": {"type": "keyword"},
                "password": {"type": "keyword"},
                "command": {"type": "keyword"},
                "download_url": {"type": "keyword"},
                "sha256": {"type": "keyword"},
                "message": {"type": "text"},
            }
        }
    }
    req = urllib.request.Request(
        f"{ES_URL}/{INDEX}",
        data=json.dumps(mapping).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="PUT",
    )
    try:
        urllib.request.urlopen(req, timeout=10)
    except urllib.error.HTTPError as e:
        if e.code != 400:
            raise

def parse_line(source, line):
    try:
        ev = json.loads(line)
    except json.JSONDecodeError:
        return None

    ts = ev.get("timestamp") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    if source == "suricata":
        if ev.get("event_type") != "alert":
            return None
        al = ev.get("alert", {})
        sig = str(al.get("signature", "Suricata Alert"))
        return {
            "@timestamp": ts,
            "log_source": "suricata",
            "host": "siem-vm",
            "src_ip": str(ev.get("src_ip", "")),
            "dest_ip": str(ev.get("dest_ip", "")),
            "dest_port": to_int(ev.get("dest_port")),
            "signature": sig,
            "severity": to_int(al.get("severity")),
            "message": sig,
        }
    else:
        eid = ev.get("eventid", "")
        if eid not in (
            "cowrie.login.failed",
            "cowrie.login.success",
            "cowrie.command.input",
            "cowrie.session.file_download",
        ):
            return None
        detail = str(ev.get("input") or ev.get("url") or ev.get("username") or eid)
        return {
            "@timestamp": ts,
            "log_source": "cowrie",
            "host": "honeypot-vm",
            "eventid": eid,
            "src_ip": str(ev.get("src_ip", "")),
            "username": str(ev.get("username", "")),
            "password": str(ev.get("password", "")),
            "command": str(ev.get("input", "")),
            "download_url": str(ev.get("url", "")),
            "sha256": str(ev.get("shasum", "")),
            "message": f"{eid}: {detail}",
        }

def flush_bulk(batch):
    if not batch:
        return 0
    lines = []
    for doc in batch:
        lines.append(json.dumps({"index": {"_index": INDEX}}))
        lines.append(json.dumps(doc))
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    req = urllib.request.Request(
        f"{ES_URL}/_bulk",
        data=payload,
        headers={"Content-Type": "application/x-ndjson"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        resp.read()
    return len(batch)

ensure_index()
handles = {}
batch = []
total = 0

for src, path in FILES.items():
    if os.path.exists(path):
        f = open(path, "r", errors="replace")
        for line in f:
            doc = parse_line(src, line)
            if doc:
                batch.append(doc)
                if len(batch) >= 500:
                    total += flush_bulk(batch)
                    batch = []
        handles[src] = f

total += flush_bulk(batch)
print(f"Indexed {total} historical Suricata/Cowrie events into Elasticsearch. Watching for new events...")

while True:
    live_batch = []
    for src, f in handles.items():
        while True:
            line = f.readline()
            if not line:
                break
            doc = parse_line(src, line)
            if doc:
                live_batch.append(doc)
    if live_batch:
        count = flush_bulk(live_batch)
        print(f"Indexed {count} new live event(s).")
    time.sleep(1.0)
EOF
chmod +x ~/ship_to_elk.py

echo "[6/6] Starting Elasticsearch & Kibana containers..."
sudo mkdir -p /var/log/cowrie-remote
sudo chown -R $USER:$USER /var/log/cowrie-remote
sudo ufw allow from 192.168.50.0/24 to any port 5601
cd ~/elk && sudo docker compose up -d

echo "Done! Wait ~60 seconds, then verify Kibana on port 5601."
