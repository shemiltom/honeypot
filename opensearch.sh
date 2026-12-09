#!/usr/bin/env bash
set -e

echo "[1/4] Stopping old Graylog/MongoDB stack and freeing volumes..."
if [ -f ~/graylog/docker-compose.yml ]; then
  cd ~/graylog && sudo docker compose down -v || true
fi

echo "[2/4] Writing OpenSearch + OpenSearch Dashboards configuration..."
mkdir -p ~/siem
cat << 'EOF' > ~/siem/docker-compose.yml
services:
  opensearch:
    image: opensearchproject/opensearch:2.15.0
    restart: unless-stopped
    environment:
      - discovery.type=single-node
      - plugins.security.disabled=true
      - DISABLE_INSTALL_DEMO_CONFIG=true
      - OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g
    ulimits:
      memlock:
        soft: -1
        hard: -1
    ports:
      - "9200:9200"
    volumes:
      - opensearch_data:/usr/share/opensearch/data

  dashboards:
    image: opensearchproject/opensearch-dashboards:2.15.0
    restart: unless-stopped
    depends_on:
      - opensearch
    environment:
      - 'OPENSEARCH_HOSTS=["http://opensearch:9200"]'
      - DISABLE_SECURITY_DASHBOARDS_PLUGIN=true
    ports:
      - "5601:5601"

volumes:
  opensearch_data:
EOF

echo "[3/4] Creating Suricata & Cowrie OpenSearch bulk indexer..."
cat << 'EOF' > ~/ship_to_opensearch.py
#!/usr/bin/env python3
import json, os, time, urllib.error, urllib.request

OS_URL = "http://127.0.0.1:9200"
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
        f"{OS_URL}/{INDEX}",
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
        f"{OS_URL}/_bulk",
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
print(f"Indexed {total} historical Suricata/Cowrie events into OpenSearch. Watching for new events...")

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
chmod +x ~/ship_to_opensearch.py

echo "[4/4] Opening firewall port 5601 and starting OpenSearch stack..."
sudo ufw allow from 192.168.50.0/24 to any port 5601
cd ~/siem && sudo docker compose up -d

echo "Done! Wait ~60 seconds, then test: curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5601"
