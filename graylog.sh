#!/usr/bin/env bash
set -e

echo "[1/4] Installing Docker and configuring OpenSearch memory limits..."
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2
sudo sysctl -w vm.max_map_count=262144
grep -q "vm.max_map_count=262144" /etc/sysctl.conf || echo "vm.max_map_count=262144" | sudo tee -a /etc/sysctl.conf

echo "[2/4] Writing Graylog Docker Compose configuration..."
mkdir -p ~/graylog
cat << 'EOF' > ~/graylog/docker-compose.yml
services:
  mongo:
    image: mongo:6.0
    restart: unless-stopped
    volumes:
      - mongo_data:/data/db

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
    volumes:
      - opensearch_data:/usr/share/opensearch/data

  graylog:
    image: graylog/graylog:6.0
    restart: unless-stopped
    depends_on:
      - mongo
      - opensearch
    environment:
      - GRAYLOG_PASSWORD_SECRET=CA2SecurityLabGraylogSecretKey2026
      - GRAYLOG_ROOT_PASSWORD_SHA2=8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918
      - GRAYLOG_HTTP_EXTERNAL_URI=http://192.168.50.20:9000/
      - GRAYLOG_ELASTICSEARCH_HOSTS=http://opensearch:9200
      - GRAYLOG_MONGODB_URI=mongodb://mongo:27017/graylog
      - GRAYLOG_SERVER_JAVA_OPTS=-Xms1g -Xmx1g
    ports:
      - "9000:9000"
      - "12201:12201/udp"
    volumes:
      - graylog_data:/usr/share/graylog/data

volumes:
  mongo_data:
  opensearch_data:
  graylog_data:
EOF

echo "[3/4] Creating Suricata & Cowrie GELF log forwarder..."
cat << 'EOF' > ~/ship_to_graylog.py
#!/usr/bin/env python3
import json, os, socket, time

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
TARGET = ("127.0.0.1", 12201)

FILES = {
    "suricata": "/var/log/suricata/eve.json",
    "cowrie": "/var/log/cowrie-remote/cowrie.json",
}

def send_gelf(source, line):
    try:
        ev = json.loads(line)
    except json.JSONDecodeError:
        return False

    if source == "suricata":
        if ev.get("event_type") != "alert":
            return False
        msg = {
            "version": "1.1",
            "host": "siem-vm",
            "short_message": ev.get("alert", {}).get("signature", "Suricata Alert"),
            "_log_source": "suricata",
            "_src_ip": str(ev.get("src_ip", "")),
            "_dest_ip": str(ev.get("dest_ip", "")),
            "_dest_port": str(ev.get("dest_port", "")),
            "_signature": str(ev.get("alert", {}).get("signature", "")),
            "_severity": str(ev.get("alert", {}).get("severity", "")),
        }
    else:
        eid = ev.get("eventid", "")
        if eid not in (
            "cowrie.login.failed",
            "cowrie.login.success",
            "cowrie.command.input",
            "cowrie.session.file_download",
        ):
            return False
        msg = {
            "version": "1.1",
            "host": "honeypot-vm",
            "short_message": f"{eid}: {ev.get('input') or ev.get('url') or ev.get('username') or eid}",
            "_log_source": "cowrie",
            "_eventid": eid,
            "_src_ip": str(ev.get("src_ip", "")),
            "_username": str(ev.get("username", "")),
            "_password": str(ev.get("password", "")),
            "_command": str(ev.get("input", "")),
            "_download_url": str(ev.get("url", "")),
            "_sha256": str(ev.get("shasum", "")),
        }

    sock.sendto(json.dumps(msg).encode("utf-8"), TARGET)
    return True

handles = {}
sent = 0
for src, path in FILES.items():
    if os.path.exists(path):
        f = open(path, "r", errors="replace")
        for line in f:
            if send_gelf(src, line):
                sent += 1
        handles[src] = f

print(f"Shipped {sent} historical Suricata/Cowrie events to Graylog. Watching for new events...")
while True:
    for src, f in handles.items():
        line = f.readline()
        if line:
            send_gelf(src, line)
    time.sleep(0.5)
EOF
chmod +x ~/ship_to_graylog.py

echo "[4/4] Opening firewall port 9000 and starting Graylog containers..."
sudo ufw allow from 192.168.50.0/24 to any port 9000
cd ~/graylog && sudo docker compose up -d

echo "Done! Wait 60-90 seconds, then test: curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9000"
