#!/usr/bin/env bash
# Set up the dedicated PostgreSQL VM (cloudsneeker-db), as azureuser.
#
# Run from the app VM's deploy directory, which holds .env:
#   grep -E '^POSTGRES_(ADMIN_USER|ADMIN_PASSWORD|DB)=' .env |
#     ssh azureuser@10.30.3.4 'umask 077; cat > ~/pg.env'
#   ssh azureuser@10.30.3.4 'bash -s' < vm/db-host.sh
#
# Installs Docker and runs the same postgres:16-alpine image as the old
# container, with its data in /srv/pg/data. TLS is on (self-signed; clients
# use sslmode=require) and pg_hba.conf accepts only TLS connections from
# APP_SUBNET. The NSG on the db subnet allows only SSH and 5432 from there.
# Re-running keeps the data and recreates the container.
set -euo pipefail
APP_SUBNET="${APP_SUBNET:-10.20.1.0/24}"
IMG="postgres:16-alpine@sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777"
set -a; source "$HOME/pg.env"; set +a

if ! command -v docker >/dev/null; then
  curl -fsSL https://get.docker.com | sudo sh
  sudo usermod -aG docker "$USER"
fi
sudo tee /etc/docker/daemon.json >/dev/null <<'JSON'
{"log-driver": "local", "log-opts": {"max-size": "20m", "max-file": "3"}}
JSON
sudo systemctl restart docker

sudo install -d -m 755 /srv/pg /srv/pg/tls
if [[ ! -f /srv/pg/tls/server.key ]]; then
  sudo openssl req -new -x509 -days 3650 -nodes -subj "/CN=cloudsneeker-db" \
    -keyout /srv/pg/tls/server.key -out /srv/pg/tls/server.crt 2>/dev/null
fi
# uid/gid 70 is postgres in the alpine image.
sudo chown 70:70 /srv/pg/tls/server.key /srv/pg/tls/server.crt
sudo chmod 600 /srv/pg/tls/server.key
sudo tee /srv/pg/pg_hba.conf >/dev/null <<HBA
local   all all                trust
host    all all 127.0.0.1/32   scram-sha-256
hostssl all all $APP_SUBNET    scram-sha-256
HBA

sudo docker rm -f postgres >/dev/null 2>&1 || true
sudo docker run -d --name postgres --restart unless-stopped --shm-size 1g \
  -p 5432:5432 \
  -e POSTGRES_USER="$POSTGRES_ADMIN_USER" -e POSTGRES_PASSWORD="$POSTGRES_ADMIN_PASSWORD" \
  -e POSTGRES_DB="$POSTGRES_DB" \
  -v /srv/pg/data:/var/lib/postgresql/data \
  -v /srv/pg/tls:/tls:ro -v /srv/pg/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro \
  "$IMG" \
  -c ssl=on -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key \
  -c hba_file=/etc/postgresql/pg_hba.conf \
  -c max_connections=200 -c shared_buffers=2GB -c effective_cache_size=6GB \
  -c work_mem=16MB -c maintenance_work_mem=512MB -c password_encryption=scram-sha-256

for _ in $(seq 30); do
  sudo docker exec postgres pg_isready -U "$POSTGRES_ADMIN_USER" -d "$POSTGRES_DB" && break
  sleep 2
done
sudo docker exec postgres psql -U "$POSTGRES_ADMIN_USER" -d "$POSTGRES_DB" -Atc "show ssl; select version();"
