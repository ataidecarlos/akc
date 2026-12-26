#!/usr/bin/env bash
# Bootstrap an akc server: master key, bearer token, private CA, and a server
# certificate with correct SANs and permissions.
#
# Usage: scripts/setup-server.sh
# Environment:
#   AKC_HOST      DNS name or IP clients use for the server (default: secrets.example)
#   AKC_PORT      client port (default: 8787)
#   AKC_BIND_IP   host IP Docker publishes on (default: 127.0.0.1)
#   AKC_DIR       data directory: DB + public certs (default: /srv/akc/data)
#   AKC_KEY_DIR   separate credentials directory: master key, token, TLS/CA
#                 private keys (default: /srv/akc-keys)
#   AKC_UID/AKC_GID  owner for container files (default: 99/100)
#   AKC_IMAGE     container image tag printed in commands (default: akc:6.0.2)
set -euo pipefail

AKC_HOST="${AKC_HOST:-secrets.example}"
AKC_PORT="${AKC_PORT:-8787}"
AKC_BIND_IP="${AKC_BIND_IP:-127.0.0.1}"
AKC_DIR="${AKC_DIR:-/srv/akc/data}"
AKC_KEY_DIR="${AKC_KEY_DIR:-/srv/akc-keys}"
AKC_UID="${AKC_UID:-99}"
AKC_GID="${AKC_GID:-100}"
AKC_IMAGE="${AKC_IMAGE:-akc:6.0.2}"

command -v openssl >/dev/null 2>&1 || { echo "error: openssl is required" >&2; exit 1; }

mkdir -p "$AKC_DIR/tls" "$AKC_KEY_DIR/tls"
chmod 700 "$AKC_DIR" "$AKC_DIR/tls" "$AKC_KEY_DIR" "$AKC_KEY_DIR/tls"
umask 077

# Never mint a fresh master key beside an existing database: it would not
# decrypt the restored vault and would hide the missing-key mistake.
if [ -s "$AKC_DIR/akc.db" ] && [ ! -f "$AKC_KEY_DIR/master.key" ]; then
  echo "error: $AKC_DIR/akc.db exists but $AKC_KEY_DIR/master.key is missing." >&2
  echo "Restore the matching master key before running setup-server.sh; a new key cannot decrypt the existing vault." >&2
  exit 1
fi
if [ ! -f "$AKC_KEY_DIR/master.key" ]; then
  openssl rand -hex 32 > "$AKC_KEY_DIR/master.key"
fi
if [ ! -f "$AKC_KEY_DIR/token" ]; then
  openssl rand -hex 32 > "$AKC_KEY_DIR/token"
fi
chmod 600 "$AKC_KEY_DIR/master.key" "$AKC_KEY_DIR/token"

regen_cert=0
if [ ! -f "$AKC_DIR/tls/ca.pem" ] || [ ! -f "$AKC_KEY_DIR/tls/ca.key" ]; then
  rm -f "$AKC_DIR/tls/ca.pem" "$AKC_KEY_DIR/tls/ca.key" \
    "$AKC_DIR/tls/cert.pem" "$AKC_KEY_DIR/tls/key.pem"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$AKC_KEY_DIR/tls/ca.key" -out "$AKC_DIR/tls/ca.pem" \
    -days 3650 -subj "/CN=akc CA" >/dev/null 2>&1
  regen_cert=1
fi
if [ "$regen_cert" -eq 1 ] || [ ! -f "$AKC_DIR/tls/cert.pem" ] || [ ! -f "$AKC_KEY_DIR/tls/key.pem" ]; then
  rm -f "$AKC_DIR/tls/cert.pem" "$AKC_KEY_DIR/tls/key.pem"
  case "$AKC_HOST" in
    \[*\]) san="IP:${AKC_HOST:1:${#AKC_HOST}-2}" ;;
    *.*.*.*) san="IP:$AKC_HOST" ;;
    *:*) san="IP:$AKC_HOST" ;;
    *) san="DNS:$AKC_HOST" ;;
  esac
  [ -n "${san#IP:}" ] && [ -n "${san#DNS:}" ] || { echo "error: invalid AKC_HOST" >&2; exit 1; }
  extra="subjectAltName=$san,IP:127.0.0.1,DNS:localhost"
  if [ "$AKC_BIND_IP" != "127.0.0.1" ] && [ "$AKC_BIND_IP" != "0.0.0.0" ] && [ "$AKC_BIND_IP" != "$AKC_HOST" ]; then
    case "$AKC_BIND_IP" in
      *.*.*.*) extra="$extra,IP:$AKC_BIND_IP" ;;
      *:*) extra="$extra,IP:$AKC_BIND_IP" ;;
    esac
  fi
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$AKC_KEY_DIR/tls/key.pem" -out "$AKC_KEY_DIR/tls/req.csr" \
    -subj "/CN=$AKC_HOST" >/dev/null 2>&1
  printf '%s\n' "$extra" > "$AKC_KEY_DIR/tls/ext.cnf"
  openssl x509 -req -in "$AKC_KEY_DIR/tls/req.csr" \
    -CA "$AKC_DIR/tls/ca.pem" -CAkey "$AKC_KEY_DIR/tls/ca.key" -CAcreateserial \
    -out "$AKC_DIR/tls/cert.pem" -days 3650 -extfile "$AKC_KEY_DIR/tls/ext.cnf" >/dev/null 2>&1
  rm -f "$AKC_KEY_DIR/tls/req.csr" "$AKC_KEY_DIR/tls/ext.cnf" "$AKC_DIR/tls/ca.srl"
fi
chmod 600 "$AKC_KEY_DIR/tls/ca.key" "$AKC_KEY_DIR/tls/key.pem"
chmod 644 "$AKC_DIR/tls/ca.pem" "$AKC_DIR/tls/cert.pem"

if [ "$(id -u)" -eq 0 ]; then
  chown -R "$AKC_UID:$AKC_GID" "$AKC_DIR" "$AKC_KEY_DIR"
else
  echo "note: not root; skipping chown $AKC_UID:$AKC_GID (run with sudo if the container cannot read the files)" >&2
fi

cat <<EOF
Server files ready:
  data: $AKC_DIR  (encrypted DB + public certs)
  keys: $AKC_KEY_DIR  (master key, token, CA/TLS private keys; keep separate from /data backups)

$(if [ -s "$AKC_DIR/akc.db" ]; then
  echo "Existing database found; skip --init-db and keep its matching master key."
else
  echo "Initialize the empty vault once (the server never creates a missing database):"
  echo "  docker run --rm -v \"$AKC_DIR:/data\" -v \"$AKC_KEY_DIR:/keys\" $AKC_IMAGE \\"
  echo "    --init-db --db /data/akc.db --key-file /keys/master.key"
fi)

Run the container:
  docker run -d --name akc --restart=unless-stopped \\
    -p ${AKC_BIND_IP}:${AKC_PORT}:8787 \\
    -v "$AKC_DIR:/data" -v "$AKC_KEY_DIR:/keys" $AKC_IMAGE

Client config (same host; for another machine copy data/tls/ca.pem and keys/token securely):
  mkdir -p ~/.config/akc
  cp "$AKC_DIR/tls/ca.pem" ~/.config/akc/ca.pem
  chmod 644 ~/.config/akc/ca.pem
  TOKEN=\$(cat "$AKC_KEY_DIR/token")
  printf 'server_url = https://%s:%s\\ntoken = %s\\nca_cert = ~/.config/akc/ca.pem\\n' "$AKC_HOST" "$AKC_PORT" "\$TOKEN" > ~/.config/akc/config
  chmod 600 ~/.config/akc/config
  akc --status
EOF
