#!/usr/bin/env bash
# Bootstrap an akc server data directory: master key, bearer token, private CA,
# and a server certificate with correct SANs and permissions.
#
# Usage: scripts/setup-server.sh
# Environment:
#   AKC_HOST      DNS name or IP clients use for the server (default: secrets.example)
#   AKC_PORT      client port (default: 8787)
#   AKC_BIND_IP   host IP Docker publishes on (default: 127.0.0.1)
#   AKC_DIR       data directory: DB, token, TLS cert/key (default: /srv/akc/data)
#   AKC_KEY_DIR   separate master-key directory (default: /srv/akc-keys)
#   AKC_UID/AKC_GID  owner for container files (default: 99/100)
set -euo pipefail

AKC_HOST="${AKC_HOST:-secrets.example}"
AKC_PORT="${AKC_PORT:-8787}"
AKC_BIND_IP="${AKC_BIND_IP:-127.0.0.1}"
AKC_DIR="${AKC_DIR:-/srv/akc/data}"
AKC_KEY_DIR="${AKC_KEY_DIR:-/srv/akc-keys}"
AKC_UID="${AKC_UID:-99}"
AKC_GID="${AKC_GID:-100}"

command -v openssl >/dev/null 2>&1 || { echo "error: openssl is required" >&2; exit 1; }

mkdir -p "$AKC_DIR/tls" "$AKC_KEY_DIR"
chmod 700 "$AKC_DIR" "$AKC_DIR/tls" "$AKC_KEY_DIR"
umask 077

if [ ! -f "$AKC_KEY_DIR/master.key" ]; then
  openssl rand -hex 32 > "$AKC_KEY_DIR/master.key"
fi
if [ ! -f "$AKC_DIR/token" ]; then
  openssl rand -hex 32 > "$AKC_DIR/token"
fi
chmod 600 "$AKC_KEY_DIR/master.key" "$AKC_DIR/token"

if [ ! -f "$AKC_DIR/tls/ca.pem" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$AKC_DIR/tls/ca.key" -out "$AKC_DIR/tls/ca.pem" \
    -days 3650 -subj "/CN=akc CA" >/dev/null 2>&1
fi
if [ ! -f "$AKC_DIR/tls/cert.pem" ]; then
  case "$AKC_HOST" in
    \[*\]) san="IP:${AKC_HOST:1:${#AKC_HOST}-2}" ;;
    *.*.*.*) san="IP:$AKC_HOST" ;;
    *:*) san="IP:$AKC_HOST" ;;
    *) san="DNS:$AKC_HOST" ;;
  esac
  [ -n "${san#IP:}" ] && [ -n "${san#DNS:}" ] || { echo "error: invalid AKC_HOST" >&2; exit 1; }
  extra="subjectAltName=$san,IP:127.0.0.1,DNS:localhost"
  if [ "$AKC_BIND_IP" != "127.0.0.1" ] && [ "$AKC_BIND_IP" != "0.0.0.0" ]; then
    case "$AKC_BIND_IP" in
      *.*.*.*) extra="$extra,IP:$AKC_BIND_IP" ;;
      *:*) extra="$extra,IP:$AKC_BIND_IP" ;;
    esac
  fi
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$AKC_DIR/tls/key.pem" -out "$AKC_DIR/tls/req.csr" \
    -subj "/CN=$AKC_HOST" >/dev/null 2>&1
  printf '%s\n' "$extra" > "$AKC_DIR/tls/ext.cnf"
  openssl x509 -req -in "$AKC_DIR/tls/req.csr" \
    -CA "$AKC_DIR/tls/ca.pem" -CAkey "$AKC_DIR/tls/ca.key" -CAcreateserial \
    -out "$AKC_DIR/tls/cert.pem" -days 3650 -extfile "$AKC_DIR/tls/ext.cnf" >/dev/null 2>&1
  rm -f "$AKC_DIR/tls/req.csr" "$AKC_DIR/tls/ext.cnf" "$AKC_DIR/tls/ca.srl"
fi
chmod 600 "$AKC_DIR/tls/ca.key" "$AKC_DIR/tls/key.pem"
chmod 644 "$AKC_DIR/tls/ca.pem" "$AKC_DIR/tls/cert.pem"

if [ "$(id -u)" -eq 0 ]; then
  chown -R "$AKC_UID:$AKC_GID" "$AKC_DIR" "$AKC_KEY_DIR"
else
  echo "note: not root; skipping chown $AKC_UID:$AKC_GID (run with sudo if the container cannot read the files)" >&2
fi

cat <<EOF
Server files ready:
  data: $AKC_DIR
  key:  $AKC_KEY_DIR/master.key (keep this separate from database backups)

Run the container:
  docker run -d --name akc --restart=unless-stopped \\
    -p ${AKC_BIND_IP}:${AKC_PORT}:8787 \\
    -v "$AKC_DIR:/data" -v "$AKC_KEY_DIR:/keys" akc:6.0.0

Client config (same host; for another machine copy tls/ca.pem and token securely):
  mkdir -p ~/.config/akc
  cp "$AKC_DIR/tls/ca.pem" ~/.config/akc/ca.pem
  chmod 644 ~/.config/akc/ca.pem
  TOKEN=\$(cat "$AKC_DIR/token")
  printf 'server_url = https://%s:%s\\ntoken = %s\\nca_cert = ~/.config/akc/ca.pem\\n' "$AKC_HOST" "$AKC_PORT" "\$TOKEN" > ~/.config/akc/config
  chmod 600 ~/.config/akc/config
  akc --status
EOF
