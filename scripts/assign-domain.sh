#!/bin/sh
# Assign a unique public subdomain under your zone, ngrok-style but yours.
# Prerequisite (one time, at your registrar): wildcard DNS
#   *.ZONE   A   <your VPS IP>
# so every *.ZONE name already resolves to the edge machine.
#
# Usage:
#   assign-domain.sh <label|""> <vps_ipv4> <edge_ingress_port> [registry.tsv]
# Examples:
#   assign-domain.sh boutique 203.0.113.10 8081
#   assign-domain.sh "" 203.0.113.10 8082          # random unique label
# Output: registry line is appended (label <TAB> fqdn <TAB> ip <TAB> port)
# plus ready-to-paste agent YAML fields and an nginx server block.
set -eu
ZONE=${GHC_ZONE:-ghassansteam.com}
LABEL=${1:-}
VPS_IP=${2:?usage: assign-domain.sh <label|\"\"> <vps_ipv4> <edge_port> [registry]}
EDGE_PORT=${3:?usage: assign-domain.sh <label|\"\"> <vps_ipv4> <edge_port> [registry]}
REG=${4:-domains.tsv}
GENERATED=0
[ -n "$LABEL" ] || GENERATED=1
touch "$REG"
tries=0
while :; do
    if [ "$GENERATED" = 1 ]; then
        LABEL="t$(head -c 3 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    fi
    if ! grep -q "^${LABEL}	" "$REG"; then
        break
    fi
    if [ "$GENERATED" = 0 ]; then
        echo "label déjà utilisé: ${LABEL}.${ZONE} — choisis-en un autre" >&2
        exit 1
    fi
    tries=$((tries + 1))
    if [ "$tries" -gt 20 ]; then
        echo "collision répétée, réessaie" >&2
        exit 1
    fi
done
FQDN="${LABEL}.${ZONE}"
printf '%s\t%s\t%s\t%s\n' "$LABEL" "$FQDN" "$VPS_IP" "$EDGE_PORT" >> "$REG"
cat <<EOF
# --- ${FQDN} réservé (collision: aucun, vérifié dans ${REG}) ---

# Agent YAML (machine du client) :
tunnel_ip: ${FQDN}
fallback_ip: ${VPS_IP}
expected_ip: ${VPS_IP}
dns_server: 1.1.1.1
local_port: <port de l'app du client>
warm_tunnels: 1

# nginx sur le VPS (HTTPS public -> edge ingress local) :
server {
    listen 443 ssl;
    server_name ${FQDN};
    ssl_certificate     /etc/letsencrypt/live/${FQDN}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${FQDN}/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:${EDGE_PORT};
        proxy_set_header Host \$host;
        proxy_http_version 1.1;
    }
}
EOF
