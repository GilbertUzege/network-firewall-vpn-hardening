#!/usr/bin/env bash
# setup-webapp.sh - the "business app" on srv01: nginx, HTTPS only, hardened TLS and headers.
# Usage (on srv01):  sudo ./setup-webapp.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
HOST=srv01.lab.internal
IP=10.10.30.10

apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get -y -qq install nginx openssl

# Self-signed certificate (lab). In production this would come from an internal CA or ACME.
install -d -m 700 /etc/ssl/lab
if [[ ! -f /etc/ssl/lab/srv01.key ]]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
        -keyout /etc/ssl/lab/srv01.key -out /etc/ssl/lab/srv01.crt \
        -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST,IP:$IP" 2>/dev/null
    chmod 600 /etc/ssl/lab/srv01.key
fi

cat > /var/www/html/index.html <<'EOF'
<!doctype html><html><head><meta charset="utf-8"><title>Internal app</title></head>
<body style="font-family:sans-serif;max-width:40em;margin:4em auto">
<h1>Internal business app (srv01)</h1>
<p>Reachable from USERS, MGMT and VPN on HTTPS only. Blocked from GUEST and from the internet.</p>
</body></html>
EOF

cat > /etc/nginx/sites-available/default <<EOF
server {
    listen 80 default_server;
    server_name _;
    return 301 https://\$host\$request_uri;
}
server {
    listen 443 ssl http2 default_server;   # nginx 1.24 (Ubuntu 24.04) syntax
    server_name $HOST $IP;
    ssl_certificate     /etc/ssl/lab/srv01.crt;
    ssl_certificate_key /etc/ssl/lab/srv01.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;
    ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256;
    ssl_session_tickets off;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header Content-Security-Policy "default-src 'self'; style-src 'self' 'unsafe-inline'" always;
    root /var/www/html;
    index index.html;
    location / { try_files \$uri \$uri/ =404; }
}
EOF
sed -ri 's|#?\s*server_tokens\s+\w+;|server_tokens off;|' /etc/nginx/nginx.conf
nginx -t
systemctl enable --now nginx >/dev/null
systemctl reload nginx
echo "[+] https://$IP/ is up:"
curl -skI "https://127.0.0.1/" | head -n 8
