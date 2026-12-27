#!/usr/bin/env bash
# =============================================================================
# Tier2-LongHaul-A  —  nginx + JA3/JA4 fingerprint module  (PRODUCTION BUILD)
# Module: phuslu/nginx-ssl-fingerprint  (https://github.com/phuslu/nginx-ssl-fingerprint)
# Role  : L7 TLS-terminating C2 redirector. This script ONLY builds nginx with
#         the JA3/JA4 module. The redirector config (TLS cert, PROXY protocol,
#         JA3 allowlist, proxy_pass to Sliver over wg0) is applied separately
#         in tier2_ja3_redirector.conf / step 3.4b.
#
# Run ON Tier2 (Ubuntu 22.04, ens3=198.18.14.10) INSIDE tmux so the long
# compile survives an SSH drop:   tmux new -s build   then   bash tier2_ja3_build.sh
#
# NOTE: README's build is an AddressSanitizer/debug build (NOT production).
#       This script strips ASAN, adds realip (PROXY protocol) + stream_ssl_preread,
#       and adds `make install`. Verified pins: nginx release-1.31.9 + openssl-3.6.2.
# =============================================================================
set -euo pipefail

NGINX_TAG="release-1.31.9"
OPENSSL_TAG="openssl-3.6.2"
OPENSSL_PATCH="openssl-3.6.2.patch"
NGINX_PATCH="release-1.31.9.patch"
BUILD_DIR="$HOME/nginx-ja3-build"

echo "[*] 1/5 build dependencies..."
sudo hostnamectl set-hostname Tier2-LongHaul-A 2>/dev/null || true
grep -q "Tier2-LongHaul-A" /etc/hosts 2>/dev/null || echo "127.0.1.1 Tier2-LongHaul-A" | sudo tee -a /etc/hosts >/dev/null
if [ -f /etc/apt/sources.list ]; then
  sudo sed -i 's/lv\.archive\.ubuntu\.com/archive.ubuntu.com/g' /etc/apt/sources.list
fi
if ! getent hosts archive.ubuntu.com >/dev/null 2>&1; then
  printf "nameserver 8.8.8.8\nnameserver 1.1.1.1\n" | sudo tee /etc/resolv.conf >/dev/null
fi
sudo systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
sudo apt-get -o DPkg::Lock::Timeout=180 update
sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 install -y build-essential libpcre3-dev zlib1g-dev git perl ca-certificates wireguard wireguard-tools

mkdir -p "$BUILD_DIR"; cd "$BUILD_DIR"

echo "[*] 2/5 clone sources (shallow)..."
[ -d openssl ]                || git clone -b "$OPENSSL_TAG" --depth=1 https://github.com/openssl/openssl
[ -d nginx ]                  || git clone -b "$NGINX_TAG"   --depth=1 https://github.com/nginx/nginx
[ -d nginx-ssl-fingerprint ]  || git clone -b master --depth=1 https://github.com/phuslu/nginx-ssl-fingerprint

echo "[*] 3/5 apply patches (idempotent via sentinel)..."
if [ ! -f openssl/.ja3_patched ]; then
  patch -p1 -d openssl < "nginx-ssl-fingerprint/patches/$OPENSSL_PATCH"
  touch openssl/.ja3_patched
fi
if [ ! -f nginx/.ja3_patched ]; then
  patch -p1 -d nginx   < "nginx-ssl-fingerprint/patches/$NGINX_PATCH"
  touch nginx/.ja3_patched
fi

echo "[*] 4/5 configure (production; no ASAN) + compile..."
cd nginx
./auto/configure \
  --prefix=/etc/nginx \
  --sbin-path=/usr/sbin/nginx \
  --conf-path=/etc/nginx/nginx.conf \
  --pid-path=/run/nginx.pid \
  --error-log-path=/var/log/nginx/error.log \
  --http-log-path=/var/log/nginx/access.log \
  --with-openssl="$(pwd)/../openssl" \
  --add-module="$(pwd)/../nginx-ssl-fingerprint" \
  --with-http_ssl_module \
  --with-http_v2_module \
  --with-http_realip_module \
  --with-stream \
  --with-stream_ssl_module \
  --with-stream_ssl_preread_module
make -j"$(nproc)"

echo "[*] 5/5 install..."
sudo make install
sudo mkdir -p /var/log/nginx /etc/nginx/conf.d /etc/nginx/certs

echo "----------------------------------------------------------------------"
/usr/sbin/nginx -V 2>&1 | head -6
echo "[+] BUILD DONE. Next: generate C2 TLS cert + apply tier2_ja3_redirector.conf (step 3.4b)."
