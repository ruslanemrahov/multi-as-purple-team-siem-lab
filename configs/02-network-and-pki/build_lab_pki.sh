#!/usr/bin/env bash
# ==============================================================================
# Two-Tier Lab Public PKI Generator (Root CA + Intermediate CA + SAN Leaf Certs)
# Generates realistic TLS chains for lab HTTPS servers + AD GPO .cer + Zeek trust
# Usage:
#   bash build_lab_pki.sh [OUTPUT_DIR]
# ==============================================================================
set -euo pipefail

PKI_DIR="${1:-./lab-pki-out}"
mkdir -p "${PKI_DIR}/root" "${PKI_DIR}/intermediate" "${PKI_DIR}/certs"

# 1. Root CA (Simulated Global Internet Trust Root)
openssl genrsa -out "${PKI_DIR}/root/root-ca.key" 4096 2>/dev/null
openssl req -x509 -new -nodes -key "${PKI_DIR}/root/root-ca.key" \
  -sha256 -days 3650 -out "${PKI_DIR}/root/sim-internet-root-ca.pem" \
  -subj "/C=US/O=Lab Internet Trust Services/CN=Lab Global Root CA"

# Export DER (.cer) for Windows Server Active Directory GPO
openssl x509 -in "${PKI_DIR}/root/sim-internet-root-ca.pem" \
  -outform DER -out "${PKI_DIR}/root/sim-internet-root-ca.cer"

# 2. Intermediate CA (Simulated Cloud TLS Issuer)
openssl genrsa -out "${PKI_DIR}/intermediate/inter-ca.key" 2048 2>/dev/null
openssl req -new -key "${PKI_DIR}/intermediate/inter-ca.key" \
  -out "${PKI_DIR}/intermediate/inter-ca.csr" \
  -subj "/C=US/O=Cloud Edge Trust/CN=Cloud TLS Intermediate R3"

cat > "${PKI_DIR}/intermediate/inter-ext.cnf" << 'EOF'
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
EOF

openssl x509 -req -in "${PKI_DIR}/intermediate/inter-ca.csr" \
  -CA "${PKI_DIR}/root/sim-internet-root-ca.pem" \
  -CAkey "${PKI_DIR}/root/root-ca.key" -CAcreateserial \
  -out "${PKI_DIR}/intermediate/inter-ca.pem" -days 1825 -sha256 \
  -extfile "${PKI_DIR}/intermediate/inter-ext.cnf" 2>/dev/null

cat "${PKI_DIR}/intermediate/inter-ca.pem" "${PKI_DIR}/root/sim-internet-root-ca.pem" \
  > "${PKI_DIR}/certs/ca-chain-bundle.pem"

issue_leaf() {
  local name="$1"
  local cn="$2"
  local san="$3"
  local dir="${PKI_DIR}/certs/${name}"
  mkdir -p "${dir}"

  openssl genrsa -out "${dir}/privkey.pem" 2048 2>/dev/null
  openssl req -new -key "${dir}/privkey.pem" -out "${dir}/req.csr" \
    -subj "/C=NL/O=Cloud CDN Services/CN=${cn}"

  cat > "${dir}/ext.cnf" << EOF
basicConstraints = CA:FALSE
nsCertType = server
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = ${san}
EOF

  openssl x509 -req -in "${dir}/req.csr" \
    -CA "${PKI_DIR}/intermediate/inter-ca.pem" \
    -CAkey "${PKI_DIR}/intermediate/inter-ca.key" -CAcreateserial \
    -out "${dir}/cert.pem" -days 365 -sha256 -extfile "${dir}/ext.cnf" 2>/dev/null

  cat "${dir}/cert.pem" "${PKI_DIR}/intermediate/inter-ca.pem" > "${dir}/fullchain.pem"
  rm -f "${dir}/req.csr" "${dir}/ext.cnf"
}

# Issue SAN certificates for all lab HTTPS services
issue_leaf "tier2-edge"    "cdn.edge-telemetry.apt" "DNS:cdn.edge-telemetry.apt,DNS:*.edge-telemetry.apt,IP:198.18.14.10,IP:198.18.16.10,IP:198.18.18.10,IP:198.18.18.11"
issue_leaf "notes-pointer" "notes.cloud-sync.apt"   "DNS:notes.cloud-sync.apt,IP:198.18.16.11"
issue_leaf "web-portal"    "portal.corp-docs.apt"   "DNS:portal.corp-docs.apt,IP:198.18.18.13"
issue_leaf "fortigate-vpn" "vpn.victim-corp.apt"    "DNS:vpn.victim-corp.apt,IP:100.64.17.2"

# 3. Export Zeek SSL::root_certs snippet so Zeek validates lab TLS chains cleanly
ROOT_HEX="$(openssl x509 -in "${PKI_DIR}/root/sim-internet-root-ca.cer" -inform DER -outform DER | od -An -tx1 | tr -d ' \n' | sed 's/\(..\)/\\x\1/g')"
SUBJECT_STR="$(openssl x509 -in "${PKI_DIR}/root/sim-internet-root-ca.pem" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')"

cat > "${PKI_DIR}/certs/zeek-lab-ca.zeek" << EOF
@load protocols/ssl/validate-certs
redef SSL::root_certs += {
    ["${SUBJECT_STR}"] = "${ROOT_HEX}"
};
EOF

# 4. Export FortiOS CLI import snippet so FortiGate SSL-VPN can use Lab-FortiGate-VPN cert
cat > "${PKI_DIR}/certs/fortigate-vpn/fortigate-cert-import.cli" << EOF
config vpn certificate ca
    edit "Lab_Root_CA"
        set ca "$(cat "${PKI_DIR}/root/sim-internet-root-ca.pem")"
    next
    edit "Lab_Intermediate_CA"
        set ca "$(cat "${PKI_DIR}/intermediate/inter-ca.pem")"
    next
end
config vpn certificate local
    edit "Lab-FortiGate-VPN"
        set private-key "$(cat "${PKI_DIR}/certs/fortigate-vpn/privkey.pem")"
        set certificate "$(cat "${PKI_DIR}/certs/fortigate-vpn/cert.pem")"
    next
end
config vpn ssl settings
    set servercert "Lab-FortiGate-VPN"
end
EOF

echo "[OK] Generated Two-Tier Lab PKI (+ FortiOS CLI snippet) in ${PKI_DIR}"
