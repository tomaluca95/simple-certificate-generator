#!/usr/bin/env bash
set -euo pipefail

echo '~~~'
echo "=== Tests ==="
go test ./...

echo '~~~'
echo "=== Build ==="
go build

echo "=== Generate ==="
./simple-certificate-generator --make-dirs example-config.yml
echo '~~~'
echo ""

echo '### 1. ROOT CA — self-signed'
echo '```'
openssl x509 -in "tmp/pki/root-ca/ca.pem" -noout -subject -issuer -dates
openssl verify -CAfile "tmp/pki/root-ca/ca.pem" "tmp/pki/root-ca/ca.pem"
echo '```'
echo ""

echo '### 2. INTERMEDIATE CA — signed by root CA'
echo '```'
openssl x509 -in "tmp/pki/intermediate-ca/ca.pem" -noout -subject -issuer -dates
openssl verify -CAfile "tmp/pki/root-ca/ca.pem" "tmp/pki/intermediate-ca/ca.pem"
echo '```'
echo ""

echo '### 3. LEAF (api.example.com) — RSA — signed by root CA'
echo '```'
openssl x509 -in "tmp/pki/api.example.com/cert.pem" -noout -subject -issuer -dates
openssl x509 -in "tmp/pki/api.example.com/cert.pem" -noout -text \
    | grep -A1 "Subject Alternative Name" | head -4
openssl verify -CAfile "tmp/pki/root-ca/ca.pem" "tmp/pki/api.example.com/cert.pem"
echo '```'
echo ""

echo '### 4. LEAF (service.example.org) — RSA — signed by intermediate CA'
echo '```'
openssl x509 -in "tmp/pki/service.example.org/cert.pem" -noout -subject -issuer -dates
openssl x509 -in "tmp/pki/service.example.org/cert.pem" -noout -text \
    | grep -A3 "Subject Alternative Name" | head -6
echo '---'
echo '(verify with full chain: root + intermediate)'
TMP_FULLCHAIN=$(mktemp)
trap 'rm -f "$TMP_FULLCHAIN"' EXIT
cat "tmp/pki/root-ca/ca.pem" "tmp/pki/intermediate-ca/ca.pem" > "$TMP_FULLCHAIN"
openssl verify -CAfile "$TMP_FULLCHAIN" "tmp/pki/service.example.org/cert.pem"
echo '```'
echo ""

echo '### 5. LEAF (ecdsa.example.com) — ECDSA P-384 — signed by root CA'
echo '```'
openssl x509 -in "tmp/pki/ecdsa.example.com/cert.pem" -noout -subject -issuer -dates
openssl verify -CAfile "tmp/pki/root-ca/ca.pem" "tmp/pki/ecdsa.example.com/cert.pem"
echo '```'
echo ""

echo '### 6. LEAF (ed25519.example.com) — Ed25519 — signed by root CA'
echo '```'
openssl x509 -in "tmp/pki/ed25519.example.com/cert.pem" -noout -subject -issuer -dates
openssl verify -CAfile "tmp/pki/root-ca/ca.pem" "tmp/pki/ed25519.example.com/cert.pem"
echo '```'
echo ""

echo '### 7. LEAF (tool.example.com) — RSA — self-signed'
echo '```'
openssl x509 -in "tmp/pki/tool.example.com/cert.pem" -noout -subject -issuer -dates
openssl x509 -in "tmp/pki/tool.example.com/cert.pem" -noout -text \
    | grep -A1 "Subject Alternative Name" | head -4
openssl verify -CAfile "tmp/pki/tool.example.com/cert.pem" \
    "tmp/pki/tool.example.com/cert.pem"
echo '```'
echo ""

echo '### 8. CRL — root CA'
echo '```'
openssl crl -in "tmp/pki/root-ca/crl.pem" -noout -text | head -15
echo '```'
echo ""

echo '### 9. CRL — intermediate CA'
echo '```'
openssl crl -in "tmp/pki/intermediate-ca/crl.pem" -noout -text | head -15
echo '```'
echo ""

echo '---'
echo '**ALL VALIDATIONS PASSED**'
