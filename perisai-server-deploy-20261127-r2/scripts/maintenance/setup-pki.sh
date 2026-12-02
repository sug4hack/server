#!/bin/sh
# Run inside the OpenBao container with an authorized, short-lived BAO_TOKEN.
set -eu
export BAO_ADDR="${BAO_ADDR:-http://127.0.0.1:8200}"
mode="${1:-check}"
mount=pki_int
case "$mode" in check|apply) ;; *) echo "usage: setup-pki.sh [check|apply] [signed-chain.pem]" >&2; exit 2;; esac
bao status -format=json >/dev/null
: "${BAO_TOKEN:?An authorized OpenBao token is required}"

mounts=$(bao secrets list)
if ! printf '%s\n' "$mounts" | awk '$1=="pki_int/" && $2=="pki"{ok=1} END{exit !ok}'; then
    if [ "$mode" != apply ] || [ ! -r "${2:-/nonexistent}" ]; then
        echo "A PKI mount or offline-signed intermediate chain is required." >&2
        exit 1
    fi
    bao secrets enable -path="$mount" pki >/dev/null
fi

issuers=$(bao list -format=json "$mount/issuers" 2>/dev/null) || issuers=
if [ -z "$issuers" ] || [ "$issuers" = '[]' ] || [ "$issuers" = 'null' ]; then
    # Refuse to interpret authorization/network failures as an empty mount.
    # Installation requires explicit intent and an intermediate generated here.
    if [ "$mode" != apply ] || [ "${PERISAI_INSTALL_SIGNED:-}" != yes ] ||
       [ ! -r "${2:-/nonexistent}" ]; then
        echo "Verify issuer inventory and provide the offline-signed chain." >&2
        exit 1
    fi
    # A request failure from list must be distinguished from OpenBao's empty 404.
    probe=$(bao read -format=json "$mount/config/issuers")
    printf '%s\n' "$probe" | grep -Eq '"default":[[:space:]]*""' || exit 1
    bao write "$mount/intermediate/set-signed" certificate=@"$2" >/dev/null
fi

if [ "$mode" = apply ]; then
    base=https://ca.perisai.lab/v1/pki_int
    bao write "$mount/config/urls" issuing_certificates="$base/ca/pem" \
        crl_distribution_points="$base/crl" >/dev/null
    bao write "$mount/config/crl" expiry=24h auto_rebuild=true >/dev/null
    bao write "$mount/config/auto-tidy" enabled=true tidy_cert_store=true \
        tidy_revoked_certs=true safety_buffer=72h >/dev/null
    for group in staff admin; do
        # Portal supplies the verified account name, which need not be a DNS name.
        bao write "$mount/roles/$group" country=ID organization=Perisai ou="$group" \
            allow_any_name=true use_csr_common_name=false use_csr_sans=false \
            server_flag=false client_flag=true key_usage=DigitalSignature \
            key_type=rsa key_bits=3072 ttl=12h max_ttl=12h no_store=false >/dev/null
    done
    for policy in portal ca-admin; do
        bao policy write "$policy" "/perisai-policies/$policy.hcl" >/dev/null
    done
    auth=$(bao auth list)
    for method in approle userpass; do
        if ! printf '%s\n' "$auth" | awk -v name="$method/" '$1==name{ok=1} END{exit !ok}'; then
            bao auth enable "$method" >/dev/null
        fi
    done
    bao write auth/approle/role/portal token_policies=portal token_ttl=1h \
        token_max_ttl=4h secret_id_ttl=0 >/dev/null
fi

for path in config/urls config/crl config/auto-tidy roles/staff roles/admin; do
    bao read "$mount/$path" >/dev/null
done
bao read "$mount/issuer/default" >/dev/null
echo "PKI issuer and required endpoints are readable."
