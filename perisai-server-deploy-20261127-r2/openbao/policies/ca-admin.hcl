path "pki_int/roles/*" {
  capabilities = ["read", "list"]
}

path "pki_int/certs/*" {
  capabilities = ["read", "list"]
}

path "pki_int/revoke" {
  capabilities = ["update"]
}

path "pki_int/issuer/*" {
  capabilities = ["read"]
}

path "pki_int/config/urls" {
  capabilities = ["read"]
}

path "pki_int/crl" {
  capabilities = ["read"]
}
