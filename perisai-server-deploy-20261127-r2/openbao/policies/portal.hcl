path "pki_int/sign/staff" {
  capabilities = ["update"]
}

path "pki_int/sign/admin" {
  capabilities = ["update"]
}

path "pki_int/revoke" {
  capabilities = ["update"]
}

path "pki_int/ca_chain" {
  capabilities = ["read"]
}
