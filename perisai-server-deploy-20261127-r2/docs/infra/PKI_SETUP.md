# OpenBao PKI setup

Use the offline root to sign an intermediate CSR generated inside the intended
OpenBao PKI mount. The intermediate private key remains inside OpenBao. Follow
sections 7.3–7.5 of the design for initial ceremony and Shamir custody. An
existing issuer remains in place during reconciliation. Review the snapshot and
current roles before applying desired configuration.

Copy `scripts/maintenance/setup-pki.sh` and, for a fresh mount only, the public signed
intermediate chain to a temporary directory in the OpenBao container. Start an
interactive shell and load a short-lived authorized `BAO_TOKEN` through the
approved secret channel. Invoke `sh /tmp/setup-pki.sh check` to read required
endpoints. Invoke `sh /tmp/setup-pki.sh apply` for an existing issuer after
review. For a first install with an empty issuer inventory and a generated
intermediate key, use `PERISAI_INSTALL_SIGNED=yes sh /tmp/setup-pki.sh apply /tmp/signed.pem`.
The apply mode requires the read-only `/perisai-policies` Compose mount.

The script configures the CA and CRL URLs, 24-hour CRL with rebuild, tidy,
staff/admin roles and policies, and AppRole/userpass auth mounts. The public
issuing URL uses `/ca/pem`, the route allowed by Caddy. Provision the CA-admin
user and Portal's existing RoleID/SecretID via approved operator channels.
Keep the test credentials and offline root outside repo and backups.

Check the loaded policy and role values as an authorized operator. Exercise
issuance, revocation and CRL publication with synthetic identity in isolated PKI
before rolling out. Run `python scripts/s0_accept.py` to verify the live CRL
signature and freshness without printing PKI payloads.

Run `python scripts/s0_backup.py pki-drill` to repeat the isolated lifecycle
test. The drill installs a synthetic signed intermediate, applies setup twice
and compares issuer certificates. It signs a CSR with a different CN, verifies
the Portal-supplied CN and role OU, checks client EKU and lifetime, and verifies
that both revoked serials appear in a fresh, signed CRL. Role setup explicitly
disables CSR-supplied CN and SAN. Signing access should stay limited to the
service that supplies authenticated identity attributes.

The final blocker sprint verified the live VPN CRL signature and freshness
again. Managed HTTPS certificates use separate issuance and revocation
material. The live PKI configuration remains unchanged.
