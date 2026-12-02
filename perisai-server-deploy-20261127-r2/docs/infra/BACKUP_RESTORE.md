# Backup and restore

Run `python scripts/s0_backup.py backup backup/s0-<timestamp>.aes` with the
Portal Python dependencies installed. Supply a unique high-entropy passphrase
and a short-lived OpenBao token authorized to read `sys/storage/raft/snapshot`.
The command reads two logical dumps, checks their TOCs, checks the Raft archive,
and captures a fixed list of Compose, Caddy, OpenBao and DB config files. It
encrypts with AES-GCM and verifies the resulting file by reading it back.
Use `python scripts/s0_backup.py verify <archive>` before restoring.

The command holds archive bytes in memory. For larger stores use an approved
streaming encrypted backup tool. Run during an agreed maintenance interval if
cross-service consistency is required. Retain an off-host copy with restrictive
ACLs and separate passphrase custody. Verify each copy and rotate retention
according to the lab's recovery objective. Store deployment secrets, managed TLS
keys, OpenBao Shamir shares, offline root material, Caddy data and realm export
under separate approved custody. This archive does not capture those assets.

Restore into an isolated environment first. Verify the archive, use its config
inventory to rebuild the target, and provision PostgreSQL roles with matching
ownership and fresh secrets. An approved recovery wrapper can load the
authenticated entries using `scripts.s0_backup.read(path, passphrase_bytes)`.
Send each `.dump` directly as binary stdin to `pg_restore --exit-on-error`
for the matching empty target database. For OpenBao, use the matching
Shamir material and official Raft snapshot restore workflow. Use normal restore
with compatible seal material. A replacement cluster or forced restore requires
an operator-approved recovery plan. Keep plaintext snapshots in restricted
temporary storage and remove them at the end of the operator session.

Run the synthetic drills from the repo root with distinct archive names.

```powershell
python scripts/s0_backup.py pg-drill backup/s0-pg-drill.aes
python scripts/s0_backup.py raft-drill backup/s0-raft-drill.aes
```

The drills create network-isolated containers and only remove containers they
created. After actual recovery, verify expected DB rows and roles, Raft and unseal,
Portal readiness, CA chain and CRL, and all three ingress routes before switching
traffic. If the target fails, retain the original environment and investigate the
recovery target while it remains offline.

For B4, schedule an operator-owned backup with a retained passphrase,
snapshot-authorized token, unseal custody and an isolated recovery host.
Record the SHA-256 file hash and successful authenticated verify result.
Restore both database dumps and the Raft snapshot, bring up all five services
with the restored stores, then record health, readiness, discovery and
marker reads before approving live shutdown.

Run `python scripts/s0_backup.py check-live-pg` before the backup window.
It streams both dumps into memory, validates their TOCs and retains no files.
Run `python scripts/s0_backup.py verify-operational <archive>` on the retained
archive to check encryption integrity, required entries and live metadata.
Restore verification remains a separate step.

Before deploying the Agent schema, record the active release and database
table inventory. Take an approved operational backup and rehearse the intended
upgrade on a recovered copy. Verify the expected revision and deployed OpenAPI
before opening integration traffic. If acceptance fails, follow the approved
restore plan. Downgrading schema may remove data written after upgrade.

## Restore drill to a new stack (S30)

Rerunnable, on temporary stacks only (S22 topology, run-unique projects,
networks and volumes; nothing published; no `.env` or `secrets/`; the running
lab is not touched):

```text
python scripts/integration/restore_check.py --build
python scripts/integration/restore_check.py --portal-image <image built from portal/>
```

It brings up a source stack (S29), issues one certificate, backs it up with
`scripts/s0_backup.py` (unchanged), stops the source, restores into a new
target and proves old data and a new business flow there.

**Backup prerequisites.** Stop writers first: Portal, Keycloak and Caddy are
stopped before the backup so PostgreSQL and OpenBao share one recovery point.
`pg_dump -Fc` of `portal` and `keycloak` (each checked with `pg_restore --list`)
and an OpenBao Raft snapshot (`bao operator raft snapshot save`, token on stdin)
go into one AES-GCM archive that is re-read after writing. A metadata entry
records the Portal image, migration head, Keycloak and OpenBao images and each
entry's size and SHA-256.

**Needed at restore time** (never stored with the archive or in reports):
the archive password; the source OpenBao unseal key share(s); a source token
allowed to restore snapshots; the same Portal image or at least the same
migration head; RoleID and SecretID files for Portal (the AppRole itself is in
the snapshot); the `perisai-portal` client secret (it is in the Keycloak dump,
so Portal's `KC_PORTAL_CLIENT_SECRET` must equal it).

**Restore order and signal per stage** (each bounded; stop at the first that
fails):

| Stage | Action | Signal to continue |
|---|---|---|
| preflight | render target, S22 split, run-unique names | no safety problem; target volumes do not exist |
| postgres | start empty `db` (init.sql roles), `pg_restore` both dumps before Keycloak and Portal start | both databases had 0 tables first; `alembic current` equals the backup head; `alembic check` clean |
| openbao | start, `operator init`, unseal with the target key, `raft snapshot restore -force`, restart, unseal with the **source** key | `bao status` sealed false after the source unseal |
| services | Portal with the AppRole files, Keycloak (realm already in the database; import skipped), Caddy | existing healthchecks healthy; `/health` and `/health/ready` 200 through Caddy |
| verify | fresh login of existing accounts, old device/audit/serial, CA fingerprints, new P-08 → approval → P-08 200 | all PASS |

`/health/ready` can report the identity provider as available from a JWKS
cached up to 300 s, so readiness alone does not prove Keycloak. The drill uses
a fresh login through Caddy for that.

**Stop conditions.** Abort and keep the source if: a dump fails
`pg_restore --list`; the archive does not re-read; the target is not empty;
`pg_restore` reports an error; the head differs from the backup; OpenBao stays
sealed with the source key; or old accounts cannot log in.

**Result of one drill (2026-11-26, this host, Portal image
`sha256:0a55c0d40b6c`):** 23 PASS. Archive 364,529 B (keycloak 260,142 B,
portal 43,332 B, Raft snapshot 50,201 B). Restore start to verified business
flow 95 s (to ready 76 s). Peak observed RAM of the target containers
1,088 MiB in total over 19 `docker stats` samples (Keycloak about 1,014 MiB,
Portal 86, PostgreSQL 60, OpenBao 35, Caddy 16). One run on a development host:
not a capacity figure.

**Decisions still open.** Backup owner (DB Ops for PostgreSQL, OpenBao owner
for snapshots and unseal custody); where archives are stored, for how long and
who holds the archive password; how the unseal shares and a snapshot-restore
token are made available during recovery without one person holding custody and
approval (D19-08).
Owner fields: [D19-08 decision draft](../operations/D19-08_RECOVERY_CUSTODY_DECISION.md).
