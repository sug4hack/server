# S0 lab infrastructure

Follow the design's three hostnames and retain the existing Compose project and
named volumes when updating an existing lab. Provision unique values from
`.env.example` in an ignored `.env`, restrict file access to the operator, and
provide `secrets/bao_role_id` and `secrets/bao_secret_id` as readable files for
the Portal container. On Windows use NTFS ACLs. Docker administrators can read
container environment values, so limit Docker access to infrastructure operators.

1. Resolve `portal.perisai.lab`, `sso.perisai.lab`, and `ca.perisai.lab` to the
   lab ingress. Use Compose v2 and validate with `docker compose config --quiet`.
2. For first boot, start PostgreSQL and OpenBao with
   `docker compose up -d db openbao`. Initialize only a new OpenBao Raft store
   and store its Shamir shares and recovery credentials offline. Unseal from an
   interactive operator session, then follow [PKI setup](PKI_SETUP.md).
3. Start the full stack with `docker compose up -d` and check
   `docker compose ps`. Keycloak and Portal wait for PostgreSQL health. Portal
   liveness stays available when OpenBao is sealed. Use `/health/ready` for
   dependency readiness. After a host restart, unseal OpenBao before accepting
   PKI work.
4. Use `python scripts/s0_accept.py` for the Caddy-internal profile and the
   Windows commands in [TLS troubleshooting](TLS_TROUBLESHOOTING.md). Confirm
   both allowed and denied admin requests from actual lab client networks.

Only Caddy publishes 80/443. The existing bridge lets Caddy reach its upstreams
and Portal reach PostgreSQL, Keycloak and OpenBao. Docker Desktop can rewrite
source addresses. If Caddy cannot see an allowed client address, retain the
deny rule and resolve ingress routing with the network owner. Keycloak's
operator console is restricted to `192.168.10.0/24`.

Use `docker compose stop` for a maintenance shutdown. Inspect `docker compose ps`,
`docker stats --no-stream`, volume utilization and `docker compose logs --tail 100`
for diagnosis. Restrict log access. Docker JSON logs rotate after rollout.
OpenBao's separate audit file needs independent retention and disk monitoring.
The Portal image does not log Uvicorn request URLs. Stateful service filesystems
and OpenBao's IPC lock capability are retained for current image compatibility.
Review resource limits from measured usage before enforcing hard limits.

## Controlled rollout

Before shutdown, verify a retained operational backup and offline unseal
custody. Record image IDs, deployed configuration, volume names and readiness.
Validate Compose and build or pin the intended Portal image. Keep the old
configuration and images accessible for rollback.

Stop with `docker compose stop`. Recreate DB and OpenBao first on their
existing volumes, confirm DB health and unseal OpenBao. Start Keycloak
and wait for health before Portal and Caddy. Run
`python scripts/s0_accept.py --require-hardening` with internal TLS. Inspect log
options, mounts and security options, and verify PostgreSQL markers and the
Raft cluster identity. If acceptance fails, recreate from the recorded
configuration and images on the same volumes and run the checks again.

Run `scripts/verification/s0-admin-accept.ps1 -SourceIP <local-address>` from an actual
admin LAN client and again from outside that LAN. Record the output and
verify source addresses at Caddy if the allowed client receives a 403.
The check confirms the socket's actual source address and accepts redirects
only to the Keycloak admin console on the expected host.

## PostgreSQL bootstrap, migration and persistence (S23)

**When bootstrap runs.** `db/init.sql` runs only when the `pg` volume is empty.
It creates the `keycloak` and `portal` roles from `KC_DB_PASSWORD` and
`PORTAL_DB_PASSWORD`, and a database of the same name owned by each. On a volume
that already holds data, PostgreSQL logs `Skipping initialization`: changed
passwords or a changed `init.sql` have no effect, and roles must be changed with
SQL by DB Ops.

**Portal schema.** Run migrations explicitly; Portal does not run them at start.
From a container of the approved Portal image on the stack network:
`python -m alembic -c /app/alembic.ini upgrade head`. On existing data this
applies only the missing revisions (head `20261125_05`); running it again
changes nothing. Since S26, revision `20261125_05` creates `devices`,
`certificates` and `audit_logs` when they are absent (PD-13 / PRV-08), so an
empty database gets the full schema, and a legacy schema without
`alembic_version` keeps its tables and data. `alembic check` reports no
difference from the models on both paths. Downgrade keeps those tables.

**Verification.** Rerunnable, and it does not touch the running stack:

```text
python scripts/integration/persistence_check.py --portal-image <local Portal image>
```

Prerequisites: Docker Engine with Compose v2; local images `postgres:17` and a
Portal image whose `/app/constraints-linux-py312.txt` equals the source file
(nothing is pulled). The check runs the base `db` service in a new Compose
project with a run-unique volume and an internal network
(`scripts/integration/compose.persistence-check.yml`), random synthetic
passwords and no published port. It refuses to start if the rendered
configuration would use a fixed container name, a published port, the stack's
volume or network, or non-synthetic credentials. It reads no `.env` or `secrets/`.
It removes only containers, network and volume labelled with its own project;
`--keep` leaves them. Exit 0 pass, 1 failed check, 2 refused, 3 only the PD-13
gap, 4 prerequisite missing.

Out of scope here: backup, restore and recovery (reliability work); the
segmentation overlay stays opt-in; host checks HB-V4 to HB-V7 belong to
Infrastructure.

## Development environment from empty volumes (S29)

Handoff status, candidate identity and open gates (S33): [integration entry package section 5](../integration/INTEGRATION_ENTRY_PACKAGE.md#5-s33-environment-handoff-package).

One command brings up the target environment (one Docker host; Caddy the only
ingress; Portal, Keycloak, OpenBao and PostgreSQL internal) on the S22
candidate topology and proves the business flow on that same stack:

```text
python scripts/integration/environment_check.py --build
python scripts/integration/environment_check.py --portal-image <image>   # reuse a build
```

**Prerequisites.** Docker Engine with Compose v2; local images `postgres:17`,
`quay.io/keycloak/keycloak:26.8.2`, `openbao/openbao:2.7.2` and `caddy:2`.
`--build` builds `perisai-portal:env-local` from `portal/` (first build pulls the
pinned Python base and hash-pinned wheels). The check refuses an image whose
`/app` code, migrations, `alembic.ini` and constraints differ from `portal/`.
It never reads `.env` or `secrets/`, publishes no port and leaves the running
stack alone.

**Initialization order** (each step bounded; the next starts only when the
previous is ready):

1. Render `docker-compose.yml` + `compose.segmentation.yml` + the test overlay
   and check it: PostgreSQL only on the internal backend network, Caddy on edge
   only, nothing published, run-unique names, repository Caddyfile.
2. PostgreSQL from an empty volume (`init.sql` creates the `portal` and
   `keycloak` roles and databases).
3. `python -m alembic -c /app/alembic.ini upgrade head` from the Portal image;
   head must equal the source and `alembic check` must find no difference.
4. OpenBao: init, unseal, run root and intermediate,
   `scripts/maintenance/setup-pki.sh apply` (roles, `portal` policy, AppRole);
   RoleID and SecretID go to run-only files mounted read-only into Portal.
5. Keycloak imports the realm (copy with synthetic users and client secret).
6. Portal, then Caddy; the run's Caddy root is used for TLS verification.

**Verification** (through Caddy, TLS verified): operator login to `/auth/me`;
P-08 202; operator approval on `/operator/devices`; non-operator refused; P-08
200 with a certificate matching the CSR and the run CA; serial and the
`device.approved` and `certificate.issued` audit rows in the database; the
chain served by `GET https://ca.perisai.lab/v1/pki_int/ca_chain` equals the
issuing chain; `HEAD` is Caddy's 403 (GET-only).

**Reading a failure.** `FAIL build` or exit 4: Docker, an image or the build is
missing, or the image does not carry the tested source. `FAIL render` or exit
2: the effective configuration would break the S22 split or touch something
outside the run. `FAIL setup aborted` with a step message: the environment did
not come up (bootstrap, migration, OpenBao, Keycloak, Portal or Caddy). `FAIL`
on `schema`, `flow`, `records` or `ca` lines: the stack came up but a contract
or the business flow is wrong. `--keep` leaves the run's resources for
inspection; otherwise only resources labelled with the run's project are
removed.

## Configuration preflight (S31)

One offline command checks the development single-VPS configuration before any
container exists:

```text
python scripts/integration/environment_check.py --preflight
```

**Prerequisites.** Docker CLI with Compose v2.24 or later (for `!override` and
`!reset`). No daemon, image or network is needed. The command renders each
profile with `docker compose config` and a synthetic env file in a temporary
directory; the real `.env` is not read, no secret value is printed and no file
named in a mount (`secrets/`, AppRole files) is opened. Exit 0 PASS, 2 REFUSED,
4 prerequisite missing. The full run (`--build` or `--portal-image`) runs the
same preflight first and stops before start on any problem.

**Two profiles.**

- *candidate*: `docker-compose.yml` + `compose.segmentation.yml`, the stack the
  VPS would run (declares Caddy's ports). Checked by
  `scripts/integration/config_preflight.py` against the files the stack is
  built from (`caddy/Caddyfile`, `keycloak/realm-perisai.json`, `db/init.sql`,
  `openbao/config/openbao.hcl`, `portal/Dockerfile`, Portal's internal Keycloak
  URLs). No second schema: each value is compared with its source file.
- *harness*: candidate + `scripts/integration/compose.environment-check.yml`,
  the S29 test stack (no host port, run-unique names, internal networks).
  Checked by `safety_problems()` in `environment_check.py`.

**Candidate checks.**

| Area | Rule |
| --- | --- |
| Topology | only `proxy` publishes, exactly TCP 80:80 and 443:443; `db` only on `backend` (internal); `proxy` shares no network with `db`; Portal→db, Portal→Keycloak, Portal→OpenBao, Keycloak→db and Caddy→each upstream share a network |
| Identity | `KC_HOSTNAME` = `https://<Caddy site for keycloak>`; `KC_OIDC_ISSUER` = that host + `/realms/<realm>`; `KC_REDIRECT_URI` = `https://<Caddy site for portal>/auth/callback` and listed in the realm's confidential `perisai-portal` client |
| Internal endpoints | `DB_HOST`/`DB_PORT` and `KC_DB_URL` = `db:5432`; both `KEYCLOAK_INTERNAL` URLs = `keycloak:8080`; `BAO_ADDR` = `openbao:<openbao.hcl listener>`; Caddy upstreams = the ports Keycloak, Portal (Dockerfile) and OpenBao listen on |
| Ingress policy (S28) | `/admin*` on the SSO site only from `192.168.10.0/24 127.0.0.1 ::1`, else 403; CA site `@publik` = `GET` only on `/v1/pki_int/crl`, `/v1/pki_int/ca/pem`, `/v1/pki_int/ca_chain`, else 403 |
| Persistence | Portal and Keycloak role/database names are created by `db/init.sql`, which `db` mounts |
| Secrets | `BAO_ROLE_ID_FILE` and `BAO_SECRET_ID_FILE` are targets of read-only Portal mounts (declarations only) |

**Reading a failure.** Each line names the file and field to fix:
`<source> <field>: <what is wrong>`. Example, with the Portal redirect URI
removed from a temporary copy of the realm:

```text
preflight perisai-s31-1c3b9ad1 (static render, nothing created)
FAIL  preflight candidate profile (docker-compose.yml + compose.segmentation.yml)
      keycloak/realm-perisai.json clients[perisai-portal].redirectUris: ['https://portal.perisai.lab/callback'] lacks 'https://portal.perisai.lab/auth/callback'
PASS  preflight harness profile (docker-compose.yml + compose.segmentation.yml + compose.environment-check.yml)
      all contract checks hold
REFUSED
```

A wrong AppRole mount reads
`docker-compose.yml services.portal.environment.BAO_ROLE_ID_FILE: '/run/secrets/bao_role_id' is not a services.portal.volumes target [...]`.
Regressions: `scripts/integration/test_config_preflight.py`.
