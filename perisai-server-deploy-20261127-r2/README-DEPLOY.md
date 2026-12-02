# Paket deploy Perisai Server (20261127-r2)

Status: **kandidat development, belum disetujui untuk rilis.** Gate B-11, D19-08, dan AF-13 masih terbuka.

Tahap ini **hanya menyalin file**. Menyalakan layanan adalah langkah terpisah yang butuh persetujuan sendiri.

Beda dari paket `20261127`: tambah `compose.vps-port.yml` dan `keycloak/realm-perisai.vps.json` (Caddy hanya di `<IP_VPS>:8443`, tanpa port 80). nginx di port 443 **tidak disentuh**.

## 1. Prasyarat

- Linux `amd64`, Docker Engine, Compose v2.24.4 atau lebih baru (`docker compose version`).
- Image: `postgres:17`, `quay.io/keycloak/keycloak:26.8.2`, `openbao/openbao:2.7.2`, `caddy:2` (`docker pull`).
- Image Portal dibangun dari `portal/`; build butuh akses ke registry image Python dan PyPI.
- Keputusan DNS atau berkas hosts untuk `portal.perisai.lab`, `sso.perisai.lab`, `ca.perisai.lab`. URL publik memakai `:8443`. TLS bawaan adalah CA internal Caddy, jadi klien harus mempercayai root tersebut.

## 2. Verifikasi dan ekstrak

Taruh arsip dan berkas `.sha256` di home user.

```sh
cd "$HOME"
sha256sum -c perisai-server-deploy-20261127-r2.tar.gz.sha256
```

Lanjut hanya jika hasilnya `OK`.

Pakai **satu** folder saja. `kirim-ke-vps.bat` sudah mengekstrak ke `~/perisai-server-deploy-20261127-r2`; jika folder itu ada:

```sh
cd "$HOME/perisai-server-deploy-20261127-r2" &&
  sha256sum -c --quiet MANIFEST.sha256 && echo MANIFEST-OK
```

Jika belum ada, ekstrak manual. Folder tujuan harus baru; jika `mkdir` gagal, berhenti dan pilih nama lain. Jangan menimpa folder lama.

```sh
umask 022
mkdir "$HOME/perisai-rilis-20261127-r2" &&
  tar -xzf perisai-server-deploy-20261127-r2.tar.gz -C "$HOME/perisai-rilis-20261127-r2"
cd "$HOME/perisai-rilis-20261127-r2/perisai-server-deploy-20261127-r2" &&
  sha256sum -c MANIFEST.sha256
```

`umask 022` menjaga file yang di-mount tetap terbaca oleh container.

Folder dari paket `20261127` tidak diubah dan tidak dipakai lagi untuk perintah Compose.

## 3. Periksa host sebelum menyalakan apa pun

**Jangan jalankan `docker compose up`** sebelum hasil perintah ini diperiksa:

```sh
docker ps -a --filter name=perisai
docker volume ls --filter name=perisai
docker network ls --filter name=perisai
sudo ss -ltn '( sport = :8443 )'
```

Nama project (`perisai`), container, volume, dan network ditetapkan di Compose. Folder baru tetap memakai container dan data lama. Jika ada hasil, atau port 8443 sudah dipakai, berhenti. nginx di 443 memang diharapkan.

## 4. File yang dibuat owner di VPS

Paket ini tidak berisi kredensial. Ketik nilai langsung di VPS dengan editor; jangan lewat argumen perintah, chat, atau log.

### `.env`

Jalankan di folder hasil ekstrak:

```sh
[ -e .env ] || install -m 600 .env.example .env
```

- Ganti semua nilai `replace-with-...` dengan nilai baru yang unik.
- Tambahkan satu baris `PERISAI_BIND_IP=<IP_VPS>` (alamat VPN VPS; tidak ada di `.env.example`). Jangan isi `0.0.0.0`. Jika kosong atau tidak ada, render Compose gagal.
- Password database hanya diterapkan saat volume PostgreSQL masih kosong.
- File realm tidak berisi client secret maupun user. `KC_PORTAL_CLIENT_SECRET` harus sama dengan secret client `perisai-portal` di Keycloak, yang baru bisa dibaca atau diatur setelah Keycloak jalan.
- `keycloak/realm-perisai.vps.json` hanya diimpor ke database Keycloak yang masih kosong.

### `secrets/bao_role_id` dan `secrets/bao_secret_id`

Dibuat setelah PKI setup (`docs/infra/PKI_SETUP.md`). Portal tidak bisa dibuat tanpa kedua file ini.

```sh
mkdir -m 700 secrets
# buat kedua file dengan editor, lalu:
sudo chown 10001:10001 secrets/bao_role_id secrets/bao_secret_id
sudo chmod 600 secrets/bao_role_id secrets/bao_secret_id
```

Portal berjalan sebagai UID 10001. Izin 600 dengan pemilik user login membuat Portal tidak bisa membacanya. Pada rootless Docker atau `userns-remap`, pemetaan UID berbeda dan harus diperiksa dulu.

## 5. Sebelum langkah menyalakan layanan

- Compose memakai tiga berkas, urutannya tetap: base, segmentation, vps-port. Pemeriksaan konfigurasi saja, tanpa menyalakan container:

  ```sh
  docker compose -f docker-compose.yml -f compose.segmentation.yml -f compose.vps-port.yml config -q
  ```

- Tanpa `compose.vps-port.yml`, `proxy` meminta port 80 dan 443. Jangan menyalakan `proxy` tanpa berkas ketiga.
- `compose.segmentation.yml` berstatus *PROPOSED* di header-nya; menerapkannya butuh otorisasi owner. Perintah Compose di `docs/infra/` tidak otomatis menyertakan kedua overlay.
- `caddy/Caddyfile` membatasi konsol admin Keycloak ke daftar alamat sumber lab. Tinjau untuk jaringan VPS.
- Migrasi skema Portal dijalankan eksplisit (`docs/infra/INFRASTRUCTURE_SETUP.md`).

## Tidak ada di paket

Dokumen di `docs/infra/` menyebut beberapa file yang sengaja tidak disertakan: tes dan harness (`scripts/integration/`), `scripts/s0_accept.py`, `scripts/s0_backup.py` (backup), `scripts/verification/`, `caddy/compose.managed-tls.yml` (TLS terkelola), dan `docs/infra/TLS_TROUBLESHOOTING.md`. Jika host sudah punya data Perisai, backup harus diselesaikan lebih dulu.
