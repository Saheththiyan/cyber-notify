# Deploying cyber-notify to a GCP Compute Engine VM

The local-dev setup is `docker-compose.yml` at the repo root. This directory
is the production overlay: n8n behind Caddy with automatic HTTPS.

## 0. Prerequisites (done in the GCP console)

- Compute Engine VM, `e2-small`, Debian 12/13, ~25 GB balanced disk.
- **Static external IP** reserved and attached (VPC network -> IP addresses).
- **Allow HTTP + HTTPS** firewall rules (the checkboxes on the instance, or
  tags `http-server` / `https-server`). Port 5678 stays closed.
- DNS **A record**: `n8n.<yourdomain>` -> the static IP.

## 1. Install Docker on the VM

```bash
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"
newgrp docker
docker version
```

## 2. Get the repo onto the VM

```bash
sudo apt-get update && sudo apt-get install -y git
git clone <this-repo-url> ~/cyber-notify
cd ~/cyber-notify/deploy
```

## 3. Configure

```bash
cp .env.example .env
openssl rand -hex 32          # paste into N8N_ENCRYPTION_KEY in .env
nano .env                     # set N8N_DOMAIN, TZ, GENERIC_TIMEZONE, key
```

Back up the encryption key somewhere safe now.

## 4. Bring it up

```bash
docker compose up -d
docker compose logs -f caddy  # watch it obtain the cert (needs DNS live + 80 open)
```

Then open `https://n8n.<yourdomain>` and create the n8n owner account
(strong password - this is now internet-facing).

## 5. Recreate state that isn't in the workflow JSON

1. **Credentials** - Settings -> Credentials -> add: Telegram bot token,
   Google Gemini API key, GitHub PAT, NVD API key.
2. **Data table `items`** - recreate with the exact columns from the repo
   README, and make sure `notified` and `breaking_sent` **default to
   `false`, not null**.
3. **Import workflows** - one at a time from `../workflows/*.json`. For each:
   - re-point every `Data table` node at the new `items` table (the IDs in
     the JSON belong to the old instance),
   - re-bind the Telegram / Gemini / HTTP-auth nodes to the credentials
     from step 1,
   - paste `../prompts/summarize.md` into WF-3's LLM chain if it isn't
     carried in the JSON.

## 6. Smoke test, then activate

- Run WF-1, WF-2, WF-3 manually; confirm rows collect, score, and a digest
  would send (Telegram node can stay disabled for the first WF-3 run).
- Set **WF-1, WF-2, WF-3** to **Active**. WF-4 only needs to be saved
  (it's sub-workflow-triggered by WF-2).

## 7. Backups

Everything stateful (SQLite DB + data tables) is in the `n8n_data` Docker
volume. Pick one:

- **GCP scheduled disk snapshots** - Compute Engine -> Snapshots ->
  schedule, daily, 7-day retention. Simplest.
- **Volume tarball to GCS** - nightly cron:
  ```bash
  docker run --rm -v cyber-notify_n8n_data:/data -v /tmp:/backup alpine \
    tar czf /backup/n8n-$(date +%F).tgz -C /data .
  gsutil cp /tmp/n8n-*.tgz gs://<your-bucket>/n8n/
  ```

## 8. Hardening

- Tighten the SSH firewall rule from `0.0.0.0/0` to your home IP.
- `sudo apt-get install -y unattended-upgrades` for OS security patches.
- Keep the n8n image pinned at `2.35.3`; upgrade deliberately (snapshot
  first, bump the tag, `docker compose up -d`, test).

## Upgrades / restarts

```bash
cd ~/cyber-notify/deploy
git pull
docker compose pull        # only if you bumped an image tag
docker compose up -d
```
