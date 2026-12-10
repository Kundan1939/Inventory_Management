#!/usr/bin/env bash
# Zero-downtime-oriented safe upgrade & rebuild script for IT Asset Manager v2.
# Upgrades an older deployment in-place while preserving existing MySQL data and ./data attachments.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

echo "=== IT Asset Manager v2 — Deployment Upgrade & Rebuild ==="
echo "Project directory: $PROJECT_DIR"

# 1. Ensure host data/certs directories exist and are writable by container user (UID 1000)
mkdir -p data/bills data/backups data/branding certs
if [ "$(id -u)" -eq 0 ]; then
    chown -R 1000:1000 data
elif [ ! -w data ] || [ ! -w data/bills ] || [ ! -w data/backups ] || [ ! -w data/branding ]; then
    echo "Fixing ownership of ./data for container UID 1000..."
    sudo chown -R 1000:1000 data
fi
chmod 700 data/backups 2>/dev/null || true

# 2. Verify .env exists and contains required MySQL & app secrets
if [ ! -f .env ]; then
    if [ -f .env.example ]; then
        cp .env.example .env
        chmod 600 .env
        echo "Created .env from .env.example."
        echo "IMPORTANT: If upgrading an existing MySQL volume from the older release, ensure MYSQL_USER,"
        echo "           MYSQL_PASSWORD, MYSQL_ROOT_PASSWORD, and MYSQL_DATABASE in .env match the existing DB!"
        echo "           Then re-run: bash scripts/deploy_upgrade.sh"
        exit 1
    else
        echo "ERROR: .env and .env.example are both missing." >&2
        exit 1
    fi
fi

set -a
# shellcheck source=/dev/null
source .env
set +a

missing_vars=()
[ -z "${MYSQL_ROOT_PASSWORD:-}" ] && missing_vars+=("MYSQL_ROOT_PASSWORD")
[ -z "${MYSQL_PASSWORD:-}" ] && missing_vars+=("MYSQL_PASSWORD")
if [ "${#missing_vars[@]}" -gt 0 ]; then
    echo "ERROR: Missing required .env variable(s): ${missing_vars[*]}" >&2
    echo "       Add them to $PROJECT_DIR/.env (matching your existing MySQL volume credentials) and re-run." >&2
    exit 1
fi

# 3. Check for existing MySQL volume and create a pre-upgrade SQL dump if DB container is running
if docker ps --format '{{.Names}}' | grep -qx 'it-asset-manager-db'; then
    TS="$(date -u +%Y%m%d_%H%M%S)"
    DUMP_PATH="$PROJECT_DIR/data/backups/pre_rebuild_sql_${TS}.sql.gz"
    echo "[1/4] Creating pre-rebuild MySQL dump at $DUMP_PATH ..."
    if docker exec -e MYSQL_PWD="$MYSQL_PASSWORD" it-asset-manager-db \
        mysqldump --single-transaction --no-tablespaces -u "${MYSQL_USER:-asset_user}" "${MYSQL_DATABASE:-it_asset_manager}" 2>/dev/null \
        | gzip -9 > "$DUMP_PATH"; then
        chmod 600 "$DUMP_PATH" || true
        echo "      Pre-rebuild SQL dump saved."
    else
        rm -f "$DUMP_PATH"
        echo "      Skipped external SQL dump (app preflight will still create a pre-upgrade ZIP backup)."
    fi
else
    echo "[1/4] DB container not currently running; skipping live SQL dump (volume data remains preserved)."
fi

# 4. Rebuild image with latest code & dependencies and recreate app container
echo "[2/4] Building updated Docker image..."
docker compose build --pull=false it-asset-manager

echo "[3/4] Starting MySQL & upgraded IT Asset Manager container (runs schema/volume migration automatically)..."
docker compose up -d --force-recreate --remove-orphans

# 5. Wait for application health endpoint
echo "[4/4] Waiting for application health check..."
for i in $(seq 1 30); do
    if curl -fsS "http://127.0.0.1:${PORT:-5000}/api/health" >/dev/null 2>&1; then
        echo ""
        echo "✅ Upgrade & rebuild complete!"
        docker compose logs --tail=20 it-asset-manager | grep -E "Volume & DB schema|Pre-upgrade|Starting IT Asset Manager" || true
        exit 0
    fi
    sleep 2
done

echo "⚠️  Health check did not pass within 60s. Check logs with: docker compose logs --tail=50 it-asset-manager" >&2
exit 1

