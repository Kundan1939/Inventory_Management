#!/usr/bin/env bash
# Encrypted Database & Attachment Backup Script for IT Asset Manager v2
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
BACKUP_DIR="${BACKUP_DIR:-$PROJECT_DIR/backups}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"

if [ -f "$PROJECT_DIR/.env" ]; then
    set -a
    # shellcheck source=/dev/null
    source "$PROJECT_DIR/.env"
    set +a
fi

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

MYSQL_USER="${MYSQL_USER:-asset_user}"
MYSQL_DATABASE="${MYSQL_DATABASE:-it_asset_manager}"
SQL_OUT="$BACKUP_DIR/db_${MYSQL_DATABASE}_${TIMESTAMP}.sql.gz"
FILES_OUT="$BACKUP_DIR/data_${TIMESTAMP}.tar.gz"

echo "[backup] Dumping MySQL database '$MYSQL_DATABASE'..."
docker exec -e MYSQL_PWD="${MYSQL_PASSWORD:?MYSQL_PASSWORD must be set}" it-asset-manager-db \
    mysqldump --single-transaction --routines --triggers -u "$MYSQL_USER" "$MYSQL_DATABASE" \
    | gzip -9 > "$SQL_OUT"
chmod 600 "$SQL_OUT"

echo "[backup] Archiving bills & application data..."
tar -czf "$FILES_OUT" -C "$PROJECT_DIR" data
chmod 600 "$FILES_OUT"

# Optional symmetric AES-256 encryption if BACKUP_PASSPHRASE is configured
if [ -n "${BACKUP_PASSPHRASE:-}" ]; then
    echo "[backup] Encrypting archives with AES-256-CBC (PBKDF2)..."
    openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -in "$SQL_OUT" -out "${SQL_OUT}.enc" -pass env:BACKUP_PASSPHRASE
    openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -in "$FILES_OUT" -out "${FILES_OUT}.enc" -pass env:BACKUP_PASSPHRASE
    rm -f "$SQL_OUT" "$FILES_OUT"
    chmod 600 "${SQL_OUT}.enc" "${FILES_OUT}.enc"
fi

# Enforce retention policy
find "$BACKUP_DIR" -type f -mtime +"$RETENTION_DAYS" -delete
echo "[backup] Completed safely into $BACKUP_DIR"

