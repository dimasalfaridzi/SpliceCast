#!/usr/bin/env bash
set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST_DIR="${1:-/opt/splicecast}"

mkdir -p "$DEST_DIR"
DEST_DIR="$(cd "$DEST_DIR" && pwd)"

# Runtime-owned persistent files are preserved across in-place upgrades.
PERSISTENT_FILES=(
  "config/outputs.json"
  "config/ssai.sqlite"
  "config/ssai.sqlite-wal"
  "config/ssai.sqlite-shm"
  "control/control-config.php"
)

backup_dir="$(mktemp -d)"
trap 'rm -rf "$backup_dir"' EXIT

for rel in "${PERSISTENT_FILES[@]}"; do
  if [[ -f "$DEST_DIR/$rel" ]]; then
    mkdir -p "$backup_dir/$(dirname "$rel")"
    cp -a "$DEST_DIR/$rel" "$backup_dir/$rel"
    echo "Preserving existing $rel"
  fi
done

if [[ "$SOURCE_DIR" != "$DEST_DIR" ]]; then
  cp -a "$SOURCE_DIR/." "$DEST_DIR/"
fi

for rel in "${PERSISTENT_FILES[@]}"; do
  if [[ -f "$backup_dir/$rel" ]]; then
    mkdir -p "$DEST_DIR/$(dirname "$rel")"
    cp -a "$backup_dir/$rel" "$DEST_DIR/$rel"
  fi
done

# Fresh-install bootstrap only. Existing files above are never touched.
if [[ ! -f "$DEST_DIR/config/outputs.json" && -f "$DEST_DIR/config/outputs.json.example" ]]; then
  cp -a "$DEST_DIR/config/outputs.json.example" "$DEST_DIR/config/outputs.json"
  echo "Created fresh config/outputs.json from example"
fi

if [[ ! -f "$DEST_DIR/control/control-config.php" && -f "$DEST_DIR/control/control-config.php.example" ]]; then
  cp -a "$DEST_DIR/control/control-config.php.example" "$DEST_DIR/control/control-config.php"
  echo "Created fresh control/control-config.php from example"
fi

if command -v node >/dev/null 2>&1; then
  node "$DEST_DIR/scripts/check-syntax.js"
fi
if command -v php >/dev/null 2>&1; then
  php -l "$DEST_DIR/control/index.php" >/dev/null
fi

echo
echo "Update copied successfully. Persistent /control configuration was preserved."
echo "Restart/reload the existing PM2 process as its normal PM2 user:"
echo "  cd '$DEST_DIR' && pm2 reload splicecast --update-env"
