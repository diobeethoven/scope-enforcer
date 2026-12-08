#!/usr/bin/env bash
# Installs per-target tool support in /opt/scope-enforcer, then the 2.3.2 ceiling.
# Usage (VM 2, from the repository):  sudo bash policy_v2/new_tools/deploy_2_3_2.sh
# Everything is checked before anything is changed. A failed restart restores the old code.
# The 2.3.2 profile is NOT uploaded or activated here (do that in ShellSeek).

set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
APP=/opt/scope-enforcer
NEW="$REPO/policy_v2/new_tools"
BASE_COMMIT=3a0517a                      # the code the change was made against
FILES="app/core/ceiling.py app/core/policy.py app/core/policy_file.py
app/services/target_validator.py app/services/reason_builder.py"
CEILING="$APP/app/storage/ceiling.json"
SUFFIX=bak-before-2.3.2

stop() { echo "BERHENTI: $1 Tidak ada yang diubah." >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || stop "jalankan dengan sudo."
for f in $FILES; do
  git -C "$REPO" show "$BASE_COMMIT:$f" | cmp -s - "$APP/$f" || stop "$f di $APP berbeda dari repo."
done
grep -q '"sha256": "26acb01864c4' /var/lib/scope-enforcer/policies/active.json \
  || stop "profil aktif bukan 2.3.1."
cmp -s "$CEILING" "$NEW/live/ceiling.prev-draft.json" || stop "ceiling terpasang berbeda."

restore() {
  for f in $FILES; do cp -p "$APP/$f.$SUFFIX" "$APP/$f"; done
  systemctl restart scope-enforcer
}
healthy() {
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 1
    curl -sf -m 3 http://192.168.140.20:8000/health >/dev/null && return 0
  done
  return 1
}

for f in $FILES; do cp -p "$APP/$f" "$APP/$f.$SUFFIX"; done
for f in $FILES; do cp "$REPO/$f" "$APP/$f"; done      # keeps owner and mode of the target
systemctl restart scope-enforcer
if ! healthy; then
  restore
  echo "GAGAL: service tidak hidup dengan kode baru; kode lama dikembalikan." >&2
  exit 1
fi
echo "Kode baru berjalan."

cp -p "$CEILING" "$CEILING.$SUFFIX"
cp "$NEW/ceiling.draft.json" "$CEILING"
echo "TERPASANG"
