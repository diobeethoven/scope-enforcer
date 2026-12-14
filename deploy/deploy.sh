#!/usr/bin/env bash
# Pasang app/ dari HEAD repo ini ke /opt/scope-enforcer (VM 2).
#   sudo bash deploy/deploy.sh --check    periksa saja, tidak mengubah apa pun
#   sudo bash deploy/deploy.sh            pasang, restart, kembalikan kode lama bila gagal
# Tidak mengubah .env, ceiling, atau profil aktif; fitur opsional tetap mati.

set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
APP=/opt/scope-enforcer
DATA=/var/lib/scope-enforcer
HEALTH=http://192.168.140.20:8000/health
KNOWN_BASES="a0e4f3b 3a0517a"          # versi yang boleh ditimpa

stop() { echo "BERHENTI: $1 Tidak ada yang diubah." >&2; exit 1; }
CHECK=0; [ "${1:-}" = "--check" ] && CHECK=1
[ "$(id -u)" -eq 0 ] || stop "jalankan dengan sudo."

work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
changed=()
while read -r f; do
  git -C "$REPO" show "HEAD:$f" > "$work/new"
  [ -f "$APP/$f" ] && cmp -s "$work/new" "$APP/$f" && continue
  if [ -f "$APP/$f" ]; then
    ok=0
    for base in $KNOWN_BASES; do
      git -C "$REPO" show "$base:$f" 2>/dev/null | cmp -s - "$APP/$f" && ok=1
    done
    [ "$ok" -eq 1 ] || stop "$f di $APP tidak sama dengan versi repo yang dikenal."
  fi
  changed+=("$f")
done < <(git -C "$REPO" ls-tree -r --name-only HEAD -- app | grep '\.py$')

# Coba kode baru terhadap profil aktif, di salinan sementara.
cp -a "$APP/app" "$work/app"
for f in "${changed[@]}"; do mkdir -p "$work/$(dirname "$f")"; git -C "$REPO" show "HEAD:$f" > "$work/$f"; done
(cd "$work" && env -i PYTHONDONTWRITEBYTECODE=1 "$APP/venv/bin/python" - "$DATA" "$APP/app/storage/ceiling.json" <<'PY'
import sys
from app.core.policy_store import PolicyStore
import app.services.session_guard, app.core.log_chain  # noqa
store = PolicyStore(sys.argv[1], sys.argv[2])
pointer = store.read_pointer()
if pointer is None:
    raise SystemExit("penunjuk aktif tidak ada")
loaded = store.load_verified(pointer["profile_id"], pointer["version"])
if loaded.sha256 != pointer["sha256"]:
    raise SystemExit("hash profil aktif tidak cocok")
print(f"Profil aktif: {loaded.profile_id} {loaded.version} (sha256 {loaded.sha256[:12]})")
PY
) || stop "kode baru tidak dapat memuat profil aktif."

echo "Berkas yang akan diganti: ${#changed[@]}"
printf '  %s\n' "${changed[@]}"
[ "${#changed[@]}" -gt 0 ] || { echo "Sudah terbaru."; exit 0; }
[ "$CHECK" -eq 0 ] || { echo "Mode --check: tidak ada yang diubah."; exit 0; }

stamp="$(date +%Y%m%d-%H%M%S)"
backup="$APP/app.bak-$stamp"
cp -a "$APP/app" "$backup"
owner="$(stat -c %U "$APP/app/main.py")"; group="$(stat -c %G "$APP/app/main.py")"
mode="$(stat -c %a "$APP/app/main.py")"

restore() {
  mv "$APP/app" "$APP/app.gagal-$stamp"
  cp -a "$backup" "$APP/app"
  systemctl restart scope-enforcer
  echo "GAGAL: kode lama dikembalikan." >&2
}
trap 'restore; rm -rf "$work"; exit 1' ERR

for f in "${changed[@]}"; do install -o "$owner" -g "$group" -m "$mode" "$work/$f" "$APP/$f"; done
systemctl restart scope-enforcer
alive=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  sleep 1
  curl -sf -m 3 "$HEALTH" >/dev/null && { alive=1; break; }
done
[ "$alive" -eq 1 ]
echo "TERPASANG. Cadangan kode lama: $backup"
