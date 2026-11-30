#!/usr/bin/env bash
# Deploy policy v2 to the running Scope Enforcer. Run on VM 2 as user `enforcer` (uses sudo).
# Mirrors docs/deploy-policy-v2.md steps 1-6 and rolls back by itself when a check fails.
# It never prints .env or any secret. It asks for confirmation before changing /opt and before restart.
set -uo pipefail

DEV="$HOME/scope-enforcer"
OPT=/opt/scope-enforcer
UNIT=scope-enforcer
BK=/opt/scope-enforcer-backup-20261123-021703
FINAL="$DEV/policy_v2/final/scope_rules.v2.final.json"
EXPECT=c2f3eb070d9c81bf2e1f003c9712f036fbd98bda1c944ff924aa9d97866f1ed3
FILES=(app/core/policy.py app/core/policy_v2.py app/core/policy_check.py app/services/parameter_validator.py)
EXPECTED_DIFF='(core/policy\.py|core/policy_v2\.py|core/policy_check\.py|services/parameter_validator\.py)'
DST=""
STAGE=0   # 0 = nothing changed in /opt, 1 = files installed, 2 = service restarted

say() { printf '\n== %s\n' "$*"; }
ask() { local a; read -r -p "$1 [ketik 'ya']: " a </dev/tty; [ "$a" = "ya" ]; }

rollback() {
  say "ROLLBACK (stage $STAGE)"
  if [ "$STAGE" -ge 1 ]; then
    for f in "${FILES[@]}"; do
      if sudo test -f "$BK/$f"; then sudo cp -a "$BK/$f" "$OPT/$f"; else sudo rm -f "$OPT/$f"; fi
    done
    if sudo test -f "$DST.bak-pre-v2"; then sudo cp -a "$DST.bak-pre-v2" "$DST"; fi
  fi
  if [ "$STAGE" -ge 2 ]; then
    sudo systemctl restart "$UNIT"; sleep 3
    echo "unit: $(systemctl is-active "$UNIT")"
    echo "Rollback selesai. Cek /health dan versi 1.0.1 dari VM 1."
  else
    echo "Rollback selesai; service tidak pernah di-restart, jadi masih memakai kebijakan lama."
  fi
}

abort() { echo "ABORT: $*" >&2; [ "$STAGE" -ge 1 ] && rollback; exit 1; }

say "1/7 Pre-flight di pohon dev"
cd "$DEV" || abort "pohon dev tidak ada"
PYTHONDONTWRITEBYTECODE=1 ./venv/bin/python -m pytest -p no:cacheprovider -q 2>&1 | tail -2
PYTHONDONTWRITEBYTECODE=1 ./venv/bin/python -m pytest -p no:cacheprovider -q >/dev/null 2>&1 || abort "pytest gagal"
PYTHONDONTWRITEBYTECODE=1 ./venv/bin/python -m app.core.policy_check "$FINAL" || abort "policy_check berkas final gagal"
[ "$(sha256sum "$FINAL" | cut -d' ' -f1)" = "$EXPECT" ] || abort "hash berkas final tidak sama dengan yang disetujui"
echo "hash berkas final OK"

say "2/7 Tentukan jalur kebijakan di /opt"
RAW=$(sudo sed -n 's/^SCOPE_RULES_PATH=//p' "$OPT/.env" | head -1 | tr -d "\"'")
[ -z "$RAW" ] && RAW=policy_v2/scope_rules.v2.json
case "$RAW" in /*) DST="$RAW" ;; *) DST="$OPT/$RAW" ;; esac
case "$DST" in "$OPT"/*) ;; *) abort "tujuan di luar $OPT: $DST" ;; esac
sudo test -f "$DST" || abort "berkas kebijakan tidak ada: $DST"
echo "Tujuan kebijakan : $DST"
echo "Versi terpasang  : $(sudo grep -o '"policy_version": *"[^"]*"' "$DST" | head -1)"
echo "Versi baru       : 2.0.0"

say "3/7 Cadangan (dipakai ulang bila sudah ada)"
if ! sudo test -d "$BK/app"; then
  sudo mkdir -p "$BK" && sudo cp -a "$OPT/app" "$BK/app" && sudo cp -a "$OPT/.env" "$BK/.env" || abort "membuat cadangan gagal"
fi
sudo test -f "$BK/.env" || abort "cadangan .env tidak ada"
OUT=$(sudo diff -rq "$OPT/app" "$BK/app" -x __pycache__ -x storage 2>&1)
[ -z "$OUT" ] && echo "cadangan identik dengan /opt (di luar storage)" || { echo "$OUT"; abort "cadangan tidak identik dengan /opt"; }

say "4/7 Bandingkan kode dev dengan /opt"
OUT=$(sudo diff -rq "$DEV/app" "$OPT/app" -x __pycache__ -x storage 2>&1)
echo "${OUT:-"(tidak ada perbedaan)"}"
UNEXPECTED=$(printf '%s\n' "$OUT" | grep -v -E "$EXPECTED_DIFF" | sed '/^$/d')
[ -z "$UNEXPECTED" ] || { echo "$UNEXPECTED"; abort "ada perbedaan di luar 4 berkas yang diharapkan"; }
echo "perbedaan hanya pada berkas yang diharapkan (routes.py dan signing.py identik)"

say "5/7 Pasang kode dan kebijakan"
ask "Pasang sekarang? Service belum di-restart" || abort "dibatalkan oleh pengguna"
sudo test ! -e "$DST.bak-pre-v2" || abort "$DST.bak-pre-v2 sudah ada; periksa dulu, jangan menimpa"
put() {
  local o g m
  o=$(sudo stat -c %U "$2" 2>/dev/null || echo root); g=$(sudo stat -c %G "$2" 2>/dev/null || echo scope-enforcer)
  m=$(sudo stat -c %a "$2" 2>/dev/null || echo 640)
  sudo install -o "$o" -g "$g" -m "$m" "$1" "$2"
}
sudo cp -a "$DST" "$DST.bak-pre-v2" || abort "gagal menyimpan kebijakan lama"
STAGE=1
for f in "${FILES[@]}"; do put "$DEV/$f" "$OPT/$f" || abort "gagal memasang $f"; echo "dipasang: $f"; done
put "$FINAL" "$DST" || abort "gagal memasang kebijakan"
GOT=$(sudo sha256sum "$DST" | cut -d' ' -f1)
[ "$GOT" = "$EXPECT" ] && echo "HASH OK: $GOT" || abort "hash terpasang berbeda: $GOT"

say "6/7 Cek offline dengan kode terpasang (sebagai user service, tanpa jaringan)"
EXE=$(systemctl show "$UNIT" -p ExecStart --value | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -1)
PYBIN="$(dirname "${EXE:-$OPT/venv/bin/x}")/python"
sudo test -x "$PYBIN" || PYBIN="$OPT/venv/bin/python"
sudo test -x "$PYBIN" || abort "python milik service tidak ditemukan ($PYBIN)"
(cd "$OPT" && sudo -u scope-enforcer env PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -m app.core.policy_check "$DST") || abort "policy_check pada berkas terpasang gagal"

say "7/7 Restart dan verifikasi"
ask "Restart $UNIT sekarang?" || { echo "Tidak di-restart. Berkas sudah terpasang; service masih memakai kebijakan lama di memori."; echo "Untuk membatalkan pemasangan jalankan skrip ini lagi dan pilih rollback manual (lihat docs)."; exit 0; }
sudo systemctl restart "$UNIT"; STAGE=2
for i in 1 2 3 4 5 6 7 8 9 10; do sleep 2; [ "$(systemctl is-active "$UNIT")" = "active" ] && break; done
[ "$(systemctl is-active "$UNIT")" = "active" ] || abort "unit tidak aktif setelah restart"
sleep 2
CODE=000
for H in 127.0.0.1 192.168.140.20; do
  C=$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$H:8000/health" || true)
  echo "health http://$H:8000/health -> $C"; [ "$C" = "200" ] && CODE=200 && break
done
ERRS=$(sudo journalctl -u "$UNIT" --since "-2min" --no-pager 2>/dev/null | grep -E "Traceback|PolicyError|CRITICAL" | head -5)
[ -z "$ERRS" ] || { echo "$ERRS"; abort "journal memuat error setelah restart"; }
if [ "$CODE" != "200" ]; then
  echo "Unit aktif tetapi /health tidak 200 dari VM 2 (mungkin firewall: port 8000 hanya untuk 192.168.140.1)."
  ask "Anggap GAGAL dan rollback?" && abort "dibatalkan: health tidak terkonfirmasi"
fi

say "SELESAI"
echo "unit: $(systemctl is-active "$UNIT") | policy file: $DST | backup: $BK"
echo "Konfirmasi versi 2.0.0 dan perilaku dari VM 1:  cd ~/shellseek-app && ./vendor/bin/pest --group=vm2"
