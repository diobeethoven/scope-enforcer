#!/usr/bin/env bash
# Help-text collector for the 8 tools of intruc.md (run on VM 1 as a normal user, NOT on VM 2).
# Usage:  bash collect_help.sh > help_new_tools.txt
#
# For each tool: path, apt package and version (from dpkg), and its help text (stdin closed,
# 20 s timeout, first 400 lines). No target is ever passed. Tools get a temporary HOME, removed
# at the end, so their first-run config files do not land in yours.

set -u
export LC_ALL=C

if [ "$(id -u)" -eq 0 ]; then
  echo "Jalankan sebagai user biasa, bukan root." >&2
  exit 1
fi

TMP_HOME="$(mktemp -d)" || exit 1
trap 'rm -rf "$TMP_HOME"' EXIT

show() {  # show <path> <args...>
  local bin="$1"; shift
  echo "--- ${bin##*/} $* ---"
  (cd "$TMP_HOME" && HOME="$TMP_HOME" XDG_CONFIG_HOME="$TMP_HOME" timeout 20 "$bin" "$@" </dev/null 2>&1) \
    | sed 's/\x1b\[[0-9;]*m//g' | head -n 400
  echo "--- exit: ${PIPESTATUS[0]} ---"
}

echo "# Help evidence for the new tools, generated $(date -Is)"

for tool in whatweb wafw00f theharvester dnsrecon amass subfinder nikto gobuster; do
  echo
  echo "=================================================================="
  path="$(type -P "$tool" || true)"
  [ -z "$path" ] && [ "$tool" = theharvester ] && path="$(type -P theHarvester || true)"
  if [ -z "$path" ]; then
    echo "## $tool — NOT INSTALLED"
    continue
  fi
  real="$(readlink -f "$path")"
  package="$(dpkg -S "$real" 2>/dev/null || dpkg -S "$path" 2>/dev/null)"
  package="${package%%:*}"
  echo "## $tool — installed"
  echo "path:      $path"
  echo "real path: $real"
  echo "package:   ${package:-unknown}"
  [ -n "$package" ] && echo "version:   $(dpkg-query -W -f='${Version}' "$package" 2>/dev/null)"

  case "$tool" in
    # nikto: "-h" means HOST, so only -Help / -H are used.
    nikto)     show "$path" -Help; show "$path" -H ;;
    whatweb)   show "$path" --help ;;
    amass)     show "$path" -h; show "$path" enum -h ;;
    subfinder) show "$path" -h ;;
    gobuster)  show "$path" --help; show "$path" dir --help ;;
    *)         show "$path" -h ;;
  esac
done

echo
echo "=================================================================="
echo "## gobuster wordlist"
ls -lL /usr/share/wordlists/dirb/common.txt 2>&1
echo
echo "# end"
