#!/usr/bin/env bash
# Read-only evidence collector for policy batch B (run on VM 1 / Parrot, NOT on VM 2).
# Usage:  bash collect_arity_batch_b.sh > arity_batch_b.txt
#
# What it does for each tool: type -P / readlink -f (path), dpkg package, version flag, ONE help flag
# (stdin closed, 5 s timeout, first 60 lines) and the `man` text flags when a man page exists.
# What it NEVER does: pass a target, run a scan or query, use the network on purpose, or write any file.
# Only dash-prefixed help/version flags and subcommand `--help` are used (never a bare word such as `help`,
# which a tool could take as a hostname). If a tool is not installed it is reported as such.

set -u
export LC_ALL=C

TOOLS="dnsrecon dnsenum amass subfinder assetfinder theHarvester crtsh shodan censys masscan naabu netcat mtr amap dmitry dnsmap gobuster netdiscover p0f"
# Subcommand help (generic object/verb construct). Format: "tool sub1 sub2 ..."
SUBS="amass enum intel viz track db
gobuster dns dir vhost fuzz s3
shodan host search count stats scan myip domain
censys search view"

run_help() {  # run_help <timeout-s> <cmd...>   (stdin closed, stderr merged, first 60 lines)
  local t="$1"; shift
  timeout "$t" "$@" </dev/null 2>&1 | head -n 60
}

echo "# Arity evidence, batch B (VM 1, Parrot) — tools: $TOOLS"
echo
echo "Generated: $(date -Is) on $(hostname) by a read-only script (policy_v2/collect_arity_batch_b.sh)."
echo "Method: type -P / readlink -f, version flag, one help flag (stdin closed, 5 s timeout), man text. No target was passed."
echo "Raw help is capped at 60 lines per tool."

for tool in $TOOLS; do
  echo
  echo "=================================================================="
  path="$(type -P "$tool" 2>/dev/null || true)"
  if [ -z "$path" ]; then
    echo "## $tool — NOT INSTALLED"
    continue
  fi
  echo "## $tool — installed"
  echo "path:      $path"
  echo "real path: $(readlink -f "$path")"
  echo "package:   $(dpkg -S "$(readlink -f "$path")" 2>/dev/null | head -n1 | cut -d: -f1)"

  # Tools whose FIRST ARGUMENT is a target (dnsmap): never pass any flag; run with no arguments (prints usage).
  if [ "$tool" = "dnsmap" ]; then
    echo "version:   (not probed: first argument of $tool is a domain)"
    echo "man page:  $(man -w "$tool" >/dev/null 2>&1 && echo yes || echo no)"
    echo "help flag: none (no-argument usage text)"
    echo "--- raw '$tool' with no arguments (first 60 lines) ---"
    run_help 5 "$tool"
    continue
  fi

  for vf in --version -version -V; do
    out="$(run_help 5 "$tool" "$vf" | head -n 3)"
    if [ -n "$out" ]; then echo "version:   $out   (flag: $vf)" | head -n 3; break; fi
  done

  if man -w "$tool" >/dev/null 2>&1; then echo "man page:  yes"; else echo "man page:  no"; fi

  helpflag=""
  for hf in --help -h -help; do
    out="$(run_help 5 "$tool" "$hf")"
    if [ -n "$out" ]; then helpflag="$hf"; break; fi
  done
  echo "help flag: ${helpflag:-none produced output}"
  echo "--- raw '$tool ${helpflag:-?}' (first 60 lines) ---"
  [ -n "$helpflag" ] && run_help 5 "$tool" "$helpflag"

  if man -w "$tool" >/dev/null 2>&1; then
    echo "--- flags found in man text ---"
    MANWIDTH=200 man "$tool" 2>/dev/null | col -bx | grep -oE '(^|[[:space:],])(--?[A-Za-z0-9][A-Za-z0-9_-]*)' \
      | tr -d ' ,' | sort -u | tr '\n' ' ' | fold -w 160
    echo
  fi

  # Subcommand help, only for tools that define subcommands above.
  line="$(printf '%s\n' "$SUBS" | grep -E "^$tool " || true)"
  if [ -n "$line" ]; then
    for sub in ${line#"$tool "}; do
      echo "--- raw '$tool $sub --help' (first 60 lines) ---"
      run_help 5 "$tool" "$sub" --help
    done
  fi
done

echo
echo "# end of batch B evidence"
