#!/usr/bin/env bash
# Dry run of the 4 domain tools on lab.shellseek.test (run on VM 1: the admin API only accepts it).
# Usage:  bash dry_run_lab.sh
# Asks for ADMIN_API_SECRET (hidden, never stored or put on the command line). Nothing is executed.

set -u
URL=http://192.168.140.20:8000/admin/v1/evaluate
TARGET=lab.shellseek.test

read -r -s -p "ADMIN_API_SECRET: " SECRET; echo

run() {  # run <tool> <action> <parameters as JSON>
  local body
  body=$(printf '{"profile_id":"standard-2","version":"2.3.1","command":{"request_id":"DRY-%s","tool":"%s","action":"%s","target":"%s","parameters":%s,"requested_by":"dry-run"}}' \
    "$1" "$1" "$2" "$TARGET" "$3")
  printf '%-13s ' "$1"
  printf 'header = "Authorization: Bearer %s"\n' "$SECRET" \
    | curl -sS -m 10 -K - -H 'Content-Type: application/json' -d "$body" "$URL" \
    | python3 -c '
import json, sys
def find(node):
    if isinstance(node, dict):
        if "decision" in node:
            return node
        return next((r for r in map(find, node.values()) if r), None)
    return None
try:
    data = json.load(sys.stdin)
except ValueError:
    sys.exit("tidak ada jawaban dari server")
hit = find(data)
print(hit["decision"], hit.get("policy_version", "")) if hit else print(data)'
}

run theharvester osint_harvest  '["-b","crtsh","-d"]'
run dnsrecon     dns_enum       '["-d"]'
run subfinder    subdomain_enum '["-d"]'
run amass        subdomain_enum '["enum","-passive","-d"]'
