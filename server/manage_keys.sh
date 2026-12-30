#!/usr/bin/env bash
# CLI helper for managing SnapKM license keys, forced updates, binary hashes & tamper bans
# Usage:
#   export SERVER_URL="https://snapkm-license-server.snapkm.workers.dev"
#   export ADMIN_SECRET="your-admin-secret"
#   ./manage_keys.sh create 5 30 "VIP batch"
#   ./manage_keys.sh list
#   ./manage_keys.sh revoke TOOPA-XXXX-XXXX-XXXX
#   ./manage_keys.sh unbind TOOPA-XXXX-XXXX-XXXX
#   ./manage_keys.sh config
#   ./manage_keys.sh force-update 2 "1.1.0"
#   ./manage_keys.sh set-hashes "<arm64_sha256>" "<arm64e_sha256>"
#   ./manage_keys.sh bans
#   ./manage_keys.sh unban "<device_id>"

set -euo pipefail

: "${SERVER_URL:?Set SERVER_URL first}"
: "${ADMIN_SECRET:?Set ADMIN_SECRET first}"

cmd="${1:-help}"
case "$cmd" in
  create)
    count="${2:-1}"
    days="${3:-30}"
    note="${4:-}"
    curl -sS -X POST "$SERVER_URL/admin/create" \
      -H "Content-Type: application/json" \
      -H "X-Admin-Secret: $ADMIN_SECRET" \
      -d "{\"count\":$count,\"duration_days\":$days,\"note\":\"$note\"}" | python3 -m json.tool
    ;;
  list)
    curl -sS "$SERVER_URL/admin/list" \
      -H "X-Admin-Secret: $ADMIN_SECRET" | python3 -m json.tool
    ;;
  revoke)
    key="${2:?Usage: $0 revoke KEY}"
    curl -sS -X POST "$SERVER_URL/admin/revoke" \
      -H "Content-Type: application/json" \
      -H "X-Admin-Secret: $ADMIN_SECRET" \
      -d "{\"key\":\"$key\",\"revoked\":true}" | python3 -m json.tool
    ;;
  unbind)
    key="${2:?Usage: $0 unbind KEY}"
    curl -sS -X POST "$SERVER_URL/admin/reset-device" \
      -H "Content-Type: application/json" \
      -H "X-Admin-Secret: $ADMIN_SECRET" \
      -d "{\"key\":\"$key\"}" | python3 -m json.tool
    ;;
  config)
    curl -sS "$SERVER_URL/admin/config" \
      -H "X-Admin-Secret: $ADMIN_SECRET" | python3 -m json.tool
    ;;
  force-update)
    min_build="${2:?Usage: $0 force-update MIN_BUILD [LATEST_VERSION]}"
    ver="${3:-}"
    if [ -n "$ver" ]; then
      body="{\"min_build\":$min_build,\"latest_version\":\"$ver\"}"
    else
      body="{\"min_build\":$min_build}"
    fi
    curl -sS -X POST "$SERVER_URL/admin/config" \
      -H "Content-Type: application/json" \
      -H "X-Admin-Secret: $ADMIN_SECRET" \
      -d "$body" | python3 -m json.tool
    ;;
  set-hashes)
    h64="${2:?Usage: $0 set-hashes ARM64_SHA256 ARM64E_SHA256}"
    h64e="${3:?Usage: $0 set-hashes ARM64_SHA256 ARM64E_SHA256}"
    curl -sS -X POST "$SERVER_URL/admin/config" \
      -H "Content-Type: application/json" \
      -H "X-Admin-Secret: $ADMIN_SECRET" \
      -d "{\"allowed_hash_arm64\":\"$h64\",\"allowed_hash_arm64e\":\"$h64e\"}" | python3 -m json.tool
    ;;
  bans)
    curl -sS "$SERVER_URL/admin/bans" \
      -H "X-Admin-Secret: $ADMIN_SECRET" | python3 -m json.tool
    ;;
  unban)
    dev="${2:?Usage: $0 unban DEVICE_ID}"
    curl -sS -X POST "$SERVER_URL/admin/unban" \
      -H "Content-Type: application/json" \
      -H "X-Admin-Secret: $ADMIN_SECRET" \
      -d "{\"device_id\":\"$dev\"}" | python3 -m json.tool
    ;;
  *)
    echo "Usage: $0 {create|list|revoke|unbind|config|force-update|set-hashes|bans|unban}"
    exit 1
    ;;
esac
