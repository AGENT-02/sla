#!/usr/bin/env bash
# Simple CLI helper for managing SnapKM license keys
# Usage:
#   export SERVER_URL="https://snapkm-license-server.YOUR_SUBDOMAIN.workers.dev"
#   export ADMIN_SECRET="your-admin-secret"
#   ./manage_keys.sh create 5 30 "VIP batch"   # 5 keys, 30 days each (0 = lifetime)
#   ./manage_keys.sh list
#   ./manage_keys.sh revoke TOOPA-XXXX-XXXX-XXXX
#   ./manage_keys.sh unbind TOOPA-XXXX-XXXX-XXXX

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
  *)
    echo "Usage: $0 {create [count] [days] [note] | list | revoke KEY | unbind KEY}"
    exit 1
    ;;
esac
