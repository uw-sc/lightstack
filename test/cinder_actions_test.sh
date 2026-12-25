#!/bin/bash
# Cinder volume actions test - extend and retype
# Tests volume resize and type change operations

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m' # No Color

# Base URLs
AUTH_URL="${OS_AUTH_URL:-http://localhost:35357/v3}"
CINDER_URL="${OS_VOLUME_URL:-http://localhost:8776}"
PROJECT_ID="00000000-0000-0000-0000-000000000002"

FAILURES=0

# check NAME CONDITION... : PASS or FAIL for a condition, counting the failures.
check() {
  local name=$1; shift
  if "$@"; then
    echo -e "${GREEN}PASS${NC}: $name"
  else
    echo -e "${RED}FAIL${NC}: $name"
    FAILURES=$((FAILURES + 1))
  fi
}

# volume_action BODY : the HTTP status of an action on the test volume.
volume_action() {
  curl -s -o /dev/null -w '%{http_code}' -X POST "$CINDER_URL/v3/$PROJECT_ID/volumes/$VOLUME_ID/action" \
    -H "X-Auth-Token: $TOKEN" -H "Content-Type: application/json" -d "$1"
}

echo "=== Cinder Volume Actions Test ==="

# Get auth token
echo "Authenticating..."
TOKEN=$(curl -s -i -X POST "$AUTH_URL/auth/tokens" \
  -H "Content-Type: application/json" \
  -d '{
    "auth": {
      "identity": {
        "methods": ["password"],
        "password": {
          "user": {
            "name": "admin",
            "domain": {"name": "Default"},
            "password": "secret"
          }
        }
      },
      "scope": {
        "project": {
          "name": "default",
          "domain": {"name": "Default"}
        }
      }
    }
  }' | grep -i '^x-subject-token' | cut -d' ' -f2 | tr -d '\r\n')

if [ -z "$TOKEN" ]; then
  echo -e "${RED}FAIL${NC}: Authentication failed"
  exit 1
fi
echo -e "${GREEN}OK${NC}: Authenticated"

# Test 1: Extend volume
echo "Test 1: Extend volume"
VOLUME_ID=$(curl -s -X POST "$CINDER_URL/v3/$PROJECT_ID/volumes" \
  -H "X-Auth-Token: $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"volume":{"size":1,"name":"test-volume-extend"}}' \
  | jq -r '.volume.id')

if [ "$VOLUME_ID" = "null" ] || [ -z "$VOLUME_ID" ]; then
  echo -e "${RED}FAIL${NC}: Volume creation failed"
  exit 1
fi

CODE=$(volume_action '{"os-extend":{"new_size":5}}')
check "Extend volume (HTTP $CODE)" test "$CODE" = 202

# Verify new size
VOLUME_SIZE=$(curl -s -X GET "$CINDER_URL/v3/$PROJECT_ID/volumes/$VOLUME_ID" \
  -H "X-Auth-Token: $TOKEN" | jq -r '.volume.size')
check "Volume size updated to 5GB (got $VOLUME_SIZE)" test "$VOLUME_SIZE" = 5

# Test 2: Retype volume, to the seeded ceph-rbd type
echo "Test 2: Retype volume"
CODE=$(volume_action '{"os-retype":{"new_type":"ceph-rbd","migration_policy":"on-demand"}}')
check "Retype volume (HTTP $CODE)" test "$CODE" = 202

# Cleanup
echo "Cleaning up..."
curl -s -X DELETE "$CINDER_URL/v3/$PROJECT_ID/volumes/$VOLUME_ID" \
  -H "X-Auth-Token: $TOKEN" > /dev/null
echo -e "${GREEN}OK${NC}: Cleanup complete"

echo "=== Test Summary ==="
if [ "$FAILURES" -gt 0 ]; then
  echo -e "${RED}$FAILURES Cinder volume action check(s) failed${NC}"
  exit 1
fi
echo "All Cinder volume action tests passed"
