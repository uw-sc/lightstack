#!/bin/bash
# Glance image activation test
# Tests deactivating and reactivating images

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m' # No Color

# Base URLs
AUTH_URL="${OS_AUTH_URL:-http://localhost:35357/v3}"
GLANCE_URL="${OS_IMAGE_URL:-http://localhost:9292}"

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

# status METHOD PATH [CURL-ARGS...] : the HTTP status of an authenticated Glance call.
status() {
  local method=$1 path=$2; shift 2
  curl -s -o /dev/null -w '%{http_code}' -X "$method" -H "X-Auth-Token: $TOKEN" "$@" "$GLANCE_URL/v2$path"
}

# image_status : the test image's status.
image_status() {
  curl -s -H "X-Auth-Token: $TOKEN" "$GLANCE_URL/v2/images/$IMAGE_ID" | jq -r '.status'
}

echo "=== Glance Image Activation Test ==="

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

# Create test image
echo "Creating test image..."
IMAGE_ID=$(curl -s -X POST "$GLANCE_URL/v2/images" \
  -H "X-Auth-Token: $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "test-image-activation",
    "container_format": "bare",
    "disk_format": "qcow2"
  }' | jq -r '.id')

if [ "$IMAGE_ID" = "null" ] || [ -z "$IMAGE_ID" ]; then
  echo -e "${RED}FAIL${NC}: Image creation failed"
  exit 1
fi
echo -e "${GREEN}OK${NC}: Image created: $IMAGE_ID"

# Glance deactivates an active image only (domain/__init__.py): upload its data first.
CODE=$(status PUT "/images/$IMAGE_ID/file" -H "Content-Type: application/octet-stream" \
  --data-binary "lightstack activation test")
check "Upload image data (HTTP $CODE)" test "$CODE" = 204
STATUS=$(image_status)
check "Active after the upload (got $STATUS)" test "$STATUS" = active

# Test 1: Deactivate image
echo "Test 1: Deactivate image"
CODE=$(status POST "/images/$IMAGE_ID/actions/deactivate")
check "Deactivate image (HTTP $CODE)" test "$CODE" = 204
STATUS=$(image_status)
check "Image status is deactivated (got $STATUS)" test "$STATUS" = deactivated

# Test 2: Reactivate image
echo "Test 2: Reactivate image"
CODE=$(status POST "/images/$IMAGE_ID/actions/reactivate")
check "Reactivate image (HTTP $CODE)" test "$CODE" = 204
STATUS=$(image_status)
check "Image status is active again (got $STATUS)" test "$STATUS" = active

# Cleanup
echo "Cleaning up..."
status DELETE "/images/$IMAGE_ID" > /dev/null
echo -e "${GREEN}OK${NC}: Cleanup complete"

echo "=== Test Summary ==="
if [ "$FAILURES" -gt 0 ]; then
  echo -e "${RED}$FAILURES Glance image activation check(s) failed${NC}"
  exit 1
fi
echo "All Glance image activation tests passed"
