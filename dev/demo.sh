#!/usr/bin/env bash
# Walk through the main flows against a running API. Requires curl and jq.
#   just up && just demo
set -euo pipefail

API=${API:-http://localhost:8080}
DIR=$(cd "$(dirname "$0")" && pwd)
ALICE=$(cat "$DIR/tokens/alice.jwt")  # platform, notes:share
BOB=$(cat "$DIR/tokens/bob.jwt")      # platform, ops
DAVE=$(cat "$DIR/tokens/dave.jwt")    # research

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
call() { # call TOKEN METHOD PATH [extra curl args...]
  local token=$1 method=$2 path=$3; shift 3
  curl -sS -X "$method" "$API$path" -H "Authorization: Bearer $token" \
    -H 'Content-Type: application/json' -w '\nHTTP %{http_code}\n' "$@"
}

step "alice creates a platform team note"
NOTE=$(curl -sS -X POST "$API/v1/notes" -H "Authorization: Bearer $ALICE" \
  -H 'Content-Type: application/json' \
  -d '{"title":"Postgres failover runbook","body":"1. Promote the replica\n2. Repoint the service","tags":["db","runbook"],"team":"platform"}')
echo "$NOTE" | jq .
ID=$(echo "$NOTE" | jq -r .id)

step "dave (research) cannot see it: 404, not 403"
call "$DAVE" GET "/v1/notes/$ID"

step "bob (platform) edits it with If-Match: \"1\""
call "$BOB" PATCH "/v1/notes/$ID" -H 'If-Match: "1"' -d '{"body":"1. Freeze writes\n2. Promote the replica"}' | head -c 400; echo

step "alice edits with a stale ETag: 412 with the current version"
call "$ALICE" PATCH "/v1/notes/$ID" -H 'If-Match: "1"' -d '{"title":"stale write"}'

step "bob tries to share it org-wide without notes:share: 403"
call "$BOB" PUT "/v1/notes/$ID/sharing" -H 'If-Match: "2"' -d '{"org_wide":true}'

step "alice (notes:share) shares it read-only with research"
call "$ALICE" PUT "/v1/notes/$ID/sharing" -H 'If-Match: "2"' -d '{"org_wide":false,"teams":["research"]}' | head -c 400; echo

step "dave can now read it, but not edit it"
call "$DAVE" GET "/v1/notes/$ID" | head -c 300; echo
call "$DAVE" PATCH "/v1/notes/$ID" -H 'If-Match: "3"' -d '{"title":"mine"}'

step "dave searches for 'replica'"
call "$DAVE" GET "/v1/notes?q=replica&limit=5"

step "bob (editor) reads the history: who changed what"
call "$BOB" GET "/v1/notes/$ID/revisions"

step "dave (read-only) cannot see history: 403"
call "$DAVE" GET "/v1/notes/$ID/revisions"
