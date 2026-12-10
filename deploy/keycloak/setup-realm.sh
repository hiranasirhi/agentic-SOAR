#!/bin/bash
# Creates the "protego" realm in the bundled Keycloak (docker compose --profile sso).
#
#   docker cp deploy/keycloak/setup-realm.sh protego-keycloak:/tmp/
#   docker exec -e PROTEGO_URL=https://localhost protego-keycloak bash /tmp/setup-realm.sh
#
# Creates: confidential client "protego-dashboard" (Authorization Code + PKCE S256
# only; no implicit or password grants), a "groups" claim in the ID token, and
# the groups protego-admins / protego-analysts / protego-viewers. Users are added
# in the Keycloak admin console (http://localhost:8180) and put in one group.
#
# Optional lab users: set DEMO_ANALYST_PASSWORD (and/or DEMO_ADMIN_PASSWORD)
# to also create demo-analyst / demo-admin. Never use those in production.
#
# The last line printed is the client secret: put it in .env as OIDC_CLIENT_SECRET.
# Re-running deletes and recreates the realm (and its users).
set -euo pipefail
: "${PROTEGO_URL:?set PROTEGO_URL to the address users open, e.g. https://localhost}"
REALM=${REALM:-protego}
K=/opt/keycloak/bin/kcadm.sh
$K config credentials --server http://localhost:8080 --realm master \
  --user "$KC_BOOTSTRAP_ADMIN_USERNAME" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD" >/dev/null
if $K get "realms/$REALM" >/dev/null 2>&1; then $K delete "realms/$REALM"; fi
$K create realms -s realm="$REALM" -s enabled=true -s sslRequired=external \
  -s bruteForceProtected=true -s accessTokenLifespan=300 >/dev/null
CID=$($K create clients -r "$REALM" -i -s clientId=protego-dashboard -s enabled=true -s publicClient=false \
  -s standardFlowEnabled=true -s directAccessGrantsEnabled=false -s implicitFlowEnabled=false \
  -s serviceAccountsEnabled=false \
  -s "redirectUris=[\"$PROTEGO_URL/api/auth/oidc/callback\"]" -s "webOrigins=[\"$PROTEGO_URL\"]" \
  -s "attributes={\"pkce.code.challenge.method\":\"S256\",\"post.logout.redirect.uris\":\"$PROTEGO_URL/*\"}")
$K create "clients/$CID/protocol-mappers/models" -r "$REALM" -s name=groups -s protocol=openid-connect \
  -s protocolMapper=oidc-group-membership-mapper \
  -s 'config={"full.path":"false","id.token.claim":"true","access.token.claim":"true","userinfo.token.claim":"true","claim.name":"groups"}' >/dev/null
for g in protego-admins protego-analysts protego-viewers; do $K create groups -r "$REALM" -s name=$g >/dev/null; done

demo() {  # user password group
  $K create users -r "$REALM" -s username="$1" -s enabled=true -s email="$1@example.invalid" -s emailVerified=true \
    -s firstName=Demo -s lastName="$1" >/dev/null
  $K set-password -r "$REALM" --username "$1" --new-password "$2" >/dev/null
  local uid gid
  uid=$($K get users -r "$REALM" -q exact=true -q username="$1" --fields id --format csv --noquotes | head -1)
  gid=$($K get groups -r "$REALM" -q search="$3" --fields id --format csv --noquotes | head -1)
  $K update "users/$uid/groups/$gid" -r "$REALM" -n >/dev/null
}
[ -n "${DEMO_ANALYST_PASSWORD:-}" ] && demo demo-analyst "$DEMO_ANALYST_PASSWORD" protego-analysts
[ -n "${DEMO_ADMIN_PASSWORD:-}" ] && demo demo-admin "$DEMO_ADMIN_PASSWORD" protego-admins
echo "realm $REALM ready; client secret follows" >&2
$K get "clients/$CID/client-secret" -r "$REALM" --fields value --format csv --noquotes
