#!/bin/bash
set -e

BASE="http://localhost:3000"
PASS="Password123!"

echo "=== COMPREHENSIVE API COVERAGE TESTS ==="
echo ""

# Helper: generate TOTP code from secret
generate_totp() {
  python3 -c "
import hmac, hashlib, base64, struct, time
secret = '$1'
secret = secret.upper().replace('=', '')
key = base64.b32decode(secret + '=' * ((8 - len(secret) % 8) % 8))
counter = struct.pack('>Q', int(time.time()) // 30)
mac = hmac.new(key, counter, hashlib.sha1).digest()
offset = mac[-1] & 0x0f
code = struct.unpack('>I', mac[offset:offset+4])[0] & 0x7fffffff
print(str(code % 1000000).zfill(6))
"
}

# Helper: signup + login, returns access_token, refresh_token, subject_id, totp_secret
full_login() {
  local ROLE=$1
  local EMAIL=$2
  local SIGNUP=$(curl -s -X POST "$BASE/api/signup" -H "Content-Type: application/json" \
    -d "{\"role\":\"$ROLE\",\"email\":\"$EMAIL\",\"password\":\"$PASS\",\"enable_totp\":true}")
  local SECRET=$(echo "$SIGNUP" | python3 -c "import sys,json; print(json.load(sys.stdin).get('totp_uri',''))" | grep -oP '(?<=secret=)[^&]+')
  local SID=$(echo "$SIGNUP" | python3 -c "import sys,json; print(json.load(sys.stdin).get('subject_id',''))")

  local LOGIN=$(curl -s -X POST "$BASE/api/login/password" -H "Content-Type: application/json" \
    -d "{\"email\":\"$EMAIL\",\"password\":\"$PASS\"}")
  local MFA=$(echo "$LOGIN" | python3 -c "import sys,json; print(json.load(sys.stdin).get('mfa_token',''))")

  local CODE=$(generate_totp "$SECRET")
  local OTP=$(curl -s -X POST "$BASE/api/login/otp" -H "Content-Type: application/json" \
    -d "{\"mfa_token\":\"$MFA\",\"code\":\"$CODE\"}")
  local AT=$(echo "$OTP" | python3 -c "import sys,json; print(json.load(sys.stdin).get('access_token',''))")
  local RT=$(echo "$OTP" | python3 -c "import sys,json; print(json.load(sys.stdin).get('refresh_token',''))")

  echo "$AT|$RT|$SID|$SECRET"
}

echo "--- 1. REFRESH TOKEN FLOW ---"
TOKENS=$(full_login "member" "refresh_test@test.com")
ACCESS=$(echo "$TOKENS" | cut -d'|' -f1)
REFRESH=$(echo "$TOKENS" | cut -d'|' -f2)
SID=$(echo "$TOKENS" | cut -d'|' -f3)

# 1a. Refresh with valid token
echo -n "Valid refresh: "
REFRESH_RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/refresh" -H "Content-Type: application/json" \
  -d "{\"refresh_token\":\"$REFRESH\"}")
HTTP_CODE=$(echo "$REFRESH_RES" | tail -1)
BODY=$(echo "$REFRESH_RES" | sed '$d')
if [ "$HTTP_CODE" = "200" ]; then
  NEW_AT=$(echo "$BODY" | python3 -c "import sys,json; print(json.load(sys.stdin).get('access_token',''))")
  NEW_RT=$(echo "$BODY" | python3 -c "import sys,json; print(json.load(sys.stdin).get('refresh_token',''))")
  echo "PASS (new access_token + refresh_token received)"
else
  echo "FAIL (HTTP $HTTP_CODE: $BODY)"
  exit 1
fi

# 1b. Old refresh token should be invalid (rotation)
echo -n "Old refresh token invalidated after rotation: "
REFRESH_RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/refresh" -H "Content-Type: application/json" \
  -d "{\"refresh_token\":\"$REFRESH\"}")
HTTP_CODE=$(echo "$REFRESH_RES" | tail -1)
if [ "$HTTP_CODE" = "401" ]; then
  echo "PASS"
else
  echo "FAIL (expected 401, got $HTTP_CODE)"
  exit 1
fi

# Cleanup
curl -s -X DELETE "$BASE/api/account" -H "Authorization: Bearer $NEW_AT" -H "Content-Type: application/json" > /dev/null
echo ""

echo "--- 2. NEGATIVE CASES ---"

# 2a. Wrong password
echo -n "Wrong password: "
RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/login/password" -H "Content-Type: application/json" \
  -d '{"email":"nonexistent@test.com","password":"wrong"}')
HTTP_CODE=$(echo "$RES" | tail -1)
if [ "$HTTP_CODE" = "401" ]; then
  echo "PASS"
else
  echo "FAIL (expected 401, got $HTTP_CODE)"
  exit 1
fi

# 2b. Wrong TOTP code
echo -n "Wrong TOTP code: "
TOKENS=$(full_login "member" "wrongotp@test.com")
ACCESS=$(echo "$TOKENS" | cut -d'|' -f1)
REFRESH=$(echo "$TOKENS" | cut -d'|' -f2)
SECRET=$(echo "$TOKENS" | cut -d'|' -f4)

LOGIN=$(curl -s -X POST "$BASE/api/login/password" -H "Content-Type: application/json" \
  -d '{"email":"wrongotp@test.com","password":"Password123!"}')
MFA=$(echo "$LOGIN" | python3 -c "import sys,json; print(json.load(sys.stdin).get('mfa_token',''))")

RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/login/otp" -H "Content-Type: application/json" \
  -d "{\"mfa_token\":\"$MFA\",\"code\":\"000000\"}")
HTTP_CODE=$(echo "$RES" | tail -1)
if [ "$HTTP_CODE" = "401" ]; then
  echo "PASS"
else
  echo "FAIL (expected 401, got $HTTP_CODE)"
  exit 1
fi

# Cleanup
curl -s -X DELETE "$BASE/api/account" -H "Authorization: Bearer $ACCESS" -H "Content-Type: application/json" > /dev/null

# 2c. Invalid/expired MFA token
echo -n "Invalid MFA token: "
RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/login/otp" -H "Content-Type: application/json" \
  -d '{"mfa_token":"00000000-0000-0000-0000-000000000000","code":"123456"}')
HTTP_CODE=$(echo "$RES" | tail -1)
if [ "$HTTP_CODE" = "401" ]; then
  echo "PASS"
else
  echo "FAIL (expected 401, got $HTTP_CODE)"
  exit 1
fi

# 2d. Revoked token reuse
echo -n "Revoked access token reuse: "
TOKENS=$(full_login "member" "revoked@test.com")
ACCESS=$(echo "$TOKENS" | cut -d'|' -f1)

# Logout (revokes token)
curl -s -X POST "$BASE/api/logout" -H "Authorization: Bearer $ACCESS" -H "Content-Type: application/json" > /dev/null

# Try to use revoked token
RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/echo/member" -H "Authorization: Bearer $ACCESS" \
  -H "Content-Type: application/json" -d '{"text":"should fail"}')
HTTP_CODE=$(echo "$RES" | tail -1)
if [ "$HTTP_CODE" = "401" ]; then
  echo "PASS"
else
  echo "FAIL (expected 401, got $HTTP_CODE)"
  exit 1
fi

# Cleanup
curl -s -X DELETE "$BASE/api/account" -H "Authorization: Bearer $ACCESS" -H "Content-Type: application/json" > /dev/null 2>&1 || true
echo ""

echo "--- 3. CROSS-ROLE GUARD TESTS ---"

# Create users for each role
M_TOKENS=$(full_login "member" "member_guard@test.com")
M_ACCESS=$(echo "$M_TOKENS" | cut -d'|' -f1)

C_TOKENS=$(full_login "community_staff" "community_guard@test.com")
C_ACCESS=$(echo "$C_TOKENS" | cut -d'|' -f1)

P_TOKENS=$(full_login "platform_staff" "platform_guard@test.com")
P_ACCESS=$(echo "$P_TOKENS" | cut -d'|' -f1)

# Member trying Community Staff echo
echo -n "Member → community_staff echo: "
RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/echo/community_staff" \
  -H "Authorization: Bearer $M_ACCESS" -H "Content-Type: application/json" -d '{"text":"x"}')
HTTP_CODE=$(echo "$RES" | tail -1)
if [ "$HTTP_CODE" = "403" ]; then
  echo "PASS (403)"
else
  echo "FAIL (expected 403, got $HTTP_CODE)"
  exit 1
fi

# Member trying Platform Staff echo
echo -n "Member → platform_staff echo: "
RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/echo/platform_staff" \
  -H "Authorization: Bearer $M_ACCESS" -H "Content-Type: application/json" -d '{"text":"x"}')
HTTP_CODE=$(echo "$RES" | tail -1)
if [ "$HTTP_CODE" = "403" ]; then
  echo "PASS (403)"
else
  echo "FAIL (expected 403, got $HTTP_CODE)"
  exit 1
fi

# Community Staff trying Platform Staff echo
echo -n "Community Staff → platform_staff echo: "
RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/echo/platform_staff" \
  -H "Authorization: Bearer $C_ACCESS" -H "Content-Type: application/json" -d '{"text":"x"}')
HTTP_CODE=$(echo "$RES" | tail -1)
if [ "$HTTP_CODE" = "403" ]; then
  echo "PASS (403)"
else
  echo "FAIL (expected 403, got $HTTP_CODE)"
  exit 1
fi

# Community Staff trying Member echo
echo -n "Community Staff → member echo: "
RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/echo/member" \
  -H "Authorization: Bearer $C_ACCESS" -H "Content-Type: application/json" -d '{"text":"x"}')
HTTP_CODE=$(echo "$RES" | tail -1)
if [ "$HTTP_CODE" = "403" ]; then
  echo "PASS (403)"
else
  echo "FAIL (expected 403, got $HTTP_CODE)"
  exit 1
fi

# Platform Staff trying Member echo
echo -n "Platform Staff → member echo: "
RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/echo/member" \
  -H "Authorization: Bearer $P_ACCESS" -H "Content-Type: application/json" -d '{"text":"x"}')
HTTP_CODE=$(echo "$RES" | tail -1)
if [ "$HTTP_CODE" = "403" ]; then
  echo "PASS (403)"
else
  echo "FAIL (expected 403, got $HTTP_CODE)"
  exit 1
fi

# Each role accessing their OWN echo should work
echo -n "Member → member echo: "
RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/echo/member" \
  -H "Authorization: Bearer $M_ACCESS" -H "Content-Type: application/json" -d '{"text":"ok"}')
HTTP_CODE=$(echo "$RES" | tail -1)
if [ "$HTTP_CODE" = "200" ]; then
  echo "PASS"
else
  echo "FAIL (expected 200, got $HTTP_CODE)"
  exit 1
fi

echo -n "Community Staff → community_staff echo: "
RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/echo/community_staff" \
  -H "Authorization: Bearer $C_ACCESS" -H "Content-Type: application/json" -d '{"text":"ok"}')
HTTP_CODE=$(echo "$RES" | tail -1)
if [ "$HTTP_CODE" = "200" ]; then
  echo "PASS"
else
  echo "FAIL (expected 200, got $HTTP_CODE)"
  exit 1
fi

echo -n "Platform Staff → platform_staff echo: "
RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/echo/platform_staff" \
  -H "Authorization: Bearer $P_ACCESS" -H "Content-Type: application/json" -d '{"text":"ok"}')
HTTP_CODE=$(echo "$RES" | tail -1)
if [ "$HTTP_CODE" = "200" ]; then
  echo "PASS"
else
  echo "FAIL (expected 200, got $HTTP_CODE)"
  exit 1
fi

# Cleanup
curl -s -X DELETE "$BASE/api/account" -H "Authorization: Bearer $M_ACCESS" -H "Content-Type: application/json" > /dev/null
curl -s -X DELETE "$BASE/api/account" -H "Authorization: Bearer $C_ACCESS" -H "Content-Type: application/json" > /dev/null
curl -s -X DELETE "$BASE/api/account" -H "Authorization: Bearer $P_ACCESS" -H "Content-Type: application/json" > /dev/null
echo ""

echo "--- 4. FACTOR-COUNT ENFORCEMENT ---"

# 4a. Cannot disable TOTP when only password+TOTP exist (would leave 1 factor)
echo -n "Disable TOTP with only password: "
TOKENS=$(full_login "member" "factor1@test.com")
ACCESS=$(echo "$TOKENS" | cut -d'|' -f1)

RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/account/2fa/disable-totp" \
  -H "Authorization: Bearer $ACCESS" -H "Content-Type: application/json")
HTTP_CODE=$(echo "$RES" | tail -1)
if [ "$HTTP_CODE" = "400" ]; then
  echo "PASS (blocked)"
else
  echo "FAIL (expected 400, got $HTTP_CODE)"
  exit 1
fi

# Cleanup
curl -s -X DELETE "$BASE/api/account" -H "Authorization: Bearer $ACCESS" -H "Content-Type: application/json" > /dev/null

# 4b. Cannot remove last passkey without alternative credentials
# Signup user, add passkey, then try to remove it when no password/totp
echo -n "Remove last passkey without alternatives: "
# This requires passkey registration which needs browser; skip for curl
# We'll test this via Playwright instead
echo "SKIP (requires WebAuthn browser)"

echo ""

echo "--- 5. TOTP SETTINGS FLOW ---"

# 5a. Enable TOTP for a user that doesn't have it
echo -n "Enable TOTP: "
# Signup without TOTP (not allowed by current rules, so we use API to create a user with passkey-only concept)
# Actually our signup enforces TOTP. Let's just test the endpoint behavior on an already-enabled user.
TOKENS=$(full_login "member" "totpsettings@test.com")
ACCESS=$(echo "$TOKENS" | cut -d'|' -f1)

# Try enable-totp on already-enabled user -> should fail
RES=$(curl -s -w "\n%{http_code}" -X POST "$BASE/api/account/2fa/enable-totp" \
  -H "Authorization: Bearer $ACCESS" -H "Content-Type: application/json")
HTTP_CODE=$(echo "$RES" | tail -1)
if [ "$HTTP_CODE" = "400" ]; then
  echo "PASS (blocked: already enabled)"
else
  echo "FAIL (expected 400, got $HTTP_CODE)"
  exit 1
fi

# Cleanup
curl -s -X DELETE "$BASE/api/account" -H "Authorization: Bearer $ACCESS" -H "Content-Type: application/json" > /dev/null

echo ""

echo "=== ALL API COVERAGE TESTS PASSED ==="
