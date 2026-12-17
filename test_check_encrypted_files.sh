#!/usr/bin/env bash
set -euo pipefail

script="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/check-encrypted-files"
tmp_root="$(mktemp -d)"
trap 'rm -rf "$tmp_root"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE

run_guard() {
  local status=0
  output="$(bash "$script" 2>&1)" || status=$?
  if ((status != $1)) || [[ "$output" == *SENSITIVE* ]]; then
    printf 'not ok - %s (status %s or unsafe diagnostic)\n' "$2" "$status" >&2
    exit 1
  fi
  printf 'ok - %s\n' "$2"
}

expect() {
  if [[ "$output" != *"$1"* ]]; then
    printf 'not ok - missing diagnostic: %s\n' "$1" >&2
    exit 1
  fi
}

cd "$tmp_root"
run_guard 2 "outside a Git repository"
expect "not a git repository"
git init -q
mkdir project
cd project
git init -q
mkdir -p config
printf '%s\n' '*.secret filter=git-crypt' 'wrapped.ejson filter=git-crypt' '*.team filter=git-crypt-team' >.gitattributes
printf '\0GITCRYPT\0encrypted-payload' >token.secret
cp token.secret wrapped.ejson
valid='{"_public_key":"public","service":{"token":"EJ[1:encrypted]"},"list":["EJ[2:encrypted]",false,null,3]}'
printf '%s' "$valid" >config/production.ejson
python3 -I - <<'PY' >v2.ejson
import base64
import hashlib
import json

encapsulation = bytes(1665)
sid = hashlib.sha384(encapsulation).hexdigest()[:32]
print(json.dumps({
    "_public_key": "v2:public",
    f"_ejson_v2_session_{sid}": base64.b64encode(encapsulation).decode(),
    "token": f"EJ[2:{sid}:0:encrypted]",
}))
PY
git add -A
printf 'SENSITIVE' >untracked.ejson
printf 'SENSITIVE' >token.secret
rm wrapped.ejson
cd config
run_guard 0 "check staged files from a subdirectory even after unlocking or removing working copies"
expect "Encrypted file guard passed."
cd ..
rm untracked.ejson
git checkout-index -f token.secret wrapped.ejson
missing="$(printf 'absent' | git hash-object --stdin)"
git update-index --cacheinfo "100644,$missing,.gitattributes"
run_guard 2 "fail closed when Git silently ignores missing attribute blobs"
expect "could not read indexed blob"
git add .gitattributes

printf 'SENSITIVE' >"a leak.secret"
printf 'SENSITIVE' >$'odd\tname\n##[warning].team'
printf '{"_public_key":"public","password":"SENSITIVE"}' >plaintext.ejson
printf '{"_public_key":"v2:public","_ejson_v2_session_00000000000000000000000000000000":"SENSITIVE","token":"EJ[2:encrypted]"}' >invalid-session.ejson
printf '{"_public_key":"public","token":"EJ[1:SENSITIVE","other":"EJ[1:encrypted]SENSITIVE"}' >marker.ejson
printf '{"_public_key":"public","_private_key":"SENSITIVE","token":"EJ[1:encrypted]"}' >private.ejson
printf '{"_public_key":"public","items":[{"_private_key":null,"_public_key":"SENSITIVE","a.b":"SENSITIVE"}]}' >nested.ejson
printf '{"password":"EJ[1:encrypted]"}' >missing.ejson
printf '{"_public_key":"public","list":[]}' >empty-values.ejson
printf '["EJ[1:encrypted]"]' >array.ejson
printf 'SENSITIVE\0binary' >binary.ejson
: >empty.ejson
printf ' \n\t' >whitespace.ejson
printf '%s\n%s' "$valid" "$valid" >multiple.ejson
printf '{"_public_key":"public","a":{"k":"SENSITIVE","k":"EJ[1:encrypted]"}}' >duplicate.ejson
printf '{"_public_key":"public","token":"EJ[1:encrypted]","num":NaN}' >number.ejson
ln -s config/production.ejson link.ejson
git add -A
: >.gitattributes
cp token.secret "a leak.secret"
printf '%s' "$valid" >plaintext.ejson
cd config
GIT_DIR=../.git GIT_WORK_TREE=.. run_guard 1 "relative Git paths select the inner repository from a subdirectory"
expect "a leak.secret: missing git-crypt encrypted file header"
expect 'plaintext.ejson: plaintext string at $.password'
cd ..
run_guard 1 "report all invalid tracked files without printing values"
expect "a leak.secret: missing git-crypt encrypted file header"
expect '"odd\tname\n#\u0023[warning].team": missing git-crypt encrypted file header'
expect 'plaintext.ejson: plaintext string at $.password'
expect 'invalid-session.ejson: plaintext string at $._ejson_v2_session_'
expect 'marker.ejson: plaintext string at $.token'
expect 'marker.ejson: plaintext string at $.other'
expect 'private.ejson: contains _private_key at $._private_key'
expect 'nested.ejson: contains _private_key at $.items[0]._private_key'
expect 'nested.ejson: plaintext string at $.items[0]._public_key'
expect 'nested.ejson: plaintext string at $.items[0]["a.b"]'
expect "missing.ejson: missing valid _public_key"
expect "empty-values.ejson: contains no encrypted EJSON values"
expect "array.ejson: top-level value is not an object"
for name in binary empty whitespace multiple duplicate number; do
  expect "$name.ejson: invalid JSON"
done
expect "link.ejson: not a regular file"

printf '\0*.secret filter=git-crypt\n' >.gitattributes
git add .gitattributes
run_guard 1 "reject binary attributes that Git silently ignores"
expect ".gitattributes: invalid binary Git attributes"

printf '*.secret filter=git-crypt SENSITIVE!\n' >.gitattributes
git add .gitattributes 2>/dev/null
run_guard 2 "Git attribute errors are reported without printing their contents"
expect "could not check Git attributes"
