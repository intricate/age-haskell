#!/usr/bin/env bash
# Round-trips files between age-interop and another age implementation.
#
# Usage: roundtrip.sh [AGE_INTEROP]
#
# Expects `age` and `age-keygen` (v1.3.0 or later) on PATH. AGE_INTEROP defaults
# to the binary cabal builds for this project. To run locally without
# installing Go age:
#
#   nix shell nixpkgs#age -c age-interop/scripts/roundtrip.sh
set -euo pipefail

HS=${1:-$(cabal list-bin age-interop)}
HS=$(realpath "$HS")
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
trap 'echo "FAIL: command failed at line $LINENO" >&2' ERR
cd "$WORK"

echo "age $(age --version)"

FAILED=0
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; FAILED=1; }
same() { if cmp -s "$1" "$2"; then pass "$3"; else fail "$3"; fi; }

# Passes if the command fails with stderr matching the pattern.
fails_with() {
  local label=$1 pattern=$2
  shift 2
  local err
  if err=$("$@" 2>&1 >/dev/null); then
    fail "$label (succeeded)"
  elif grep -q "$pattern" <<<"$err"; then
    pass "$label"
  else
    fail "$label (unexpected error: $err)"
  fi
}

head -c 1000000 /dev/urandom > big.bin
: > empty.bin

for kind in x25519 pq; do
  flag=""
  if [ "$kind" = pq ]; then flag="-pq"; fi

  mkdir "$WORK/$kind"
  cd "$WORK/$kind"
  ln -s ../big.bin ../empty.bin .

  age-keygen $flag -o go.key
  age-keygen $flag -o other.key
  go_r=$(age-keygen -y go.key)
  hs_r=$("$HS" keygen ${flag:+--pq} -o hs.key)

  if [ "$(age-keygen -y hs.key)" = "$hs_r" ]; then
    pass "$kind: go derives hs recipient"
  else
    fail "$kind: go derives hs recipient"
  fi

  for pt in big.bin empty.bin; do
    for armor in "" "-a"; do
      label="$kind ${pt%.bin}${armor:+ armored}"

      "$HS" encrypt $armor -r "$go_r" -o hs.age "$pt"
      age -d -i go.key -o out "hs.age"
      same "$pt" out "$label: hs encrypt -> go decrypt"

      age $armor -r "$hs_r" -o go.age "$pt"
      "$HS" decrypt -i hs.key -o out go.age
      same "$pt" out "$label: go encrypt -> hs decrypt"
    done
  done

  "$HS" encrypt -r "$go_r" -r "$hs_r" -o multi-hs.age big.bin
  age -d -i go.key -o out multi-hs.age
  same big.bin out "$kind multi-recipient: hs encrypt -> go decrypt"
  "$HS" decrypt -i hs.key -o out multi-hs.age
  same big.bin out "$kind multi-recipient: hs encrypt -> hs decrypt"

  age -r "$go_r" -r "$hs_r" -o multi-go.age big.bin
  "$HS" decrypt -i hs.key -o out multi-go.age
  same big.bin out "$kind multi-recipient: go encrypt -> hs decrypt"

  # Uses Go's identity file, so this also covers parsing age-keygen output.
  age -r "$go_r" -o go-self.age big.bin
  "$HS" decrypt -i go.key -o out go-self.age
  same big.bin out "$kind: hs decrypts with go identity file"

  fails_with "$kind: go rejects wrong key" "no identity matched" \
    age -d -i other.key -o /dev/null hs.age
  fails_with "$kind: hs rejects wrong key" "DecryptNoMatchingRecipientError" \
    "$HS" decrypt -i other.key -o /dev/null go.age
done

exit "$FAILED"
