#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export GOTOOLCHAIN=local
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
DV_WRITE_FIXTURE="$tmp/fixture" go test -count=1 -run '^TestExportSyntheticFixture$' -v ./vault
go test -c -o "$tmp/verify.test" ./vault
DV_OFFLINE_FIXTURE="$tmp/fixture" unshare --user --map-root-user --net -- bash -euc '
  cd "$1"
  cat /proc/net/dev /proc/net/route
  mapfile -t netdev </proc/net/dev
  [[ ${#netdev[@]} -eq 3 && ${netdev[2]} == *lo:* ]]
  test "$(wc -l </proc/net/route)" -le 1
  "$2" -test.v -test.run "^TestOfflineFixture$"
' bash "$tmp" "$tmp/verify.test"
