#!/usr/bin/env bash
# Publish a completed vault package; require two separately provisioned configs.
set -euo pipefail
umask 077
if [[ $# != 6 ]]; then
  echo "Usage: $0 PACKAGE PIN WRITER_CONFIG WRITER_ROOT READER_CONFIG READER_ROOT" >&2
  exit 2
fi
pkg=$1 pin=$2 wc=$3 writer=$4 rc=$5 reader=$6
dv=${DV:-dv}
rclone=${RCLONE:-rclone}
[[ -f $wc && -f $rc && ! $wc -ef $rc ]] || { echo 'Provide separate config files and authenticate separate writer/reader identities.' >&2; exit 2; }
[[ -n $writer && -n $reader && $writer != -* && $reader != -* && $writer != *$'\n'* && $reader != *$'\n'* ]] || exit 2
id=$("$dv" verify --package "$pkg" --trust "$pin")
[[ $id =~ ^[0-9a-f]{32}$ ]] || exit 2
remote_path() {
  if [[ $1 == *: ]]; then printf '%s%s' "$1" "$id"
  else printf '%s/%s' "${1%/}" "$id"; fi
}
wd=$(remote_path "$writer"); rd=$(remote_path "$reader")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
listing=$("$rclone" --config "$wc" lsf "$wd" 2>"$tmp/lsf.err") || {
  # rclone returns code 3 for directory not found; any other error is fatal.
  status=$?
  [[ $status == 3 ]] || { cat "$tmp/lsf.err" >&2; exit "$status"; }
}
[[ -z $listing ]] || { echo "Remote package ID already present; create a fresh package." >&2; exit 1; }
for file in manifest.json manifest.ed25519 payload.tar.gz.age recovery.sops.json {A,B,C,D}.wrap.json; do
  "$rclone" --config "$wc" copyto --immutable "$pkg/$file" "$wd/$file"
done
"$rclone" --config "$rc" copy "$rd" "$tmp/readback"
[[ ! -e $tmp/readback/COMPLETE ]] || { echo 'Unexpected remote completion marker.' >&2; exit 1; }
[[ $("$dv" verify --precommit --package "$tmp/readback" --trust "$pin") == "$id" ]]
"$rclone" --config "$wc" copyto --immutable "$pkg/COMPLETE" "$wd/COMPLETE"
"$rclone" --config "$rc" copyto "$rd/COMPLETE" "$tmp/readback/COMPLETE"
[[ $("$dv" verify --package "$tmp/readback" --trust "$pin") == "$id" ]]
printf 'Published and independently re-read: %s\n' "$id"
