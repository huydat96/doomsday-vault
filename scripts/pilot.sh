#!/usr/bin/env bash
# Synthetic age/rclone transport pilot; no real data or reusable identity.
set -eu
umask 077

usage() {
  cat <<'USAGE'
Usage: scripts/pilot.sh                         # isolated rclone local
       scripts/pilot.sh --approved-drive        # 32 MiB synthetic upload only

Before --approved-drive, configure a dedicated write remote and a distinct,
read-only Drive account remote in separate rclone config files. Both remote
base paths must refer to the same approved scratch folder. Export:
  PILOT_WRITE_CONFIG=/path/to/writer.conf
  PILOT_READ_CONFIG=/path/to/independent-reader.conf
  PILOT_WRITE_BASE=drive-writer:approved-test-folder
  PILOT_READ_BASE=drive-reader:approved-test-folder
No tokens or passwords are accepted by this script. No remote data is deleted.
USAGE
}
case "$#" in
  0) mode=local ;;
  1) case "$1" in
       --approved-drive) mode=drive ;;
       -h|--help) usage; exit 0 ;;
       *) usage >&2; exit 2 ;;
     esac ;;
  *) usage >&2; exit 2 ;;
esac
for binary in age age-keygen rclone sha256sum dd cmp mktemp date realpath wc awk; do
  command -v "$binary" >/dev/null || { printf 'Missing tool: %s\n' "$binary" >&2; exit 2; }
done
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
mkdir -- "$work/sender" "$work/receiver" "$work/transfer"
suffix="$(date -u +%Y%m%dT%H%M%SZ)-${work##*.}"
object="dv-pilot-$suffix"
if [[ "$mode" == local ]]; then
  printf '[pilot-write]\ntype = local\n' > "$work/writer.conf"
  printf '[pilot-read]\ntype = local\n' > "$work/reader.conf"
  write_cfg="$work/writer.conf"; read_cfg="$work/reader.conf"
  write_base="pilot-write:$work/transfer"; read_base="pilot-read:$work/transfer"
else
  : "${PILOT_WRITE_CONFIG:?}" "${PILOT_READ_CONFIG:?}" "${PILOT_WRITE_BASE:?}" "${PILOT_READ_BASE:?}"
  write_cfg="$(realpath -e -- "$PILOT_WRITE_CONFIG")"
  read_cfg="$(realpath -e -- "$PILOT_READ_CONFIG")"
  write_base="$PILOT_WRITE_BASE"; read_base="$PILOT_READ_BASE"
  if [[ "$write_cfg" -ef "$read_cfg" || "${write_base%%:*}" == "${read_base%%:*}" ||
        "$write_base" != ?*:?* || "$read_base" != ?*:?* ]]; then
    printf 'Distinct configuration files, remote names and nonempty base paths required.\n' >&2
    exit 2
  fi
  test -f "$write_cfg" && test -r "$write_cfg" && test -f "$read_cfg" && test -r "$read_cfg"
  for role in write read; do
    if [[ "$role" == write ]]; then cfg="$write_cfg"; base="$write_base"; else cfg="$read_cfg"; base="$read_base"; fi
    # Verify remote type without printing the configuration, which contains tokens.
    rclone --config "$cfg" listremotes --long | awk -v remote="${base%%:*}:" '$1 == remote && $2 == "drive" {found=1} END {exit !found}' || {
      printf 'Expected a configured Drive remote for %s; a supported rclone version is required.\n' "$role" >&2
      exit 2
    }
  done
fi
src="$work/sender/synthetic.bin"
send="$work/sender/payload.age"
got="$work/receiver/payload.age"
key="$work/receiver/ephemeral.agekey"
restored="$work/receiver/restored.bin"
marker="$work/sender/COMPLETE.sha256"
marker_got="$work/receiver/COMPLETE.sha256"
write_uri="${write_base%/}/$object"
read_uri="${read_base%/}/$object"

sha() { local out; out="$(sha256sum -- "$1")" || return; printf '%s\n' "${out%% *}"; }
write() { rclone --config "$write_cfg" copyto --immutable "$1" "$write_uri/$2"; }
readback() { rclone --config "$read_cfg" copyto --immutable "$read_uri/$1" "$2"; }

dd if=/dev/urandom of="$src" bs=1048576 count=32 status=none
test "$(wc -c < "$src")" -eq 33554432
source_sha="$(sha "$src")"
age-keygen -o "$key" 2>/dev/null
recipient="$(age-keygen -y "$key")"
age -r "$recipient" -o "$send" "$src"
cipher_sha="$(sha "$send")"
printf 'mode=%s object=%s\n' "$mode" "$object"
printf 'bytes.plaintext=33554432 bytes.ciphertext=%s\n' "$(wc -c < "$send")"
printf 'sha256.source=%s\nsha256.upload=%s\n' "$source_sha" "$cipher_sha"
write "$send" payload.age
readback payload.age "$got"
got_sha="$(sha "$got")"
printf 'sha256.readback=%s\n' "$got_sha"
test "$cipher_sha" = "$got_sha"
age -d -i "$key" -o "$restored" "$got"
restored_sha="$(sha "$restored")"
printf 'sha256.restored=%s\n' "$restored_sha"
test "$source_sha" = "$restored_sha"
cmp -- "$src" "$restored"

# Publish only after independent-path readback and local decryption succeeded.
printf '%s  payload.age\n' "$cipher_sha" > "$marker"
write "$marker" COMPLETE.sha256
readback COMPLETE.sha256 "$marker_got"
cmp -- "$marker" "$marker_got"
(cd "$work/receiver" && sha256sum -c COMPLETE.sha256)
printf 'PASS: age round-trip, rclone readback, and final marker (%s)\n' "$mode"
if [[ "$mode" == local ]]; then
  printf 'BLOCKED: real Google Drive, OAuth/MFA and independent account ACL not tested.\n'
fi
