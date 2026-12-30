#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export GOTOOLCHAIN=local CGO_ENABLED=0 GOAMD64=v1
out=${1:-dist}
mkdir -p "$out"
GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o "$out/dv-linux-amd64" ./cmd/dv
GOOS=windows GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w -H=windowsgui' -o "$out/DoomsdayVault.exe" ./cmd/DoomsdayVault
GOOS=windows GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o "$out/dv-windows-amd64.exe" ./cmd/dv
(cd "$out" && sha256sum dv-linux-amd64 DoomsdayVault.exe dv-windows-amd64.exe > SHA256SUMS)
