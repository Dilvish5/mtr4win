#!/bin/sh
# Build portable Windows packages from Linux with Go, zip and sha256sum.
set -eu

architecture=${1:-all}
if [ "$#" -gt 1 ]; then
    printf '%s\n' 'Usage: ./scripts/build.sh [amd64|arm64|all]' >&2
    exit 2
fi
case "$architecture" in
    amd64|arm64) targets=$architecture ;;
    all) targets='amd64 arm64' ;;
    *) printf '%s\n' 'Usage: ./scripts/build.sh [amd64|arm64|all]' >&2; exit 2 ;;
esac
for tool in go zip sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || {
        printf 'Required command not found: %s\n' "$tool" >&2
        exit 1
    }
done

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_root"
version=$(sed -n 's/^[[:space:]]*"ProductVersion"[[:space:]]*:[[:space:]]*"\([^"[:space:]]*\)"[[:space:]]*,*[[:space:]]*$/\1/p' assets/version.json)
case "$version" in
    ''|[.-]*|*[!0-9A-Za-z.-]*)
        printf '%s\n' 'Invalid ProductVersion in assets/version.json.' >&2
        exit 1 ;;
esac

dist="$project_root/dist"
mkdir -p "$dist"
work=$(mktemp -d "$dist/.package.XXXXXXXX")
trap 'rm -rf "$work"' 0
trap 'exit 1' 1 2 3 15

for arch in $targets; do
    # Package from a fresh directory so earlier build files cannot enter the ZIP.
    stage="$work/windows-$arch"
    mkdir -p "$stage/docs" "$stage/scripts" "$stage/internal/probe"
    GOOS=windows GOARCH="$arch" CGO_ENABLED=0 go build -buildvcs=false -trimpath \
        -ldflags='-H=windowsgui -s -w' -o "$stage/mtr4win.exe" ./cmd/mtr4win
    GOOS=windows GOARCH="$arch" CGO_ENABLED=0 go build -buildvcs=false -trimpath \
        -ldflags='-s -w' -o "$stage/mtr4win-cli.exe" ./cmd/mtr4win-cli
    cp LICENSE README.md PRIVACY.md THIRD_PARTY_NOTICES.md "$stage/"
    cp docs/GO-LICENSE.txt docs/ANALYSIS.md "$stage/docs/"
    cp internal/probe/README.md "$stage/internal/probe/"
    cp scripts/smoke-windows.ps1 scripts/tcp-firewall.ps1 "$stage/scripts/"
    (cd "$stage" && sha256sum mtr4win.exe mtr4win-cli.exe > SHA256SUMS.txt)

    archive="mtr4win-$version-windows-$arch.zip"
    (cd "$stage" && zip -q -r "$work/$archive" \
        mtr4win.exe mtr4win-cli.exe LICENSE README.md PRIVACY.md \
        THIRD_PARTY_NOTICES.md SHA256SUMS.txt docs scripts internal)
    mkdir -p "$dist/windows-$arch"
    cp -R "$stage/." "$dist/windows-$arch/"
    mv -f "$work/$archive" "$dist/$archive"
    (cd "$dist" && sha256sum "$archive" > "$archive.sha256")
    printf 'Built %s\n' "$dist/$archive"
done
