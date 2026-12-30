#!/usr/bin/env bash
# Fetch or verify Wintun 0.14.1 and copy the DLLs and license into dist (ADR-218, ADR-219).
set -euo pipefail

if [[ $# -gt 1 ]]; then
    echo "usage: $0 [archive.zip]" >&2
    exit 2
fi

wintun_url='https://www.wintun.net/builds/wintun-0.14.1.zip'
wintun_archive_sha256='07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
max_archive_bytes=10485760

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
adapter_file="$repo_root/internal/agent/wg/adapter_windows.go"
output_dir=${BUILD_DIR:-$repo_root/dist}

if command -v sha256sum >/dev/null; then
    hash_command=(sha256sum)
elif command -v shasum >/dev/null; then
    hash_command=(shasum -a 256)
else
    echo 'wintun: missing SHA-256 tool (sha256sum or shasum).' >&2
    exit 1
fi
command -v awk >/dev/null || { echo 'wintun: missing awk.' >&2; exit 1; }
command -v unzip >/dev/null || { echo 'wintun: missing unzip.' >&2; exit 1; }
if [[ $# -eq 0 ]]; then
    command -v curl >/dev/null || { echo 'wintun: missing curl.' >&2; exit 1; }
fi

hash_file() {
    local path=$1 line
    line=$("${hash_command[@]}" -- "$path")
    # GNU sha256sum prefixes the digest with a backslash when the path contains one.
    line=${line#\\}
    printf '%s\n' "${line%% *}"
}

valid_sha256() {
    local value=$1
    [[ ${#value} -eq 64 && $value =~ ^[0123456789abcdef]+$ ]]
}

read_expected_sum() {
    local arch=$1
    awk -v arch="$arch" '
        BEGIN { in_map = 0; maps = 0; count = 0; value = ""; bad = 0 }
        { sub(/\r$/, "") }
        /^var[[:space:]]+wintunSums[[:space:]]*=[[:space:]]*map\[string\]string\{[[:space:]]*$/ {
            in_map = 1
            maps++
            next
        }
        in_map && /^\}[[:space:]]*$/ {
            in_map = 0
            next
        }
        in_map {
            if ($0 ~ /^[[:space:]]*$/ || $0 ~ /^[[:space:]]*\/\//) next
            if ($0 ~ /^[[:space:]]*"[^"]+"[[:space:]]*:[[:space:]]*"[^"]*"[[:space:]]*,?[[:space:]]*$/) {
                line = $0
                sub(/^[[:space:]]*"/, "", line)
                key = line
                sub(/".*$/, "", key)
                sub(/^[^"]*"[[:space:]]*:[[:space:]]*"/, "", line)
                sub(/"[[:space:]]*,?[[:space:]]*$/, "", line)
                if (key == arch) {
                    value = line
                    count++
                }
                next
            }
            bad = 1
        }
        END {
            if (maps != 1 || in_map != 0 || bad != 0 || count != 1) exit 1
            print value
        }
    ' "$adapter_file"
}

[[ -f $adapter_file ]] || { echo "wintun: missing $adapter_file" >&2; exit 1; }

if ! amd64_sum=$(read_expected_sum amd64) || ! valid_sha256 "$amd64_sum"; then
    echo "wintun: missing or invalid wintunSums[amd64] in $adapter_file" >&2
    exit 1
fi
if ! arm64_sum=$(read_expected_sum arm64) || ! valid_sha256 "$arm64_sum"; then
    echo "wintun: missing or invalid wintunSums[arm64] in $adapter_file" >&2
    exit 1
fi

tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT

if [[ $# -eq 0 ]]; then
    archive="$tmp_dir/wintun-0.14.1.zip"
    curl --fail --silent --show-error --proto '=https' --max-time 120 --max-filesize "$max_archive_bytes" \
        --output "$archive" "$wintun_url"
else
    archive=$1
    case $archive in
        -*) archive=./$archive ;;
    esac
    [[ -f $archive ]] || { echo "wintun: archive not found: $archive" >&2; exit 1; }
fi

# Verify the archive digest before opening it with unzip.
archive_sum=$(hash_file "$archive")
if [[ $archive_sum != "$wintun_archive_sha256" ]]; then
    echo "wintun: archive SHA-256 mismatch (got $archive_sum, expected $wintun_archive_sha256)" >&2
    exit 1
fi

unzip -p "$archive" 'wintun/bin/amd64/wintun.dll' > "$tmp_dir/amd64-wintun.dll"
unzip -p "$archive" 'wintun/bin/arm64/wintun.dll' > "$tmp_dir/arm64-wintun.dll"
unzip -p "$archive" 'wintun/LICENSE.txt' > "$tmp_dir/wintun-LICENSE.txt"

got_amd64=$(hash_file "$tmp_dir/amd64-wintun.dll")
if [[ $got_amd64 != "$amd64_sum" ]]; then
    echo "wintun: amd64 wintun.dll SHA-256 mismatch (got $got_amd64, expected $amd64_sum)" >&2
    exit 1
fi
got_arm64=$(hash_file "$tmp_dir/arm64-wintun.dll")
if [[ $got_arm64 != "$arm64_sum" ]]; then
    echo "wintun: arm64 wintun.dll SHA-256 mismatch (got $got_arm64, expected $arm64_sum)" >&2
    exit 1
fi
[[ -s $tmp_dir/wintun-LICENSE.txt ]] || { echo 'wintun: extracted wintun/LICENSE.txt is empty' >&2; exit 1; }

cp "$tmp_dir/wintun-LICENSE.txt" "$tmp_dir/wintun-LICENSE-arm64.txt"
mkdir -p "$output_dir/windows-amd64" "$output_dir/windows-arm64"
mv "$tmp_dir/amd64-wintun.dll" "$output_dir/windows-amd64/wintun.dll"
mv "$tmp_dir/wintun-LICENSE.txt" "$output_dir/windows-amd64/wintun-LICENSE.txt"
mv "$tmp_dir/arm64-wintun.dll" "$output_dir/windows-arm64/wintun.dll"
mv "$tmp_dir/wintun-LICENSE-arm64.txt" "$output_dir/windows-arm64/wintun-LICENSE.txt"

printf 'Wintun 0.14.1 verified and placed in %s/windows-amd64 and %s/windows-arm64\n' "$output_dir" "$output_dir"
