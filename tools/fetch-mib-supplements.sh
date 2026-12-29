#!/bin/sh
# Explicit CI setup only. No library or offline verification invokes this script.
set -eu
inputs=${1:?provide the directory containing the pinned base checkout}
extra="$inputs/snmp-mibs-extra-310"
vendors="$inputs/snmp-mibs-extra-vendors"
mkdir "$extra" "$vendors"
while IFS=, read -r module name hash url; do
    [ "$module" != module ] || continue
    case "$name" in
        *..*|*[!A-Za-z0-9_./-]*) echo "invalid MIB path" >&2; exit 1 ;;
        synology/*) file="$vendors/$name" ;;
        ligowave/*|tachyon/*) file="$extra/$name" ;;
        *) echo "unexpected supplemental MIB module $module" >&2; exit 1 ;;
    esac
    case "$url" in
        https://raw.githubusercontent.com/netdisco/netdisco-mibs/*/"$name") ;;
        *) echo "unexpected MIB source for $module" >&2; exit 1 ;;
    esac
    mkdir -p "$(dirname "$file")"
    curl --fail --silent --show-error --proto '=https' --retry 3 --max-time 60 --output "$file" "$url"
    digest=$(shasum -a 256 "$file")
    if [ "${digest%% *}" != "$hash" ]; then
        echo "MIB checksum mismatch for $module" >&2
        exit 1
    fi
done < internal/cmd/mibgen/supplements.csv
