#!/bin/sh
# Exercise each reviewed target with a bounded, offline fuzz run.
set -eu
export GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOFLAGS=-mod=vendor
GO=${GO:-go}
while read -r pkg target; do
    pattern="^${target}\$"
    if ! "$GO" test -list "$pattern" "$pkg" | grep -qx "$target"; then
        echo "missing fuzz target $pkg $target" >&2
        exit 1
    fi
    "$GO" test -run '^$' -parallel=2 -fuzz "$pattern" -fuzztime "${FUZZTIME:-3s}" "$pkg"
done <<'TARGETS'
. FuzzIndexRoundTrip
. FuzzCounterSnapshot
./internal/model FuzzValidIndex
./internal/indexcodec FuzzDecode
./internal/capability FuzzIndexes
./internal/switching FuzzFDBIdentity
./internal/driver FuzzOID
./internal/driver FuzzParsePlan
TARGETS
