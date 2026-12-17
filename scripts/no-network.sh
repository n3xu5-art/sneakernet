#!/usr/bin/env bash
# Fails if anything this workspace ships at run time depends on a networking crate. `cargo deny check bans` says the same of the
# whole graph; this is the plain second look, on the normal (non-dev, non-build) dependencies, with no tool but cargo.
set -euo pipefail
cd "$(dirname "$0")/.."

banned='reqwest hyper h2 ureq tokio async-std mio socket2 trust-dns-resolver hickory-resolver curl isahc surf'
tree=$(cargo tree -e normal --workspace --prefix none --format '{p}')

status=0
for crate in $banned; do
    if grep -qE "^${crate} v" <<<"$tree"; then
        echo "no-network: the dependency tree names ${crate}" >&2
        status=1
    fi
done
[ "$status" -eq 0 ] && echo "no-network: ok ($(grep -c . <<<"$tree") crates, none of the networking ones)"
exit "$status"
