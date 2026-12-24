#!/usr/bin/env bash
# Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
# SPDX-License-Identifier: MIT

set -euo pipefail

if (( $# != 0 )); then
    echo "Usage: bash scripts/dev/sync-bigip-conf-tree-rs.sh" >&2
    exit 2
fi

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

fetch_pinned_dependency() (
    name=$1
    destination="$root/../$name"
    upstream="https://github.com/bitwisecook/$name.git"
    pin=$(<"$root/$name.rev")
    if [[ "$pin" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]]; then
        ref=$pin
        refspec=$pin
    elif [[ "$pin" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]]; then
        ref="refs/tags/$pin"
        refspec="$ref:$ref"
    else
        echo "Expected a commit, or a release or integration tag, in the dependency pin file" >&2
        exit 1
    fi
    if [[ -e "$destination" || -L "$destination" ]]; then
        if [[ -L "$destination" || ! -d "$destination/.git" ]] ||
            [[ "$(git -C "$destination" remote get-url origin | sed 's/\.git$//')" != "${upstream%.git}" ]]; then
            echo "Move the existing path before fetching $name: $destination" >&2
            exit 1
        fi
        if ! git -C "$destination" rev-parse --verify --quiet "$ref^{commit}" >/dev/null; then
            git -C "$destination" fetch --quiet origin "$refspec"
        fi
        revision=$(git -C "$destination" rev-parse --verify "$ref^{commit}")
        changes=$(git -C "$destination" status --porcelain)
        if [[ -n "$changes" ]]; then
            echo "Preserve your changes in $destination before switching to $pin" >&2
            exit 1
        fi
        if [[ "$(git -C "$destination" rev-parse HEAD)" != "$revision" ]]; then
            git -C "$destination" -c advice.detachedHead=false checkout --quiet --detach "$revision"
        fi
    else
        mkdir -p "$(dirname "$destination")"
        scratch=$(mktemp -d "$root/../$name.XXXXXX")
        trap 'rm -rf "$scratch"' EXIT
        git clone --quiet --depth 1 --no-checkout "$upstream" "$scratch"
        git -C "$scratch" fetch --quiet --depth 1 origin "$refspec"
        git -C "$scratch" -c advice.detachedHead=false checkout --quiet --detach "$ref^{commit}"
        mv "$scratch" "$destination"
    fi
)

fetch_pinned_dependency bigip-conf-tree-rs
fetch_pinned_dependency bigip-archive-rs
