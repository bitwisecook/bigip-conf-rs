#!/usr/bin/env bash
# Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
# SPDX-License-Identifier: MIT

set -euo pipefail

if (( $# != 0 )); then
    echo "Edit bigip-conf-tree-rs.rev to change the pinned dependency." >&2
    exit 2
fi

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
destination="$root/../bigip-conf-tree-rs"
upstream=https://github.com/bitwisecook/bigip-conf-tree-rs.git
tag=$(<"$root/bigip-conf-tree-rs.rev")
if [[ ! "$tag" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]]; then
    echo "Expected a release or integration tag in the dependency pin file" >&2
    exit 1
fi
ref="refs/tags/$tag"
if [[ -e "$destination" || -L "$destination" ]]; then
    if [[ -L "$destination" || ! -d "$destination/.git" ]] ||
        [[ "$(git -C "$destination" remote get-url origin)" != "$upstream" ]]; then
        echo "Move the existing path before fetching bigip-conf-tree-rs: $destination" >&2
        exit 1
    fi
    if ! git -C "$destination" rev-parse --verify --quiet "$ref^{commit}" >/dev/null; then
        git -C "$destination" fetch --quiet origin "$ref:$ref"
    fi
    revision=$(git -C "$destination" rev-parse --verify "$ref^{commit}")
    changes=$(git -C "$destination" status --porcelain)
    if [[ -n "$changes" ]]; then
        echo "Preserve your changes in $destination before switching to $tag" >&2
        exit 1
    fi
    if [[ "$(git -C "$destination" rev-parse HEAD)" != "$revision" ]]; then
        git -C "$destination" -c advice.detachedHead=false checkout --quiet --detach "$revision"
    fi
else
    mkdir -p "$(dirname "$destination")"
    scratch=$(mktemp -d "$root/../bigip-conf-tree-rs.XXXXXX")
    trap 'rm -rf "$scratch"' EXIT
    git clone --quiet --depth 1 --branch "$tag" --no-checkout "$upstream" "$scratch"
    git -C "$scratch" -c advice.detachedHead=false checkout --quiet --detach "$ref^{commit}"
    mv "$scratch" "$destination"
fi
