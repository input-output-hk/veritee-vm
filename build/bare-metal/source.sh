#!/bin/bash
# Export the pinned tree without Git metadata. The SVSM build otherwise embeds
# git describe output, which depends on the tags available in the checkout.
set -euo pipefail
url=$1
commit=$2
shift 2
export output=$PWD

git init -q /fetch
cd /fetch
git fetch --depth 1 "$url" "$commit"
git checkout -q --detach "$commit"
git archive HEAD | tar -xf - -C "$output"
git submodule update --init --depth 1 --jobs 4 -- "$@"
git submodule foreach --quiet '
    test "$(git rev-parse HEAD)" = "$sha1" &&
    git archive HEAD | tar -xf - -C "$output/$sm_path"
'
