#!/bin/sh
# Cross-compile the agent for every platform the proxy will offer, plus the
# proxy itself. Runnable from anywhere.
set -eu

# Resolve the output directory before moving, so a relative argument still
# means what the caller meant, then work from the repository root: the go
# build lines below name packages relative to it, and push.sh calls this from
# wherever the developer happens to be standing.
OUT=${1:-dist}
case "$OUT" in
    /*) ;;
    *)  OUT=$(pwd)/$OUT ;;
esac
cd "$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"

mkdir -p "$OUT"

TARGETS="linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64"
RELEASE_VERSION=${2:-}

# The commit this is built from, which the agent reports for the listing. Only
# when the tree is exactly that commit, untracked files included (they are
# compiled too, and so are ignored Go files, go.work and vendor/): anything else is built without a revision rather than with one
# that does not describe it. The prefix check keeps an unpacked source archive
# inside some other repository from taking that repository's commit.
REVISION=
if command -v git >/dev/null 2>&1 &&
    prefix=$(git rev-parse --show-prefix 2>/dev/null) && [ -z "$prefix" ] &&
    changes=$(git status --porcelain --untracked-files=all 2>/dev/null) && [ -z "$changes" ] &&
    ignored=$(git ls-files --others --ignored --exclude-standard -- '*.go' 'go.work' 'go.work.sum' 'vendor/*' 2>/dev/null) &&
    [ -z "$ignored" ] &&
    head=$(git rev-parse --verify HEAD 2>/dev/null); then
    case "$head" in
        *[!0-9a-f]*) ;;
        *) [ "${#head}" -ne 40 ] || REVISION=$head ;;
    esac
fi

for target in $TARGETS; do
    os=${target%-*}
    arch=${target#*-}
    name=$target
    echo "  $name"

    # Windows gets the GUI subsystem. A console-subsystem binary launched by
    # Task Scheduler as the logged-in user pops a console window on their
    # desktop -- which they can close, killing the agent. With -H windowsgui
    # no console is allocated at all, and the agent logs to the file the
    # installer points -log at instead.
    ldflags="-s -w"
    if [ -n "$RELEASE_VERSION" ]; then
        ldflags="$ldflags -X main.releaseVersion=$RELEASE_VERSION"
    fi
    if [ -n "$REVISION" ]; then
        ldflags="$ldflags -X main.sourceStamp=multissh-source-revision:$REVISION:"
    fi
    if [ "$os" = windows ]; then
        ldflags="$ldflags -H windowsgui"
    fi

    GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "$ldflags" -o "$OUT/$name" ./cmd/agent
done

if [ -n "$RELEASE_VERSION" ]; then
    exit 0
fi

echo "  multissh-proxy"
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o multissh-proxy ./cmd/proxy

echo
echo "agent builds are in $OUT/ -- point the proxy at it with -dist $OUT"
