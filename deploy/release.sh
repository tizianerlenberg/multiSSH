#!/bin/sh
# Run on the workstation. The server receives artifacts only.
set -eu

usage() {
    echo "usage: sh deploy/release.sh <stable|beta> <version> <signing-key> <ssh-host> [--promote]" >&2
    exit 2
}
[ "$#" = 4 ] || [ "$#" = 5 ] || usage
channel=$1
version=$2
key=$3
host=$4
case "$channel" in stable|beta) ;; *) usage ;; esac
case "$version" in [1-9]*) ;; *) usage ;; esac
case "$version" in *[!0-9]*) usage ;; esac
[ "${#version}" -le 18 ] || usage
case "$host" in ""|-*) usage ;; esac
if [ "$#" = 5 ]; then
    [ "$5" = --promote ] && [ "$channel" = stable ] || usage
fi

die() { echo "error: $*" >&2; exit 1; }

# Restrict the remote directory to shell-safe characters before passing it
# through ssh's remote command line.
dist=${MULTISSH_RELEASE_DIST:-/var/lib/multissh/dist}
case "$dist" in /*) ;; *) die "the remote dist directory must be absolute" ;; esac
case "$dist" in *[!a-zA-Z0-9_./-]*) die "unsupported character in the remote dist directory" ;; esac
script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
builds=${MULTISSH_RELEASE_BUILDS:-dist/signed-builds}/$version
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [ "$#" = 4 ] && [ ! -d "$builds" ]; then
    mkdir -p "$(dirname "$builds")"
    build_lock="$builds.lock"
    mkdir "$build_lock" || die "another build is preparing version $version"
    trap 'rmdir "$build_lock"; rm -rf "$work"' EXIT
    if [ ! -d "$builds" ]; then
        build_stage=$(mktemp -d "$builds.new.XXXXXXXX")
        trap 'rmdir "$build_lock"; rm -rf "$work" "$build_stage"' EXIT
        sh "$script_dir/build.sh" "$build_stage" "$version"
        mv "$build_stage" "$builds"
    fi
fi

hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        line=$(sha256sum "$1") || return
    else
        line=$(shasum -a 256 "$1") || return
    fi
    printf '%s\n' "${line%% *}"
}

platforms="linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64"
mkdir "$work/files"
for platform in $platforms; do
    [ -f "$builds/$platform" ] || die "missing saved build $builds/$platform"
    output="$work/files/$platform"
    mkdir "$output"
    cp "$builds/$platform" "$output/binary"
    hash=$(hash_file "$output/binary")
    mv "$output/binary" "$output/$hash"
    manifest="$output/manifest.json"
    printf '{"channel":"%s","version":%s,"platform":"%s","sha256":"%s"}\n' \
        "$channel" "$version" "$platform" "$hash" > "$manifest"
    ssh-keygen -Y sign -f "$key" -n multissh-release "$manifest"
    digest=$(hash_file "$manifest")
    mv "$manifest.sig" "$output/$digest.sig"
done

tar -cf "$work/releases.tar" -C "$work/files" .
# Publish by renaming each channel manifest after its immutable artifacts
# are in place. An agent already fetching an older release can finish it.
publish='
set -eu
dist=$1; channel=$2
root=$dist/releases/$channel
umask 022
mkdir -p "$root"
tmp=$(mktemp -d "$root/.upload.XXXXXXXX")
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT
tar -xf - -C "$tmp"
for platform in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64; do
    from=$tmp/$platform
    to=$root/$platform
    mkdir -p "$to"
    for artifact in "$from"/*; do
        [ "${artifact##*/}" != manifest.json ] || continue
        chmod 0644 "$artifact"
        mv -f "$artifact" "$to/"
    done
    chmod 0644 "$from/manifest.json"
    mv -f "$from/manifest.json" "$to/"
done'
# The account that owns the distribution directory, when the SSH login cannot
# write it: the upload then runs as that user through passwordless sudo to
# root and runuser. A typical sudoers grants root only, not "sudo -u", and the
# proxy's service account has no login shell, so "su" alone would refuse.
as_user=${MULTISSH_RELEASE_SUDO_USER:-}
case "$as_user" in *[!a-z0-9_-]*) die "unsupported character in the sudo user" ;; esac
sudo=
[ -z "$as_user" ] || sudo="sudo -n runuser -u $as_user -- "
ssh -T "$host" "${sudo}sh -c '$publish' sh $dist $channel" < "$work/releases.tar"
echo "published $channel version $version"
