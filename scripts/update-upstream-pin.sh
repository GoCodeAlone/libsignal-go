#!/usr/bin/env bash
#
# Copyright 2026 libsignal-go contributors.
# SPDX-License-Identifier: AGPL-3.0-only
#
# Update the compatibility harness to an upstream signalapp/libsignal release.
# The script intentionally updates only the Rust harness pin, lockfile, and
# generated compatibility vectors. Go protocol changes are still reviewed in the
# PR opened by CI when the generated checks fail or the diff is non-trivial.

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
cd "$repo_root"

upstream_repo="${UPSTREAM_REPO:-signalapp/libsignal}"
requested_tag="${1:-${UPSTREAM_TAG:-}}"

if [ -z "$requested_tag" ]; then
	if ! command -v gh >/dev/null 2>&1; then
		echo "gh is required when no upstream tag is supplied" >&2
		exit 1
	fi
	requested_tag="$(gh release view --repo "$upstream_repo" --json tagName --jq .tagName)"
fi

if ! [[ "$requested_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	echo "unsupported upstream tag: $requested_tag" >&2
	exit 1
fi

current_tag="$(
	sed -nE '/^libsignal-protocol = /s/.*tag = "([^"]+)".*/\1/p' compat/rust-harness/Cargo.toml
)"
current_rev=""

if [ -z "$current_tag" ]; then
	if [[ "${UPSTREAM_METADATA_ONLY:-}" == 1 ]]; then
		current_tag="$(sed -nE '/^upstream_tag = /s/.*"([^"]+)".*/\1/p' compat/rust-harness/Cargo.toml)"
		current_rev="$(sed -nE '/^libsignal-protocol = /s/.*rev = "([0-9a-f]+)".*/\1/p' compat/rust-harness/Cargo.toml)"
	else
		metadata="$(cd compat/rust-harness && cargo metadata --format-version 1 --no-deps)"
		current_tag="$(jq -r '.packages[] | select(.name == "rust-harness") | .metadata.libsignal.upstream_tag // empty' <<< "$metadata")"
		current_rev="$(jq -r '.packages[] | select(.name == "rust-harness") | .dependencies[] | select(.name == "libsignal-protocol") | .source | split("?rev=")[1] // empty' <<< "$metadata")"
	fi
	if ! [[ "$current_rev" =~ ^[0-9a-f]{40}$ ]]; then
		echo "could not find current immutable compat harness revision" >&2
		exit 1
	fi
	current_object="$(sed -nE 's/^upstream_tag_object = "([^"]+)"$/\1/p' compat/rust-harness/Cargo.toml)"
	if ! [[ "$current_object" =~ ^([0-9a-f]{40}|lightweight)$ ]]; then
		echo "missing or invalid compat harness tag object" >&2
		exit 1
	fi
	for name in libsignal-protocol libsignal-account-keys usernames; do
		if [ "$(sed -nE "/^$name = /s/.*rev = \"([0-9a-f]+)\".*/\1/p" compat/rust-harness/Cargo.toml)" != "$current_rev" ]; then
			echo "missing or inconsistent revision for $name" >&2
			exit 1
		fi
	done
fi

if ! [[ "$current_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	echo "could not find current compat harness tag" >&2
	exit 1
fi

if [ -n "$current_rev" ]; then
	tag_object="$(gh api "repos/$upstream_repo/git/ref/tags/$requested_tag" --jq '.object')"
	requested_object=lightweight
	if [ "$(jq -r .type <<< "$tag_object")" = "tag" ]; then
		requested_object="$(jq -r .sha <<< "$tag_object")"
		if ! [[ "$requested_object" =~ ^[0-9a-f]{40}$ ]]; then
			echo "invalid upstream tag object" >&2
			exit 1
		fi
		tag_object="$(gh api "repos/$upstream_repo/git/tags/$requested_object" --jq '.object')"
	fi
	requested_rev="$(jq -r .sha <<< "$tag_object")"
	if [ "$(jq -r .type <<< "$tag_object")" != "commit" ] || ! [[ "$requested_rev" =~ ^[0-9a-f]{40}$ ]]; then
		echo "upstream release tag did not resolve to an immutable commit" >&2
		exit 1
	fi
	if [[ "$current_tag" = "$requested_tag" && ( "$current_rev" != "$requested_rev" || "$current_object" != "$requested_object" ) ]]; then
		echo "unchanged release tag has a different object or commit" >&2
		exit 1
	fi
	export CURRENT_REV="$current_rev" UPSTREAM_REV="$requested_rev" UPSTREAM_TAG_OBJECT="$requested_object"
fi

if [ "$current_tag" = "$requested_tag" ]; then
	echo "compat harness already pinned to $requested_tag"
	exit 0
fi

echo "updating compat harness from $current_tag to $requested_tag"
export CURRENT_TAG="$current_tag" UPSTREAM_TAG="$requested_tag"
# Never relabel the provenance of historical fixtures, tests or documentation.
if [ -n "$current_rev" ]; then
	perl -pi -e '
		if (/^upstream_tag = /) { s/"\Q$ENV{CURRENT_TAG}\E"/"$ENV{UPSTREAM_TAG}"/ }
		if (/^upstream_tag_object = /) { s/"[^"]+"/"$ENV{UPSTREAM_TAG_OBJECT}"/ }
		if (/^(libsignal-protocol|libsignal-account-keys|usernames) = /) {
			s/rev = "\Q$ENV{CURRENT_REV}\E"/rev = "$ENV{UPSTREAM_REV}"/;
		}
	' compat/rust-harness/Cargo.toml
else
	perl -pi -e '
		if (/^(libsignal-protocol|libsignal-account-keys|usernames) = /) {
			s/tag = "\Q$ENV{CURRENT_TAG}\E"/tag = "$ENV{UPSTREAM_TAG}"/;
		}
	' compat/rust-harness/Cargo.toml
fi

# Publisher reconstructs metadata from its trusted checkout and official tag,
# without executing Cargo or generated data.
if [[ "${UPSTREAM_METADATA_ONLY:-}" == 1 ]]; then
	exit 0
fi

(
	cd compat/rust-harness
	cargo update
	cargo build --release
)

harness="compat/rust-harness/target/release/rust-harness"
for domain in curve kem-decaps hkdf messages fingerprint sessions groups sealedsender username-links; do
	"$harness" gen-vectors "$domain" > "compat/vectors/$domain.json"
done

go test ./compat/ -v
go test ./proofreport ./accountkeys ./usernames -run 'Report|Parity|Backup|SVR|Username' -v
COMPAT_HARNESS_BIN="$PWD/$harness" go test ./compat/ -tags=interop -v

echo "compat harness updated to $requested_tag"
