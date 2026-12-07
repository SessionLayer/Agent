#!/usr/bin/env bash
# Builds the release binary inside the pinned build image.
#
#   scripts/release-build.sh <out-dir>
#
# Run from the repository root of the commit to build. Writes
# <out-dir>/sessionlayer-agent and <out-dir>/build-env.txt. Needs docker and
# git, and nothing else from the host.
#
# The release workflow runs this, and so does anyone who rebuilds a release:
# the image digest and the package snapshot below are the whole build
# environment. They live in the tagged commit, and the release's provenance
# attests that commit, so a rebuilder takes them from the tag, not from this
# copy. The host contributes nothing that reaches the binary:
#
# - the image fixes the toolchain, and the C startup objects and static
#   archives from its gcc and glibc. A runner image moving underneath the build
#   (ubuntu-latest became Ubuntu 26.04 between two releases) changes nothing;
# - protoc, the one extra package, comes from the Debian snapshot archive at a
#   fixed timestamp. apt checks every index against the archive's signed
#   InRelease, so plain HTTP is fine;
# - the source is mounted read-only at /build and built into /target, the same
#   paths in every container. SOURCE_DATE_EPOCH is the commit's timestamp, and
#   the build runs with --locked and CARGO_INCREMENTAL=0.
#
# Each call is a fresh container with an empty target directory and cargo
# registry, so calling it twice and comparing the digests is a real
# determinism check (the release workflow does that).
set -euo pipefail

BUILD_IMAGE=rust:1.97.1-slim-trixie@sha256:8e8cf8f7fd54a2d23d5a743b3a03f56e26b6c774276c33fa0595111704ebb15c
APT_SNAPSHOT=20261206T000000Z
BIN=sessionlayer-agent

OUT=${1:?usage: scripts/release-build.sh <out-dir>}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
[ -f rust-toolchain.toml ] && [ -f Cargo.lock ] || { echo "run from the repository root" >&2; exit 2; }

# The image's toolchain must be the one the commit pins, or the build would
# silently use a different compiler than CI tests with.
CHANNEL=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
case "$BUILD_IMAGE" in
	"rust:${CHANNEL}-"*) ;;
	*) echo "rust-toolchain.toml pins $CHANNEL but BUILD_IMAGE is $BUILD_IMAGE" >&2; exit 1 ;;
esac

SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)

docker run --rm \
	-v "$PWD:/build:ro" -v "$OUT:/out" -w /build \
	-e SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" -e APT_SNAPSHOT="$APT_SNAPSHOT" \
	-e CHANNEL="$CHANNEL" -e BIN="$BIN" -e BUILD_IMAGE="$BUILD_IMAGE" \
	-e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
	"$BUILD_IMAGE" bash -euo pipefail -c '
		export DEBIAN_FRONTEND=noninteractive
		mv /etc/apt/sources.list.d/debian.sources /etc/apt/debian.sources.live
		printf "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s trixie main\n" \
			"$APT_SNAPSHOT" >/etc/apt/sources.list
		apt-get update -qq
		apt-get install -y -qq --no-install-recommends protobuf-compiler >/dev/null

		# The image installs exactly this toolchain; the toolchain file would
		# also ask rustup for components the build does not use.
		export RUSTUP_TOOLCHAIN="$CHANNEL"
		rustc --version | grep -q "^rustc $CHANNEL " ||
			{ echo "the image has $(rustc --version), not $CHANNEL" >&2; exit 1; }

		export CARGO_TARGET_DIR=/target CARGO_INCREMENTAL=0
		export RUSTFLAGS="--remap-path-prefix=$CARGO_HOME/registry=/registry --remap-path-prefix=/target=/build/target"
		cargo build --quiet --release --locked --bin "$BIN"
		cp "/target/release/$BIN" "/out/$BIN"

		{
			echo "image: $BUILD_IMAGE"
			echo "apt snapshot: $APT_SNAPSHOT"
			echo "SOURCE_DATE_EPOCH: $SOURCE_DATE_EPOCH"
			echo "rustc: $(rustc --version)"
			echo "protoc: $(protoc --version)"
			echo "gcc: $(gcc --version | head -1)"
			dpkg-query -W -f="pkg: \${Package} \${Version}\n" libc6 libc6-dev libgcc-14-dev protobuf-compiler 2>/dev/null || true
			echo "sha256: $(sha256sum "/out/$BIN" | cut -d" " -f1)"
		} >/out/build-env.txt
		chown "$HOST_UID:$HOST_GID" "/out/$BIN" /out/build-env.txt
	'
cat "$OUT/build-env.txt"
