# SessionLayer Agent container image.
#
# The Agent must never run as root: node host keys are root-only, so a root Agent
# process, once compromised, could read the host key and impersonate the node -
# collapsing the platform's host-identity guarantee from "node-root-compromise"
# to "agent-process-compromise". The runtime stage therefore has no `USER root`,
# no setuid binary, and no shell to regain either.
#
# Nothing is compiled here. scripts/release-build.sh builds the binaries inside
# its digest-pinned build image, and this file copies them in as they are, so
# the image runs exactly the bytes that were built and checked there: a
# release's linux/amd64 image carries the release asset itself, and the release
# workflow checks both platforms' binaries against the digests it built. Build
# them first, from the repository root:
#
#   scripts/release-build.sh dist          # both platforms; `dist amd64` for one
#   docker build -f deploy/Dockerfile -t sessionlayer/agent:dev .
#
# The base image is pinned to its multi-arch INDEX digest. A per-platform
# manifest digest would resolve on one architecture and fail the build on the
# other; the human tag is kept alongside for legibility.

# An empty directory for the data volume, copied below with --chown so that only
# the directory itself is owned by the runtime user, and /var and /var/lib stay
# root's.
FROM scratch AS data
WORKDIR /data

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS runtime

ARG VERSION=0.0.0-dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="SessionLayer Agent" \
      org.opencontainers.image.description="Per-node outbound connector for the SessionLayer Zero-Trust SSH platform." \
      org.opencontainers.image.source="https://github.com/SessionLayer/Agent" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION"

ARG TARGETARCH
# --chmod because an artifact upload between workflow jobs drops the mode bits.
COPY --chmod=0755 dist/linux-${TARGETARCH}/sessionlayer-agent /usr/local/bin/sessionlayer-agent
# Owned by 65532, so an anonymous volume or a PVC without an fsGroup still lands
# writable for the runtime user.
COPY --from=data --chown=65532:65532 /data/ /var/lib/sessionlayer-agent/

VOLUME ["/var/lib/sessionlayer-agent"]

USER 65532:65532

ENTRYPOINT ["/usr/local/bin/sessionlayer-agent"]
