# Agent deployment assets

Container image, Kubernetes DaemonSet manifest, a hardened systemd unit for the
bare-metal and VM model, and Prometheus alert rules for the Agent's Tier-0
hardening and exit-code alerting. The systemd unit sets
`RestartPreventExitStatus=3 4`, which Kubernetes has no equivalent for - a
DaemonSet pod restarts on any exit code, so there the alert rules are what stop a
terminal identity outcome from becoming restart noise. See
`docs/installation/agent.md` in the
[Documentation](https://github.com/SessionLayer/Documentation) repo for the
hardening model, the read-only rootfs posture, and the exit-code contract these
assets implement.

## systemd

`systemd/sessionlayer-agent.service` runs `sessionlayer-agent run` with the
flags in `SESSIONLAYER_AGENT_ARGS` from `/etc/sessionlayer/agent.env`.
`systemd/agent.env.example` is a complete one to copy from. It passes
`--verify-self`, so the binary checks its own release signature and provenance
against the pinned trusted root before it does anything else, and it takes the
join credential from a file delivered as a systemd credential, never inline.

The container assets do not pass `--verify-self`. The `linux/amd64` image
carries the release binary itself, but a release publishes no `linux/arm64`
binary, so no release bundle covers the binary in the arm64 image. The image's
own signature and provenance are what cover what is in it: verify the digest,
then deploy the digest.

## Container image

`Dockerfile` compiles nothing. `scripts/release-build.sh` builds the binaries
inside a digest-pinned Rust build image, and `Dockerfile` copies them as they are
into `gcr.io/distroless/cc-debian12:nonroot`, which carries glibc, libgcc and
the CA roots and nothing else. A release's `linux/amd64` image carries the
release asset itself, and the release workflow checks both platforms' binaries
against the digests it built. The aarch64 binary is cross-compiled from amd64,
so neither architecture is built under emulation.

| Property | Value |
|---|---|
| Image | `ghcr.io/sessionlayer/agent:<tag>`; there is no `:latest` |
| Platforms | `linux/amd64`, `linux/arm64` |
| User | `65532:65532`, numeric so `runAsNonRoot` needs no `/etc/passwd` lookup |
| Writable path | `/var/lib/sessionlayer-agent`, declared as a `VOLUME` and owned by 65532 |
| Shell | none in the final layer |
| Ports | none; the Agent dials out |

Node host keys are root-only, so a root Agent that is compromised can read the
host key and impersonate the node. The image therefore has no `USER root` in its
final stage and no shell to regain one, and the binary refuses to start at
euid 0 regardless of how it is launched.

Build from the repository root, not from `deploy/`. The first command needs only
Docker and writes `dist/linux-amd64/sessionlayer-agent`; leave out `amd64` to
build both platforms:

```console
$ scripts/release-build.sh dist amd64
$ docker build -f deploy/Dockerfile -t sessionlayer/agent:dev .
$ docker run --rm sessionlayer/agent:dev --version
sessionlayer-agent 1.0.0-rc.2
component:      SessionLayer Agent
wire-protocol:  1.0 - 1.0  (N-1 window; contracts/wire/agent-gateway-v1.md)
grpc-contract:  sessionlayer.controlplane.v1  (vendored common.proto + agent.proto + handshake.proto)
```

The log goes to stdout, and is coloured only when stdout is a terminal. Under
`docker logs`, Kubernetes, journald or a log shipper it is plain text, so field
names grep as written:

```bash
docker logs sessionlayer-agent 2>&1 | grep 'node_name='
```

`CLICOLOR_FORCE=1` forces colour without a terminal, for a pager or viewer that
renders it, and `NO_COLOR=1` turns it off at a terminal. `CLICOLOR_FORCE` wins
when both are set.

### Running the published image

The release workflow publishes both platforms on a `v*` tag, signs the index and
every platform manifest with keyless cosign, and attaches an SPDX SBOM and SLSA
provenance. Set `TAG` to the release you deploy, then verify before you pull:

```bash
TAG=v1.0.0-rc.2

cosign verify \
  --certificate-identity-regexp '^https://github\.com/SessionLayer/Agent/\.github/workflows/release\.yml@refs/tags/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "ghcr.io/sessionlayer/agent:$TAG"

gh attestation verify "oci://ghcr.io/sessionlayer/agent:$TAG" \
  --repo SessionLayer/Agent \
  --signer-workflow SessionLayer/Agent/.github/workflows/release.yml \
  --source-ref "refs/tags/$TAG"

docker pull "ghcr.io/sessionlayer/agent:$TAG"
```

`--signer-workflow` and `--source-ref` are not optional. Without them
`gh attestation verify` accepts an attestation from any workflow in the
repository, which is a weaker claim than the one `cosign verify` above makes.
