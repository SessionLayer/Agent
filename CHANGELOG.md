# Changelog

Notable changes to the SessionLayer Agent, by release. Versions follow
[Semantic Versioning](https://semver.org/); release tags are `vX.Y.Z`.

## 1.0.0 (unreleased)

1.0.0 is the first stable release of the Agent. It speaks gRPC protocol `1.1`
to the Control Plane and wire protocol `1.0` to Gateways, both from Contracts
`v2.0.0`.

It is a fresh install. There is no upgrade from 0.0.x: an Agent enrolled with
0.0.x cannot talk to a 1.0 Control Plane, and joins the new deployment again
([No upgrade from 0.0.x](https://github.com/SessionLayer/Documentation/blob/main/docs/known-limitations.md#no-upgrade-from-00x)).
What 1.0 does not do is listed in
[Known limitations](https://github.com/SessionLayer/Documentation/blob/main/docs/known-limitations.md),
and which versions belong together in
[Compatibility and support](https://github.com/SessionLayer/Documentation/blob/main/docs/operations/compatibility.md).

### Summary

- **The command line is frozen** (#35). `run` and `verify` and their flags are
  settled: `--gateway-server-name` is required with `--gateway-endpoint`,
  `--no-require-ct` serves a private Sigstore, and `--join-token` is deprecated
  in favour of `--join-token-file`. `--version-json` has the shape of the
  Control Plane's `GET /v1/version` (#34).
- **Renewal.** `SIGHUP` renews the identity at once (#37), and a triggered
  renewal that fails transiently is retried (#44).
- **Protocols.** The Agent negotiates the gRPC version before enrolling or
  renewing, and exits `3` on a clone refusal (#39). Frames are bounded at the
  WebSocket header and protocol errors are answered with `ERROR` (#40);
  WebSocket Ping and Pong are tolerated in the preface and the dial-back
  handshake (#43); dial-back endpoints compare case-insensitively (#36).
- **Reconnects.** The Agent does not reconnect on a closed credential feed or a
  dropped stop signal (#45), and does not report the node unreachable for a
  renewal's reconnect (#49) or when it stops (#55).
- **Packaging.** The chart keeps the Agent identity on the node (#33). Release
  assets follow one naming scheme, releases go through a verified draft, and
  the chart is published to OCI (#38). The amd64 and arm64 binaries are built
  twice in a digest-pinned build image and must match, their glibc symbols stay
  within the runtime image's 2.36, and the image carries them as built (#60,
  #67). CI fails a chart whose rendered workload loses its pod hardening (#68).
- **Dependencies.** rustls is at 0.23.48 (#50), and the OpenTelemetry crates
  at 0.33 (#69). Logs carry no ANSI escapes unless stdout is a terminal (#48).

### Fixed in the release candidates

- **Dependencies moved for advisories and yanked releases** (1.0.0-rc.1).
  `serde_json` 1.0.157 for RUSTSEC-2026-0659 (#65); `serde` 1.0.230 (#72) and
  `ecdsa` 0.17.1 (#75), after 1.0.229 and 0.17.0 were yanked. SSH's
  `ecdsa-sha2-nistp521` hashes with SHA-512, which both `ecdsa` versions
  convert identically, so nothing the Agent signed or verified changes.
- **Joining through an issuer behind a private CA.** From 1.0.0-rc.2 the
  Control Plane can trust an OIDC workload issuer whose JWKS is served under a
  private CA, such as a self-managed Kubernetes API server
  (`sessionlayer.agent-join.oidc.tls.ca-file`). When the Control Plane cannot
  fetch the issuer's keys, the join fails as a transient error, exit status
  `1`, which is safe to retry. Before, an issuer that never answered made the
  join exit with status `4`, which means the identity needs repair.
- **The deploy documentation and example manifest** name the release they ship
  with, not `v0.0.2` (1.0.0-rc.2, #76).
