# The image the Docker end-to-end tests (tests/docker_e2e.rs, tests/splice_e2e.rs)
# run the agent binary in. Nothing builds this file: the tests read the base from
# the FROM line below: ubuntu:rolling, pinned by the digest of the tag's
# multi-platform index and pulled from the project's mirror,
# ghcr.io/sessionlayer/mirror, so a moved tag cannot change what the tests run. To
# move it, add the new digest to Gateway's .github/mirror-images.txt first.
FROM ghcr.io/sessionlayer/mirror:ubuntu-rolling-29ac5e68db83@sha256:29ac5e68db830ab61b7d77c1ffdb78c73f0631de88a5d77bf4399868f64f38dd
