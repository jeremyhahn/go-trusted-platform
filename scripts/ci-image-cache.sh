#!/usr/bin/env bash
# ci-image-cache.sh v5 (ci-template v1.77, 2026-12-02, owner order 21:45Z via
# the Tenant Agent): on github.com the cache is ghcr.io, under the repository:
# ghcr.io/<owner>/<repo>/toolchain:<hash>-main (lower case). publish runs only
# in toolchain-image.yml, on a push to main, and logs in with the workflow's
# GITHUB_TOKEN (packages: write), passed as GHCR_TOKEN; no other credential.
# pull resolves the tag to its digest through the registry API with the job's
# GITHUB_TOKEN (packages: read), pulls the image BY DIGEST and tags it as
# `make -s toolchain-image`, so `make docker-build-toolchain` builds nothing.
# A miss, an unreachable registry or no GHCR_TOKEN exits 1 and the job builds
# the image itself (the first pull request that changes the toolchain inputs).
# The token reaches docker and curl on stdin only, never a command line.
# ci-image-cache.sh v4 (ruling 901, ci-template v1.45): publish runs
# scripts/ci-image-history.sh on the toolchain image after the trivy scan and
# before it logs in, and refuses the push when the image carries a private
# address in its history or config: a published image leaves the LAN.
# ci-image-cache.sh v3 (2026-11-16, owner ruling 742 (1), ci-template v1.42):
# publish scans the toolchain image it built with `trivy image` before the
# push and refuses the push on a fixed CRITICAL or HIGH finding, because
# ci.yml no longer runs trivy image (scans.yml does, on a schedule). The scan
# runs through scripts/in-toolchain-image.sh in the image itself, with the
# caller's IN_IMAGE_NETWORK (bridge, for the database).
# ci-image-cache.sh v2 (2026-11-08, Tenant Agent m2101 item 2): the
# namespace comes only from CI_IMAGE_NAMESPACE, the repository Actions
# variable; unset, the script stops.
# ci-image-cache.sh v1 (ci-template v1.30, fix 1 of the 72-hour CI evaluation):
# the toolchain image's registry cache. It ships beside ci.yml as
# scripts/ci-image-cache.sh.
#
#   ci-image-cache.sh pull                 before `make docker-build`: when the
#                                          daemon lacks the toolchain tag, pull it
#                                          from the forge registry and tag it locally
#   ci-image-cache.sh publish [make args]  on the release runner, on a push to main
#                                          only: build and push the toolchain image
#                                          when the registry lacks its tag
#
# The toolchain tag is `make -s toolchain-image`, <repo>-toolchain:<hash>, the
# hash of the Dockerfile, the tool pin file and every devcontainer module's
# go.mod and go.sum (ci-standard.md §9). The published name is
# <registry>/<namespace>/<repo>-toolchain:<hash>-main, so the image is built
# once per change to those files, by the release runner, and every other job
# and runner pulls it instead of building it. The registry is the forge's own,
# host[:port] from GITHUB_SERVER_URL, as in go-qrdb's scripts/ci-registry.sh;
# no address is written here. The namespace is CI_IMAGE_NAMESPACE, the
# repository Actions variable (v2: no default here), public for anonymous
# pull (ruling 217(4)); only the release
# runner writes there (rulings 169 and 173). On github.com both commands do
# nothing.
#
# pull exits 0 when the daemon holds the tag after it, and 1 otherwise; the
# caller runs `scripts/ci-image-cache.sh pull || true`, so a miss, an
# unreachable registry or a failed pull falls back to the local build, never to
# a red job. A pulled image keeps its digest in the log.
#
# publish reads the release runner's credential contract (ruling 173):
# RELEASE_REGISTRY, which must be this forge's registry, RELEASE_REGISTRY_USER
# and RELEASE_REGISTRY_TOKEN. No credential value is printed or put on a
# command line: docker reads the token on stdin, into a private DOCKER_CONFIG
# that is removed on exit. A pull logs in with nothing, through an empty
# DOCKER_CONFIG.
set -euo pipefail

die() { echo "ci-image-cache: $*" >&2; exit 1; }

# v5: the github.com path, ghcr.io under the repository. It exits; the forge
# path below never runs on github.com.
ghcr() {
  local local_tag repo path tag ref tok digest
  local_tag=$(make -s toolchain-image) || die "make -s toolchain-image failed"
  case $local_tag in
    *:*) ;;
    *) die "make -s toolchain-image printed '$local_tag', not <name>:<tag>" ;;
  esac
  repo=${GITHUB_REPOSITORY:-}
  [ -n "$repo" ] || die "GITHUB_REPOSITORY is not set"
  path="$(printf '%s' "$repo" | tr '[:upper:]' '[:lower:]')/toolchain"
  tag="${local_tag##*:}-main"
  ref="ghcr.io/$path:$tag"
  cfg=$(mktemp -d)
  trap 'rm -f "$cfg/config.json"; rmdir "$cfg" 2>/dev/null || true' EXIT
  case ${1:-} in
    pull)
      if docker image inspect "$local_tag" >/dev/null 2>&1; then
        echo "ci-image-cache: the daemon holds $local_tag; no pull"
        exit 0
      fi
      if [ -z "${GHCR_TOKEN:-}" ]; then
        echo "ci-image-cache: no GHCR_TOKEN (the job's GITHUB_TOKEN); the job builds $local_tag"
        exit 1
      fi
      # The registry's pull token for this path, from the job token on stdin.
      tok=$(printf 'user = "x-access-token:%s"\n' "$GHCR_TOKEN" \
        | curl -fsS --max-time 20 -K - "https://ghcr.io/token?scope=repository:$path:pull" 2>/dev/null \
        | sed -n 's/.*"token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p') || tok=''
      if [ -z "$tok" ]; then
        echo "ci-image-cache: ghcr.io gave no pull token for $path; the job builds $local_tag"
        exit 1
      fi
      digest=$(printf 'header = "Authorization: Bearer %s"\n' "$tok" \
        | curl -fsSI --max-time 20 -K - \
            -H 'Accept: application/vnd.oci.image.index.v1+json' \
            -H 'Accept: application/vnd.docker.distribution.manifest.list.v2+json' \
            -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
            -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' \
            "https://ghcr.io/v2/$path/manifests/$tag" 2>/dev/null \
        | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest:[[:space:]]*//p') || digest=''
      unset tok
      case $digest in
        sha256:[0-9a-f]*) [ ${#digest} = 71 ] || digest='' ;;
        *) digest='' ;;
      esac
      if [ -z "$digest" ]; then
        echo "ci-image-cache: $ref is not in ghcr.io (or the lookup failed); the job builds $local_tag"
        exit 1
      fi
      printf '%s' "$GHCR_TOKEN" | DOCKER_CONFIG=$cfg docker login ghcr.io -u x-access-token --password-stdin >/dev/null 2>&1 \
        || { echo "ci-image-cache: the ghcr.io login failed; the job builds $local_tag"; exit 1; }
      if ! DOCKER_CONFIG=$cfg docker pull -q "ghcr.io/$path@$digest" >/dev/null 2>&1; then
        echo "ci-image-cache: the pull of ghcr.io/$path@$digest failed; the job builds $local_tag"
        exit 1
      fi
      docker tag "ghcr.io/$path@$digest" "$local_tag"
      docker image rm "ghcr.io/$path@$digest" >/dev/null 2>&1 || true   # untags only
      echo "ci-image-cache: pulled ghcr.io/$path@$digest ($tag) as $local_tag"
      exit 0
      ;;
    publish)
      shift
      [ "${GITHUB_EVENT_NAME:-}" = push ] || [ "${GITHUB_EVENT_NAME:-}" = workflow_dispatch ] \
        || die "publish runs on a push to main or a dispatch on main only"
      [ "${GITHUB_REF:-}" = refs/heads/main ] || die "publish runs on main only"
      [ -n "${GHCR_TOKEN:-}" ] || die "GHCR_TOKEN is not set (toolchain-image.yml passes the workflow GITHUB_TOKEN)"
      printf '%s' "$GHCR_TOKEN" | DOCKER_CONFIG=$cfg docker login ghcr.io -u x-access-token --password-stdin >/dev/null
      if DOCKER_CONFIG=$cfg docker manifest inspect "$ref" >/dev/null 2>&1; then
        echo "ci-image-cache: ghcr.io holds $ref; nothing to publish"
        exit 0
      fi
      make docker-build-toolchain "$@"
      local tar=toolchain-image.tar
      docker save -o "$tar" "$local_tag"
      if ! scripts/in-toolchain-image.sh "$local_tag" \
          trivy image --input "$tar" --ignore-unfixed --skip-dirs /opt/go/mod --severity CRITICAL,HIGH --exit-code 1; then
        rm -f "$tar"
        die "trivy image found a fixed CRITICAL or HIGH vulnerability in $local_tag; refusing the push"
      fi
      rm -f "$tar"
      scripts/ci-image-history.sh "$local_tag" \
        || die "$local_tag carries a private address in its history or config; refusing the push"
      docker tag "$local_tag" "$ref"
      DOCKER_CONFIG=$cfg docker push -q "$ref" >/dev/null || die "the registry refused the push of $ref; the repository's GITHUB_TOKEN needs write access to this package (package settings, Actions access)"
      digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$ref" 2>/dev/null || echo unknown)
      docker image rm "$ref" >/dev/null 2>&1 || true
      echo "ci-image-cache: published $local_tag as $digest"
      echo "::notice title=toolchain-image::$digest"
      exit 0
      ;;
    *)
      die "usage: ci-image-cache.sh pull | publish [make args]"
      ;;
  esac
}

case ${GITHUB_SERVER_URL:-} in
  '') echo "ci-image-cache: no forge on this host; nothing to do"; exit 0 ;;
  https://github.com) ghcr "$@" ;;
esac
host=${GITHUB_SERVER_URL#*://}
host=${host%%/*}
ns=${CI_IMAGE_NAMESPACE:-}
[ -n "$ns" ] || die "CI_IMAGE_NAMESPACE is not set (the repository Actions variable)"

local_tag=$(make -s toolchain-image) || die "make -s toolchain-image failed"
case $local_tag in
  *:*) ;;
  *) die "make -s toolchain-image printed '$local_tag', not <name>:<tag>" ;;
esac
remote="$host/$ns/$local_tag-main"

cfg=$(mktemp -d)
cleanup() { rm -f "$cfg/config.json"; rmdir "$cfg" 2>/dev/null || true; }
trap cleanup EXIT

case ${1:-} in
  pull)
    if docker image inspect "$local_tag" >/dev/null 2>&1; then
      echo "ci-image-cache: the daemon holds $local_tag; no pull"
      exit 0
    fi
    if ! DOCKER_CONFIG=$cfg docker pull -q "$remote" >/dev/null 2>&1; then
      echo "ci-image-cache: $remote is not in the registry (or the pull failed); the job builds it"
      exit 1
    fi
    digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$remote" 2>/dev/null || echo unknown)
    docker tag "$remote" "$local_tag"
    docker image rm "$remote" >/dev/null 2>&1 || true   # untags only; $local_tag keeps the image
    echo "ci-image-cache: pulled $digest as $local_tag"
    ;;
  publish)
    shift
    [ "${GITHUB_EVENT_NAME:-}" = push ] && [ "${GITHUB_REF:-}" = refs/heads/main ] \
      || die "publish runs on a push to main only"
    [ -n "${RELEASE_REGISTRY_USER:-}" ] || die "RELEASE_REGISTRY_USER is not set (the release runner's env file exports it)"
    [ -n "${RELEASE_REGISTRY_TOKEN:-}" ] || die "RELEASE_REGISTRY_TOKEN is not set (the release runner's env file exports it)"
    [ "${RELEASE_REGISTRY:-$host}" = "$host" ] || die "RELEASE_REGISTRY is not this forge's registry; refusing the push"
    if DOCKER_CONFIG=$cfg docker manifest inspect "$remote" >/dev/null 2>&1; then
      echo "ci-image-cache: the registry holds $remote; nothing to publish"
      exit 0
    fi
    make docker-build-toolchain "$@"
    tar=toolchain-image.tar
    trap 'cleanup; rm -f "$tar"' EXIT
    docker save -o "$tar" "$local_tag"
    scripts/in-toolchain-image.sh "$local_tag" \
      trivy image --input "$tar" --ignore-unfixed --skip-dirs /opt/go/mod --severity CRITICAL,HIGH --exit-code 1 \
      || die "trivy image found a fixed CRITICAL or HIGH vulnerability in $local_tag; refusing the push"
    rm -f "$tar"
    scripts/ci-image-history.sh "$local_tag" \
      || die "$local_tag carries a private address in its history or config; refusing the push"
    printf '%s' "$RELEASE_REGISTRY_TOKEN" | DOCKER_CONFIG=$cfg docker login "$host" -u "$RELEASE_REGISTRY_USER" --password-stdin >/dev/null
    docker tag "$local_tag" "$remote"
    DOCKER_CONFIG=$cfg docker push -q "$remote" >/dev/null
    digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$remote" 2>/dev/null || echo unknown)
    docker image rm "$remote" >/dev/null 2>&1 || true
    echo "ci-image-cache: published $local_tag as $digest"
    ;;
  *)
    die "usage: ci-image-cache.sh pull | publish [make args]"
    ;;
esac
