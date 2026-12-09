#!/usr/bin/env bash
# Standard Podman workspace for ARTEX-BaaRai: ONE image
# (localhost/artex-baarai:workspace, from Containerfile.workspace) used for
# developing, modifying, testing, and validating this project. The checkout
# is bind-mounted at /workspace, so edits on the host are visible inside the
# container immediately and vice versa. Go/npm caches persist in named
# volumes across runs.
#
#   scripts/podman-workspace.sh build            # build the standard image
#   scripts/podman-workspace.sh shell            # interactive shell in /workspace
#   scripts/podman-workspace.sh test [go test args...]   # default: ./... (DB tests skip without a DSN)
#   scripts/podman-workspace.sh run -- <command> # arbitrary command in the image
#
# For PR work inside the container, mount credentials read-only yourself, e.g.:
#   scripts/podman-workspace.sh run -- -v "$HOME/.ssh:/root/.ssh:ro" -- gh ...
# (the gh/git configuration stays host-side by default; nothing is baked in).
set -euo pipefail

IMAGE="${ARTEX_WORKSPACE_IMAGE:-localhost/artex-baarai:workspace}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
    echo "usage: $0 build | shell | test [args...] | run -- <cmd...>" >&2
    exit 2
}

run_container() {
    # Named cache volumes keep module downloads between runs; /workspace is
    # the bind-mounted checkout.
    podman run --rm -it \
        -v "$ROOT:/workspace" \
        -v artex-baarai-go-cache:/root/.cache/go-build \
        -v artex-baarai-npm-cache:/root/.npm \
        -w /workspace \
        "$IMAGE" "$@"
}

cmd="${1:-}"
case "$cmd" in
  build)
    podman build -f "$ROOT/Containerfile.workspace" -t "$IMAGE" "$ROOT"
    ;;
  shell)
    run_container bash
    ;;
  test)
    shift
    if [ "$#" -eq 0 ]; then
      set -- ./...
    fi
    run_container go test "$@"
    ;;
  run)
    shift
    [ "${1:-}" = "--" ] && shift
    [ "$#" -gt 0 ] || usage
    run_container "$@"
    ;;
  ""|-h|--help)
    usage
    ;;
  *)
    echo "unknown command: $cmd" >&2
    usage
    ;;
esac
