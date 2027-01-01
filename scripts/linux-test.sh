#!/bin/bash
# Run from Windows (Git Bash) in the repository root: copies the whole repository
# (without target or .git) to ~/akc7-root in WSL and runs checks and tests there.
# Usage: bash scripts/linux-test.sh [cargo test arguments]
set -o pipefail

if [ "${1:-}" = "--inner" ]; then
  shift
  if [ "$#" -eq 1 ] && [ "$1" = "." ]; then
    shift
  fi
  set -o pipefail
  export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
  expected="$(cd ~/akc7-root && pwd -P)" || exit 1
  if [ "$(pwd -P)" != "$expected" ]; then
    echo "error: cargo test must run in $expected, not $(pwd -P)" >&2
    exit 1
  fi
  daemon_pids() {
    me="$(id -un)"
    ps -eo pid=,user=,args= | while read -r pid user args; do
      if [ "$user" = "$me" ]; then
        case " $args " in
          *"akc daemon "*) echo "$pid" ;;
        esac
      fi
    done
  }
  baseline="$(mktemp)"
  daemon_pids > "$baseline"
  cargo fmt --check &&
  cargo clippy -q --all-targets -- -D warnings && echo "clippy ok" &&
  timeout 300 cargo test "$@" 2>&1 &&
  AKC="$HOME/akc7-root/target/debug/akc" bash test/test.sh 2>&1
  code=$?
  left=()
  for pid in $(daemon_pids); do
    grep -qx "$pid" "$baseline" || left+=("$pid")
  done
  echo "daemons left: ${#left[@]}"
  if [ "${#left[@]}" -gt 0 ]; then
    kill "${left[@]}" 2>/dev/null || true
  fi
  rm -f "$baseline"
  exit $code
fi

cd "$(dirname "$0")/.." || exit 1
tar --exclude=target --exclude=.git -cf - . | wsl.exe -d Ubuntu -- bash -lc "mkdir -p ~/akc7-root && cd ~/akc7-root && rm -rf src tests test scripts docs prototypes Cargo.toml Cargo.lock Dockerfile README.md CHANGELOG.md LICENSE .gitignore .dockerignore RESULTS.md && tar xf - && exec bash scripts/linux-test.sh --inner $*"
