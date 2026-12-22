#!/usr/bin/env bash
# Register (or reconfigure) a GitHub Actions self-hosted macOS runner that
# answers the sudo-secretspec CI label `xcode-27`.
#
# Run this ON THE MAC that should execute the macos job. Do not paste the
# registration token into chat — this script mints it with your local `gh`.
#
# Prerequisites:
#   - macOS (Apple Silicon or Intel)
#   - `gh` logged in with admin on frdminc/sudo-secretspec
#       gh auth login
#       gh auth status
#   - curl, tar, and enough disk for ~200 MiB under RUNNER_DIR
#
# Usage:
#   bash scripts/register-xcode-27-runner.sh
#   bash scripts/register-xcode-27-runner.sh --start
#   RUNNER_DIR=~/actions-runner REPO=frdminc/sudo-secretspec bash scripts/register-xcode-27-runner.sh --start
#
# After it prints Idle under Actions → Runners, reply to the agent: runner idle

set -euo pipefail

REPO="${REPO:-frdminc/sudo-secretspec}"
LABEL="${LABEL:-xcode-27}"
RUNNER_DIR="${RUNNER_DIR:-$HOME/actions-runner-xcode-27}"
RUNNER_NAME="${RUNNER_NAME:-$(hostname -s)-xcode-27}"
START=0

for arg in "$@"; do
  case "$arg" in
    --start) START=1 ;;
    -h|--help)
      sed -n '2,25p' "$0"
      exit 0
      ;;
    *)
      echo "unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "this script is for macOS; uname=$(uname -s)" >&2
  exit 1
fi

if ! command -v gh >/dev/null 2>&1; then
  echo "gh is required. Install: brew install gh && gh auth login" >&2
  exit 1
fi

if ! gh auth status -h github.com >/dev/null 2>&1; then
  echo "gh is not logged in for github.com. Run: gh auth login" >&2
  exit 1
fi

arch="$(uname -m)"
case "$arch" in
  arm64) runner_arch=osx-arm64; label_arch=ARM64 ;;
  x86_64) runner_arch=osx-x64; label_arch=X64 ;;
  *)
    echo "unsupported macOS arch: $arch" >&2
    exit 1
    ;;
esac

echo "==> checking access to $REPO"
if ! gh api "repos/$REPO" --jq .full_name >/dev/null; then
  echo "cannot read $REPO with this gh login" >&2
  exit 1
fi

echo "==> minting a registration token (stays on this machine)"
token="$(gh api -X POST "repos/$REPO/actions/runners/registration-token" --jq .token)"
if [[ -z "$token" || "$token" == "null" ]]; then
  echo "failed to mint a registration token; need repo/org admin on $REPO" >&2
  exit 1
fi

echo "==> resolving latest actions/runner release for $runner_arch"
version="$(gh api repos/actions/runner/releases/latest --jq .tag_name | sed 's/^v//')"
asset="actions-runner-${runner_arch}-${version}.tar.gz"
url="https://github.com/actions/runner/releases/download/v${version}/${asset}"

mkdir -p "$RUNNER_DIR"
cd "$RUNNER_DIR"

if [[ ! -x ./config.sh ]]; then
  echo "==> downloading $asset"
  curl -fsSL -o "$asset" "$url"
  tar xzf "$asset"
  rm -f "$asset"
fi

if [[ -f .runner ]]; then
  echo "==> existing runner config found; removing it before re-registering"
  # Best-effort remove; ignore failure if the runner was already deleted in GitHub.
  ./config.sh remove --token "$token" >/dev/null 2>&1 || true
  # Mint a fresh token after remove (tokens are one-shot).
  token="$(gh api -X POST "repos/$REPO/actions/runners/registration-token" --jq .token)"
fi

echo "==> configuring runner name=$RUNNER_NAME labels=$LABEL,self-hosted,macOS,$label_arch"
./config.sh \
  --url "https://github.com/$REPO" \
  --token "$token" \
  --name "$RUNNER_NAME" \
  --labels "$LABEL,self-hosted,macOS,$label_arch" \
  --work "_work" \
  --unattended \
  --replace

unset token

echo
echo "Registered. Expected labels include: $LABEL"
echo "Confirm Idle at: https://github.com/$REPO/settings/actions/runners"
echo

if [[ "$START" -eq 1 ]]; then
  echo "==> starting runner in the foreground (Ctrl-C stops it)"
  echo "    for a launchd service later: cd $RUNNER_DIR && ./svc.sh install && ./svc.sh start"
  exec ./run.sh
fi

cat <<EOF
Start it when ready:

  cd $RUNNER_DIR
  ./run.sh

Or install as a service:

  cd $RUNNER_DIR
  ./svc.sh install
  ./svc.sh start

Then tell the cloud agent: runner idle
EOF
