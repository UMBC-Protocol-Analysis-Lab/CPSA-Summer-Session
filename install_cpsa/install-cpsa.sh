#!/usr/bin/env bash
# Installs Haskell (GHC + cabal via GHCup) and CPSA 4 on Linux and macOS.
# Usage: ./install-cpsa.sh
set -euo pipefail

log() { printf '\n==> %s\n' "$*"; }

SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
fi

OS="$(uname -s)"

# ---------------------------------------------------------------------------
# 1. System prerequisites (compiler toolchain, GMP, etc. needed by GHC)
# ---------------------------------------------------------------------------
install_prereqs_linux() {
  if command -v apt-get >/dev/null 2>&1; then
    $SUDO apt-get update
    $SUDO apt-get install -y build-essential curl libffi-dev libgmp-dev \
      libncurses-dev libtinfo-dev pkg-config xz-utils zlib1g-dev git
  elif command -v dnf >/dev/null 2>&1; then
    $SUDO dnf install -y gcc gcc-c++ make curl gmp-devel libffi-devel \
      ncurses-devel xz zlib-devel git perl
  elif command -v yum >/dev/null 2>&1; then
    $SUDO yum install -y gcc gcc-c++ make curl gmp-devel libffi-devel \
      ncurses-devel xz zlib-devel git perl
  elif command -v pacman >/dev/null 2>&1; then
    $SUDO pacman -Sy --needed --noconfirm base-devel curl gmp libffi \
      ncurses xz zlib git
  elif command -v zypper >/dev/null 2>&1; then
    $SUDO zypper --non-interactive install gcc gcc-c++ make curl gmp-devel \
      libffi-devel ncurses-devel xz zlib-devel git
  elif command -v apk >/dev/null 2>&1; then
    $SUDO apk add --no-cache build-base curl gmp-dev libffi-dev ncurses-dev \
      xz zlib-dev git bash
  else
    echo "Unsupported package manager. Install gcc, make, curl, gmp, libffi," >&2
    echo "ncurses and zlib development packages manually, then re-run." >&2
    exit 1
  fi
}

install_prereqs_macos() {
  if ! xcode-select -p >/dev/null 2>&1; then
    log "Installing Xcode Command Line Tools (a dialog may appear)..."
    xcode-select --install || true
    until xcode-select -p >/dev/null 2>&1; do sleep 5; done
  fi
  # Homebrew is optional; GHCup works without it on macOS.
}

log "Installing system prerequisites for $OS"
case "$OS" in
  Linux)  install_prereqs_linux ;;
  Darwin) install_prereqs_macos ;;
  *) echo "Unsupported OS: $OS (use install-cpsa.ps1 on Windows)" >&2; exit 1 ;;
esac

# ---------------------------------------------------------------------------
# 2. GHCup -> GHC + cabal
# ---------------------------------------------------------------------------
if ! command -v ghcup >/dev/null 2>&1 && [ ! -x "$HOME/.ghcup/bin/ghcup" ]; then
  log "Installing GHCup (GHC + cabal-install)"
  export BOOTSTRAP_HASKELL_NONINTERACTIVE=1
  export BOOTSTRAP_HASKELL_INSTALL_NO_STACK=1
  export BOOTSTRAP_HASKELL_ADJUST_BASHRC=P   # let GHCup update shell profile
  curl --proto '=https' --tlsv1.2 -sSf https://get-ghcup.haskell.org | sh
else
  log "GHCup already installed"
fi

# Make ghcup/ghc/cabal available in this shell
# shellcheck disable=SC1091
[ -f "$HOME/.ghcup/env" ] && . "$HOME/.ghcup/env"
export PATH="$HOME/.ghcup/bin:$HOME/.cabal/bin:$HOME/.local/bin:$PATH"

if ! command -v ghc >/dev/null 2>&1; then
  log "Installing recommended GHC and cabal via GHCup"
  ghcup install ghc --set recommended
  ghcup install cabal --set recommended
fi

log "GHC:   $(ghc --version)"
log "cabal: $(cabal --version | head -n1)"

# ---------------------------------------------------------------------------
# 3. CPSA 4 from Hackage
# ---------------------------------------------------------------------------
log "Installing CPSA from Hackage"
cabal update
cabal install cpsa --overwrite-policy=always

# ---------------------------------------------------------------------------
# 4. Verify
# ---------------------------------------------------------------------------
log "Verifying installation"
if command -v cpsa4 >/dev/null 2>&1; then
  cpsa4 --version || true
else
  echo "cpsa4 is not on PATH yet. Open a new terminal, or run:"
  echo "  export PATH=\"\$HOME/.cabal/bin:\$HOME/.local/bin:\$PATH\""
fi

cat <<'EOF'

Done. Typical CPSA4 workflow:
  cpsa4 protocol.scm -o protocol.txt
  cpsagraph protocol.txt -o protocol.xhtml     # (cpsa4graph in some versions)

If commands are not found, open a new terminal so your PATH updates apply.
EOF
