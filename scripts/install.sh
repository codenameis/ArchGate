#!/usr/bin/env sh
set -eu

REPO="codenameis/ArchGate"
VERSION="latest"
INSTALL_DIR="${HOME}/.local/bin"
FROM_SOURCE=0
WITH_TOOLS=0
FULL_SCAN=0

usage() {
    cat <<'EOF'
Install ArchGate CLI (and optional companion harness tools).

Usage:
  install.sh [OPTIONS]

Options:
  --version <TAG>       Release version tag (e.g. v0.1.0). Default: latest
  --install-dir <DIR>   Destination bin directory. Default: ~/.local/bin
  --from-source         Build via `cargo install --locked` instead of release binary
  --with-tools          Also install just, ast-grep, cargo-nextest, cargo-mutants, cargo-deny, rust-analyzer
  --full-scan           Print shell exports for global always-full-scan mode (ARCHGATE_FULL_SCAN=1)
  -h, --help            Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] || { printf 'error: --version requires a value\n' >&2; exit 1; }
            VERSION="$2"
            shift 2
            ;;
        --install-dir)
            [ "$#" -ge 2 ] || { printf 'error: --install-dir requires a value\n' >&2; exit 1; }
            INSTALL_DIR="$2"
            shift 2
            ;;
        --from-source)
            FROM_SOURCE=1
            shift
            ;;
        --with-tools)
            WITH_TOOLS=1
            shift
            ;;
        --full-scan)
            FULL_SCAN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'error: unknown option: %s\n' "$1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"
    case "${os}:${arch}" in
        Linux:x86_64)
            printf 'x86_64-unknown-linux-gnu'
            ;;
        Darwin:arm64|Darwin:aarch64)
            printf 'aarch64-apple-darwin'
            ;;
        Darwin:x86_64)
            printf 'x86_64-apple-darwin'
            ;;
        *)
            printf 'error: no prebuilt release binary for %s/%s; re-run with --from-source\n' "$os" "$arch" >&2
            exit 1
            ;;
    esac
}

compute_sha256() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print tolower($1)}'
    else
        printf 'error: sha256sum or shasum is required to verify download integrity\n' >&2
        exit 1
    fi
}

fetch_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -H "User-Agent: ArchGate-Installer" -o "$dest" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" --header="User-Agent: ArchGate-Installer" "$url"
    else
        printf 'error: curl or wget is required\n' >&2
        exit 1
    fi
}

if [ "$FROM_SOURCE" -eq 1 ]; then
    command -v cargo >/dev/null 2>&1 || {
        printf 'error: cargo is required for --from-source installation\n' >&2
        exit 1
    }
    if [ -f "Cargo.toml" ] && grep -Eq '^name[[:space:]]*=[[:space:]]*"archgate"' Cargo.toml; then
        printf 'Installing archgate from local source checkout...\n'
        cargo install --locked --path .
    else
        printf 'Installing archgate from https://github.com/%s...\n' "$REPO"
        cargo install --locked --git "https://github.com/$REPO"
    fi
else
    TARGET="$(detect_target)"
    if [ "$VERSION" = "latest" ]; then
        TMP_META="$(mktemp -d)"
        fetch_file "https://api.github.com/repos/$REPO/releases/latest" "$TMP_META/latest.json"
        TAG="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP_META/latest.json" | head -n 1)"
        rm -rf "$TMP_META"
        [ -n "$TAG" ] || {
            printf 'error: failed to resolve latest release tag\n' >&2
            exit 1
        }
    else
        case "$VERSION" in
            v*) TAG="$VERSION" ;;
            *) TAG="v$VERSION" ;;
        esac
    fi

    ASSET="archgate-${TAG}-${TARGET}.tar.gz"
    BASE_URL="https://github.com/$REPO/releases/download/$TAG"
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

    printf 'Downloading %s (%s)...\n' "$ASSET" "$TAG"
    fetch_file "$BASE_URL/$ASSET" "$TMP_DIR/$ASSET"
    fetch_file "$BASE_URL/SHA256SUMS.txt" "$TMP_DIR/SHA256SUMS.txt"

    EXPECTED_HASH="$(awk -v asset="$ASSET" '
        $2 == asset || $2 == "*" asset { print tolower($1); exit }
    ' "$TMP_DIR/SHA256SUMS.txt")"

    [ -n "$EXPECTED_HASH" ] || {
        printf 'error: SHA-256 entry for %s missing in SHA256SUMS.txt\n' "$ASSET" >&2
        exit 1
    }

    ACTUAL_HASH="$(compute_sha256 "$TMP_DIR/$ASSET")"
    [ "$ACTUAL_HASH" = "$EXPECTED_HASH" ] || {
        printf 'error: SHA-256 mismatch for %s (expected %s, got %s)\n' "$ASSET" "$EXPECTED_HASH" "$ACTUAL_HASH" >&2
        exit 1
    }
    printf 'Verified SHA-256 checksum (%s).\n' "$ACTUAL_HASH"

    mkdir -p "$TMP_DIR/extracted" "$INSTALL_DIR"
    tar -xzf "$TMP_DIR/$ASSET" -C "$TMP_DIR/extracted"
    BIN_SRC="$(find "$TMP_DIR/extracted" -type f -name archgate | head -n 1)"
    [ -n "$BIN_SRC" ] || {
        printf 'error: archgate binary not found inside %s\n' "$ASSET" >&2
        exit 1
    }

    cp "$BIN_SRC" "$INSTALL_DIR/archgate"
    chmod 0755 "$INSTALL_DIR/archgate"
    printf 'Installed: %s/archgate\n' "$INSTALL_DIR"
    "$INSTALL_DIR/archgate" --version

    case ":${PATH}:" in
        *":${INSTALL_DIR}:"*) ;;
        *) printf 'Note: add %s to your PATH (e.g., export PATH="%s:$PATH")\n' "$INSTALL_DIR" "$INSTALL_DIR" ;;
    esac
fi

if [ "$WITH_TOOLS" -eq 1 ]; then
    command -v cargo >/dev/null 2>&1 || {
        printf 'error: cargo is required for --with-tools\n' >&2
        exit 1
    }
    printf 'Installing companion tools (just, ast-grep, cargo-nextest, cargo-mutants, cargo-deny, rust-analyzer)...\n'
    cargo install --locked just ast-grep cargo-nextest cargo-mutants cargo-deny
    if command -v rustup >/dev/null 2>&1; then
        rustup component add rust-analyzer
    fi
fi

if [ "$FULL_SCAN" -eq 1 ]; then
    BIN_PATH="${INSTALL_DIR}/archgate"
    if [ "$FROM_SOURCE" -eq 1 ] && command -v archgate >/dev/null 2>&1; then
        BIN_PATH="$(command -v archgate)"
    fi
    printf '\nAdd the following lines to your shell profile (~/.bashrc, ~/.zshrc, or ~/.profile):\n'
    printf '  export ARCHGATE_FULL_SCAN=1\n'
    printf '  export ARCHGATE_BIN="%s"\n' "$BIN_PATH"
fi
