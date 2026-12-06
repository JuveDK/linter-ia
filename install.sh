#!/usr/bin/env sh
set -eu

REPO="JuveDK/linter-ia"
INSTALL_DIR="${ASMLINT_INSTALL_DIR:-$HOME/.local/bin}"
BIN_PATH="$INSTALL_DIR/asmlint"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64|amd64) ASSET="asmlint-linux-x86_64" ;;
      *) ASSET="" ;;
    esac
    ;;
  Darwin)
    case "$ARCH" in
      x86_64) ASSET="asmlint-macos-x86_64" ;;
      arm64|aarch64) ASSET="asmlint-macos-aarch64" ;;
      *) ASSET="" ;;
    esac
    ;;
  *)
    ASSET=""
    ;;
esac

mkdir -p "$INSTALL_DIR"
INSTALLED=0

if [ -n "$ASSET" ]; then
  RELEASE_URL="https://github.com/$REPO/releases/latest/download/$ASSET"
  SUMS_URL="https://github.com/$REPO/releases/latest/download/SHA256SUMS.txt"
  TMP_BIN="$(mktemp)"
  TMP_SUMS="$(mktemp)"
  cleanup() {
    rm -f "$TMP_BIN" "$TMP_SUMS"
  }
  trap cleanup EXIT INT TERM

  echo "==> Descargando $ASSET desde GitHub Releases..."
  if curl -fsSL "$RELEASE_URL" -o "$TMP_BIN" && [ -s "$TMP_BIN" ]; then
    if curl -fsSL "$SUMS_URL" -o "$TMP_SUMS" 2>/dev/null; then
      EXPECTED="$(grep " $ASSET\$" "$TMP_SUMS" | awk '{print $1}' | head -n 1 || true)"
      if [ -n "$EXPECTED" ]; then
        if command -v sha256sum >/dev/null 2>&1; then
          ACTUAL="$(sha256sum "$TMP_BIN" | awk '{print $1}')"
        elif command -v shasum >/dev/null 2>&1; then
          ACTUAL="$(shasum -a 256 "$TMP_BIN" | awk '{print $1}')"
        else
          ACTUAL="$EXPECTED"
        fi
        if [ "$ACTUAL" != "$EXPECTED" ]; then
          echo "ERROR: SHA-256 mismatch ($ACTUAL != $EXPECTED)" >&2
          exit 1
        fi
        echo "    SHA-256 verificado: $ACTUAL"
      fi
    fi
    chmod +x "$TMP_BIN"
    mv "$TMP_BIN" "$BIN_PATH"
    INSTALLED=1
    echo "    Instalado en: $BIN_PATH"
  fi
fi

if [ "$INSTALLED" -eq 0 ]; then
  if command -v cargo >/dev/null 2>&1; then
    echo "==> Compilando desde fuente con cargo install --git..."
    cargo install --git "https://github.com/$REPO.git" --locked
    INSTALLED=1
  else
    echo "ERROR: No hay binario precompilado disponible para $OS/$ARCH y cargo no está instalado." >&2
    exit 1
  fi
fi

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    echo "Nota: agrega '$INSTALL_DIR' a tu PATH:"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac

echo "==> Listo. Ejecuta: asmlint --help"
