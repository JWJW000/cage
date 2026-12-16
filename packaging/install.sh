#!/usr/bin/env sh
set -eu

unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY CURL_HOME

REPO="${BASTION_REPO:-JWJW000/cage}"
VERSION="${BASTION_VERSION:-latest}"
if [ -n "${BASTION_INSTALL_DIR:-}" ]; then
  INSTALL_DIR="$BASTION_INSTALL_DIR"
elif [ -n "${HOME:-}" ]; then
  INSTALL_DIR="${HOME}/.local/bin"
else
  echo "Neither BASTION_INSTALL_DIR nor HOME is set" >&2
  exit 1
fi
case "$INSTALL_DIR" in
  -*) INSTALL_DIR="./${INSTALL_DIR}" ;;
esac

if [ "$(printf '%s\n' "$REPO" | wc -l)" -ne 1 ] || ! printf '%s\n' "$REPO" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' || printf '%s\n' "$REPO" | grep -Fq '..'; then
  echo "Invalid BASTION_REPO: $REPO" >&2
  exit 1
fi

if [ "$(printf '%s\n' "$VERSION" | wc -l)" -ne 1 ] || ! printf '%s\n' "$VERSION" | grep -Eq '^(latest|v?[0-9A-Za-z._-]+)$' || printf '%s\n' "$VERSION" | grep -Fq '..'; then
  echo "Invalid BASTION_VERSION: $VERSION" >&2
  exit 1
fi

if [ "$VERSION" != "latest" ]; then
  case "$VERSION" in
    v*) ;;
    *) VERSION="v${VERSION}" ;;
  esac
fi

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
      x86_64)        TARGET="x86_64-apple-darwin" ;;
      *) echo "Unsupported macOS arch: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  Linux)
    case "$ARCH" in
      x86_64)        TARGET="x86_64-unknown-linux-gnu" ;;
      aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
      *) echo "Unsupported Linux arch: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS" >&2
    exit 1
    ;;
esac

ASSET="bastion-${TARGET}.tar.gz"
if [ "$VERSION" = "latest" ]; then
  LATEST_URL="https://github.com/${REPO}/releases/latest"
  RESOLVED_URL="$(curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 --max-redirs 5 --noproxy '*' -fsSL -o /dev/null -w '%{url_effective}' "$LATEST_URL")"
  RESOLVED_URL_LC="$(printf '%s' "$RESOLVED_URL" | tr 'A-Z' 'a-z')"
  EXPECTED_PREFIX_LC="$(printf 'https://github.com/%s/releases/tag/' "$REPO" | tr 'A-Z' 'a-z')"
  case "$RESOLVED_URL_LC" in
    "${EXPECTED_PREFIX_LC}"*)
      RESOLVED_TAG="${RESOLVED_URL#*/releases/tag/}"
      RESOLVED_TAG="${RESOLVED_TAG%%[?#]*}"
      if [ "$RESOLVED_TAG" = "$RESOLVED_URL" ] || ! printf '%s\n' "$RESOLVED_TAG" | grep -Eq '^v?[0-9A-Za-z._-]+$' || printf '%s\n' "$RESOLVED_TAG" | grep -Fq '..'; then
        echo "Invalid resolved release tag: $RESOLVED_TAG" >&2
        exit 1
      fi
      URL="https://github.com/${REPO}/releases/download/${RESOLVED_TAG}/${ASSET}"
      ;;
    *)
      echo "Failed to resolve latest release tag from ${LATEST_URL}" >&2
      exit 1
      ;;
  esac
else
  URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"
fi

TMP_DIR="$(mktemp -d)"
STAGE_BIN=""
cleanup() {
  rm -rf -- "$TMP_DIR"
  if [ -n "$STAGE_BIN" ] && [ -e "$STAGE_BIN" ]; then
    rm -f -- "$STAGE_BIN"
  fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

echo "Downloading ${URL}..."
curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 --max-redirs 5 --noproxy '*' -fsSL "$URL" -o "${TMP_DIR}/${ASSET}"

if ! curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 --max-redirs 5 --noproxy '*' -fsSL "${URL}.sha256" -o "${TMP_DIR}/${ASSET}.sha256"; then
  echo "Failed to download required SHA256 checksum: ${URL}.sha256" >&2
  exit 1
fi

EXPECTED_SHA="$(head -n 1 "${TMP_DIR}/${ASSET}.sha256" | awk '{print $1}' | tr 'A-F' 'a-f')"
if ! printf '%s\n' "$EXPECTED_SHA" | grep -Eq '^[0-9a-f]{64}$'; then
  echo "Invalid SHA256 checksum format in ${ASSET}.sha256" >&2
  exit 1
fi

if command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}' | tr 'A-F' 'a-f')"
elif command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}' | tr 'A-F' 'a-f')"
elif command -v openssl >/dev/null 2>&1; then
  ACTUAL_SHA="$(openssl dgst -sha256 "${TMP_DIR}/${ASSET}" | awk '{print $NF}' | tr 'A-F' 'a-f')"
else
  echo "No SHA256 verification tool found" >&2
  exit 1
fi

if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
  echo "SHA256 mismatch for ${ASSET}: expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}" >&2
  exit 1
fi

tar --no-same-owner --no-same-permissions -xzf "${TMP_DIR}/${ASSET}" -C "$TMP_DIR" bastion
if [ ! -f "${TMP_DIR}/bastion" ] || [ -L "${TMP_DIR}/bastion" ]; then
  echo "Archive did not contain a regular bastion binary" >&2
  exit 1
fi

mkdir -p -- "$INSTALL_DIR"
if [ -d "${INSTALL_DIR}/bastion" ]; then
  echo "Cannot install: ${INSTALL_DIR}/bastion is an existing directory" >&2
  exit 1
fi
STAGE_BIN="$(mktemp "${INSTALL_DIR}/.bastion.XXXXXX")"
cp -- "${TMP_DIR}/bastion" "$STAGE_BIN"
chmod 755 -- "$STAGE_BIN"
mv -f -- "$STAGE_BIN" "${INSTALL_DIR}/bastion"
STAGE_BIN=""

echo "Installed bastion to ${INSTALL_DIR}/bastion"
echo "Run 'bastion hosts' or 'bastion ssh <target>' to get started."
