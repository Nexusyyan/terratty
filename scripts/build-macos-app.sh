#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_NAME="TerraTTY"
BIN_NAME="terratty"
DIST_DIR="${ROOT_DIR}/dist"
APP_BUNDLE="${DIST_DIR}/${APP_NAME}.app"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"

echo "[build-macos-app] Building release binary (${BIN_NAME})..."
cargo build --release --locked --manifest-path "${ROOT_DIR}/Cargo.toml" -p terratty-app --bin "${BIN_NAME}"

echo "[build-macos-app] Assembling ${APP_BUNDLE}..."
rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}"

cp "${ROOT_DIR}/target/release/${BIN_NAME}" "${MACOS_DIR}/${BIN_NAME}"
chmod +x "${MACOS_DIR}/${BIN_NAME}"
cp "${ROOT_DIR}/assets/bundle/Info.plist" "${CONTENTS_DIR}/Info.plist"

ICON_PNG="${ROOT_DIR}/assets/bundle/AppIcon.png"
ICONSET_DIR="${DIST_DIR}/AppIcon.iconset"
if [[ -f "${ICON_PNG}" ]]; then
    echo "[build-macos-app] Generating AppIcon.icns from ${ICON_PNG}..."
    rm -rf "${ICONSET_DIR}"
    mkdir -p "${ICONSET_DIR}"
    for size in 16 32 128 256 512; do
        sips -z "${size}" "${size}" "${ICON_PNG}" --out "${ICONSET_DIR}/icon_${size}x${size}.png" >/dev/null
        double=$((size * 2))
        sips -z "${double}" "${double}" "${ICON_PNG}" --out "${ICONSET_DIR}/icon_${size}x${size}@2x.png" >/dev/null
    done
    iconutil -c icns "${ICONSET_DIR}" -o "${RESOURCES_DIR}/AppIcon.icns"
    rm -rf "${ICONSET_DIR}"
elif [[ -f "${ROOT_DIR}/assets/bundle/AppIcon.icns" ]]; then
    cp "${ROOT_DIR}/assets/bundle/AppIcon.icns" "${RESOURCES_DIR}/AppIcon.icns"
fi

echo "[build-macos-app] Applying ad-hoc signature..."
codesign --force --deep --sign - "${APP_BUNDLE}"

echo "[build-macos-app] Verifying code signature..."
codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"

echo "[build-macos-app] Done: ${APP_BUNDLE}"
