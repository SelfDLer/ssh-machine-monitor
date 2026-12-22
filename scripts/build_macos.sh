#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="${VERSION:-0.11.2}"
APP_NAME="MachineMonitor-v${VERSION}"
ARCH="$(uname -m)"
if [[ "${ARCH}" != "arm64" ]]; then
  echo "Warning: current host architecture is ${ARCH} (expected arm64 / Apple Silicon)." >&2
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
if [[ "${SKIP_VENV:-0}" != "1" ]]; then
  if [[ ! -x ".venv/bin/python" ]]; then
    "${PYTHON_BIN}" -m venv .venv
  fi
  PYTHON_BIN=".venv/bin/python"
  "${PYTHON_BIN}" -m pip install --upgrade pip
  "${PYTHON_BIN}" -m pip install -r requirements.txt pyinstaller
fi

"${PYTHON_BIN}" -c "import platform, tkinter; print('Python:', platform.python_version(), 'Arch:', platform.machine(), 'Tk:', tkinter.TkVersion)"

rm -rf "dist/release/${APP_NAME}.app" "dist/release/${APP_NAME}" \
       "dist/release/${APP_NAME}-macos-arm64.zip" "dist/release/${APP_NAME}-macos-arm64.zip.sha256" \
       "dist/release/${APP_NAME}-macos-arm64.dmg" "dist/release/${APP_NAME}-macos-arm64.dmg.sha256"

"${PYTHON_BIN}" -m PyInstaller \
  --noconfirm \
  --clean \
  --onedir \
  --windowed \
  --target-arch arm64 \
  --osx-bundle-identifier "com.ascend.machinemonitor" \
  --hidden-import cryptography.hazmat.primitives.asymmetric.ed25519 \
  --hidden-import cryptography.hazmat.primitives.ciphers.aead \
  --distpath dist/release \
  --name "${APP_NAME}" \
  monitor.pyw

APP_BUNDLE="dist/release/${APP_NAME}.app"
APP_EXE="${APP_BUNDLE}/Contents/MacOS/${APP_NAME}"
PLIST="${APP_BUNDLE}/Contents/Info.plist"
if [[ -f "${PLIST}" ]]; then
  /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${VERSION}" "${PLIST}" 2>/dev/null \
    || /usr/libexec/PlistBuddy -c "Add :CFBundleShortVersionString string ${VERSION}" "${PLIST}"
  /usr/libexec/PlistBuddy -c "Set :CFBundleVersion ${VERSION}" "${PLIST}" 2>/dev/null \
    || /usr/libexec/PlistBuddy -c "Add :CFBundleVersion string ${VERSION}" "${PLIST}"
  /usr/libexec/PlistBuddy -c "Set :NSHighResolutionCapable true" "${PLIST}" 2>/dev/null \
    || /usr/libexec/PlistBuddy -c "Add :NSHighResolutionCapable bool true" "${PLIST}"
fi

echo "Verifying arm64 binary architecture..."
file "${APP_EXE}"
lipo -info "${APP_EXE}"
test "$(lipo -archs "${APP_EXE}")" = "arm64"

echo "Ad-hoc signing app bundle for Apple Silicon..."
codesign --force --deep --sign - "${APP_BUNDLE}"
codesign --verify --deep --strict "${APP_BUNDLE}"

if [[ "${RUN_SMOKE_TEST:-1}" == "1" ]]; then
  echo "Running packaged binary smoke test..."
  "${PYTHON_BIN}" -c "import subprocess; subprocess.run(['${APP_EXE}', '--smoke-test'], check=True, timeout=60)"
fi

ZIP_OUT="dist/release/${APP_NAME}-macos-arm64.zip"
echo "Packaging ${ZIP_OUT}..."
ditto -c -k --sequesterRsrc --keepParent "${APP_BUNDLE}" "${ZIP_OUT}"
(cd dist/release && shasum -a 256 "$(basename "${ZIP_OUT}")" > "$(basename "${ZIP_OUT}").sha256")

DMG_OUT="dist/release/${APP_NAME}-macos-arm64.dmg"
DMG_STAGE="$(mktemp -d)"
trap 'rm -rf "${DMG_STAGE}"' EXIT
cp -R "${APP_BUNDLE}" "${DMG_STAGE}/"
ln -s /Applications "${DMG_STAGE}/Applications"
echo "Packaging ${DMG_OUT}..."
hdiutil create \
  -volname "${APP_NAME}" \
  -srcfolder "${DMG_STAGE}" \
  -ov \
  -format UDZO \
  "${DMG_OUT}"
(cd dist/release && shasum -a 256 "$(basename "${DMG_OUT}")" > "$(basename "${DMG_OUT}").sha256")

echo "Built macOS arm64 release artifacts:"
echo "  App: ${APP_BUNDLE}"
echo "  ZIP: ${ZIP_OUT}"
echo "  DMG: ${DMG_OUT}"
