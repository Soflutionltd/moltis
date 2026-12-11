#!/usr/bin/env bash
# Builds the iroh tunnel static library for the platform Xcode is building.
# Called from the "Build iroh tunnel" phase of apps/ios/project.yml.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
export PATH="${HOME}/.cargo/bin:${PATH}"

PLATFORM="${PLATFORM_NAME:-iphoneos}"
case "${PLATFORM}" in
  iphoneos) TARGETS=("aarch64-apple-ios") ;;
  iphonesimulator) TARGETS=("aarch64-apple-ios-sim") ;;
  *)
    echo "error: unsupported platform ${PLATFORM}" >&2
    exit 1
    ;;
esac

# The library is always built optimized: a debug build is large and slow.
PROFILE_FLAG="--release"
PROFILE_DIR="release"

OUT_DIR="${REPO_ROOT}/apps/ios/build/rust/${PLATFORM}"
mkdir -p "${OUT_DIR}"

# Xcode exports SDK variables for the app target; cargo must pick its own.
unset SDKROOT
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-18.0}"

cd "${REPO_ROOT}"
for target in "${TARGETS[@]}"; do
  rustup target add "${target}" >/dev/null
  cargo build -p moltis-iroh-tunnel-ffi --target "${target}" ${PROFILE_FLAG}
  cp "target/${target}/${PROFILE_DIR}/libmoltis_iroh_tunnel_ffi.a" "${OUT_DIR}/libmoltis_iroh_tunnel_ffi.a"
done
