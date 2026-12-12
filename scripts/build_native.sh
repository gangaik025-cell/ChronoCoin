#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NATIVE_DIR="${ROOT_DIR}/localchain/native"
BUILD_TMP="$(mktemp -d)"
trap 'rm -rf "${BUILD_TMP}"' EXIT

OS_NAME="$(uname -s)"
if [ "${OS_NAME}" = "Darwin" ]; then
  LIB_EXT="dylib"
  JOBS="$(sysctl -n hw.ncpu)"
else
  LIB_EXT="so"
  JOBS="$(nproc)"
fi

echo "==> Creating Python virtual environment and installing pinned dependencies"
python3 -m venv "${ROOT_DIR}/.venv"
"${ROOT_DIR}/.venv/bin/python" -m pip install --upgrade pip
"${ROOT_DIR}/.venv/bin/python" -m pip install -r "${ROOT_DIR}/requirements.txt"

CMAKE_BIN="$(command -v cmake || true)"
if [ -z "${CMAKE_BIN}" ]; then
  echo "==> Installing cmake into .venv"
  "${ROOT_DIR}/.venv/bin/python" -m pip install "cmake==4.5.1"
  CMAKE_BIN="${ROOT_DIR}/.venv/bin/cmake"
fi

mkdir -p "${NATIVE_DIR}"

echo "==> Building RandomX (${OS_NAME})"
git clone --depth 1 https://github.com/tevador/RandomX.git "${BUILD_TMP}/RandomX"
mkdir -p "${BUILD_TMP}/RandomX/build"
cd "${BUILD_TMP}/RandomX/build"
"${CMAKE_BIN}" -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_TYPE=Release ..
make -j"${JOBS}"
cp -L librandomx."${LIB_EXT}" "${NATIVE_DIR}/librandomx.${LIB_EXT}"

echo "==> Building liboqs with ML-DSA-65 (${OS_NAME})"
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git "${BUILD_TMP}/liboqs"
mkdir -p "${BUILD_TMP}/liboqs/build"
cd "${BUILD_TMP}/liboqs/build"
"${CMAKE_BIN}" -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_TYPE=Release \
  -DOQS_MINIMAL_BUILD="SIG_ml_dsa_65" -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF ..
make -j"${JOBS}"
cp -L lib/liboqs."${LIB_EXT}" "${NATIVE_DIR}/liboqs.${LIB_EXT}"

echo "==> Done. Native libraries installed in ${NATIVE_DIR}:"
ls -lh "${NATIVE_DIR}"
