#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BUILD_DIR="${REPO_ROOT}/build/linux"
DIST_ROOT="${REPO_ROOT}/dist"
DIST_DYN="${DIST_ROOT}/dynamic"
DIST_STAT="${DIST_ROOT}/static"

cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}" -DCMAKE_BUILD_TYPE=Release
cmake --build "${BUILD_DIR}" --config Release --parallel
ctest --test-dir "${BUILD_DIR}" -C Release --output-on-failure

stage_common() {
  local target_root="$1"
  local include_cpp="$2"
  mkdir -p "${target_root}/lib/linux-x64" "${target_root}/lib/windows-x64" \
           "${target_root}/include/wfp" "${target_root}/bindings" \
           "${target_root}/cmake" "${target_root}/pkgconfig"
  cp -f "${REPO_ROOT}/include/wfp/wfp_c.h" "${target_root}/include/wfp/"
  if [[ "${include_cpp}" == "1" ]]; then
    cp -f "${REPO_ROOT}"/include/wfp/*.hpp "${target_root}/include/wfp/"
  fi
  cp -rf "${REPO_ROOT}"/bindings/* "${target_root}/bindings/"
}

stage_common "${DIST_DYN}" 0
cp -af "${BUILD_DIR}"/libwfp.so* "${DIST_DYN}/lib/linux-x64/"

stage_common "${DIST_STAT}" 1
cp -f "${BUILD_DIR}/libwfp_static.a" "${DIST_STAT}/lib/linux-x64/"

cat > "${DIST_DYN}/cmake/wfpDynamicConfig.cmake" <<'EOF'
get_filename_component(_WFP_PREFIX "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
if(NOT TARGET wfp::dynamic)
    add_library(wfp::dynamic SHARED IMPORTED)
    if(WIN32)
        set_target_properties(wfp::dynamic PROPERTIES
            IMPORTED_LOCATION "${_WFP_PREFIX}/lib/windows-x64/wfp.dll"
            IMPORTED_IMPLIB   "${_WFP_PREFIX}/lib/windows-x64/wfp.lib"
            INTERFACE_INCLUDE_DIRECTORIES "${_WFP_PREFIX}/include")
    else()
        set_target_properties(wfp::dynamic PROPERTIES
            IMPORTED_LOCATION "${_WFP_PREFIX}/lib/linux-x64/libwfp.so"
            INTERFACE_INCLUDE_DIRECTORIES "${_WFP_PREFIX}/include")
    endif()
endif()
EOF

cat > "${DIST_STAT}/cmake/wfpStaticConfig.cmake" <<'EOF'
get_filename_component(_WFP_PREFIX "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
if(NOT TARGET wfp::static)
    add_library(wfp::static STATIC IMPORTED)
    if(WIN32)
        set_target_properties(wfp::static PROPERTIES
            IMPORTED_LOCATION "${_WFP_PREFIX}/lib/windows-x64/wfp_static.lib"
            INTERFACE_INCLUDE_DIRECTORIES "${_WFP_PREFIX}/include"
            INTERFACE_COMPILE_DEFINITIONS "NOMINMAX;WIN32_LEAN_AND_MEAN"
            INTERFACE_LINK_LIBRARIES "ws2_32;bcrypt")
    else()
        find_package(Threads REQUIRED)
        set_target_properties(wfp::static PROPERTIES
            IMPORTED_LOCATION "${_WFP_PREFIX}/lib/linux-x64/libwfp_static.a"
            INTERFACE_INCLUDE_DIRECTORIES "${_WFP_PREFIX}/include"
            INTERFACE_LINK_LIBRARIES "Threads::Threads")
    endif()
endif()
EOF

cat > "${DIST_DYN}/pkgconfig/wfp.pc" <<'EOF'
prefix=${pcfiledir}/..
libdir=${prefix}/lib/linux-x64
includedir=${prefix}/include

Name: wfp
Description: Weave Flow Protocol shared C ABI library (Dynamic)
Version: 0.7.0
Libs: -L${libdir} -lwfp
Cflags: -I${includedir}
EOF

cat > "${DIST_STAT}/pkgconfig/wfp-static.pc" <<'EOF'
prefix=${pcfiledir}/..
libdir=${prefix}/lib/linux-x64
includedir=${prefix}/include

Name: wfp-static
Description: Weave Flow Protocol full static C/C++20 library
Version: 0.7.0
Libs: -L${libdir} -lwfp_static -lstdc++ -lpthread
Cflags: -I${includedir}
EOF

(
  cd "${DIST_ROOT}"
  if command -v sha256sum >/dev/null 2>&1; then
    find dynamic static -type f \( -name "*.so*" -o -name "*.a" -o -name "*.dll" -o -name "*.lib" \) | sort | xargs sha256sum > SHA256SUMS.txt
  fi
)

echo "Linux dynamic and static library distributions ready in dist/."
