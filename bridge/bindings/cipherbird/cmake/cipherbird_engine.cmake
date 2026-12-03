# Resolves the CipherBird engine for the plugin's Linux and Windows builds.
#
# One rule, the same on both: when the plugin sits inside a CipherBird source
# tree (a path or git dependency on the repository), the engine is built from
# those sources during the Flutter build by the repository's own scripts;
# otherwise (a pub.dev dependency) the engine is the CI-built, attested
# release asset of the tag v<package version>, downloaded once into the build
# directory and accepted only when its SHA-256 equals the one pinned in
# desktop_engines.sha256 of this package. Any other content stops the build.
#
# CIPHERBIRD_ENGINE (CMake variable or environment variable) chooses
# explicitly: source or download; empty or auto applies the rule above.
# CIPHERBIRD_ENGINE_BASE_URL replaces the release download location (a
# mirror or a file:// directory); the pinned SHA-256 still decides.
include_guard(GLOBAL)

# The Flutter tool reaches plugins through symlinks under the app's
# flutter/ephemeral/.plugin_symlinks; the real path is the package itself.
file(REAL_PATH "${CMAKE_CURRENT_LIST_DIR}/.." CIPHERBIRD_PLUGIN_ROOT)
set(CIPHERBIRD_REPOSITORY_URL "https://github.com/Crdzbird/CipherBird")

# The package version from pubspec.yaml, which names the release tag.
function(cipherbird_package_version out)
  file(STRINGS "${CIPHERBIRD_PLUGIN_ROOT}/pubspec.yaml" lines REGEX "^version:")
  list(GET lines 0 line)
  string(REGEX REPLACE "^version:[ \t]*([^ \t#]+).*$" "\\1" version "${line}")
  if(version STREQUAL "" OR version STREQUAL line)
    message(FATAL_ERROR "cipherbird: no version in ${CIPHERBIRD_PLUGIN_ROOT}/pubspec.yaml")
  endif()
  set(${out} "${version}" PARENT_SCOPE)
endfunction()

# The SHA-256 pinned for asset in the sha256sum-format file pins.
function(cipherbird_pinned_sha256 pins asset out)
  if(NOT EXISTS "${pins}")
    message(FATAL_ERROR "cipherbird: no pinned engine checksums at ${pins}")
  endif()
  file(STRINGS "${pins}" lines)
  foreach(line IN LISTS lines)
    if(line MATCHES "^([0-9a-f]+)[ \t]+\\*?(.+)$" AND CMAKE_MATCH_2 STREQUAL asset)
      set(hash "${CMAKE_MATCH_1}")
    endif()
  endforeach()
  string(LENGTH "${hash}" length)
  if(NOT length EQUAL 64)
    message(FATAL_ERROR "cipherbird: ${pins} pins no SHA-256 for ${asset}")
  endif()
  set(${out} "${hash}" PARENT_SCOPE)
endfunction()

# Downloads base_url/asset into dest unless dest already holds exactly the
# pinned content, and fails the build on any other content. A file that
# does not match is deleted, so nothing unverified stays in the build tree.
function(cipherbird_fetch_engine base_url pins asset dest)
  cipherbird_pinned_sha256("${pins}" "${asset}" expected)
  if(EXISTS "${dest}")
    file(SHA256 "${dest}" cached)
    if(cached STREQUAL expected)
      return()
    endif()
    file(REMOVE "${dest}")
  endif()
  set(url "${base_url}/${asset}")
  set(partial "${dest}.download")
  file(REMOVE "${partial}")
  message(STATUS "cipherbird: downloading ${url}")
  file(DOWNLOAD "${url}" "${partial}" TLS_VERIFY ON STATUS status)
  list(GET status 0 code)
  list(GET status 1 reason)
  if(NOT code EQUAL 0)
    file(REMOVE "${partial}")
    message(FATAL_ERROR "cipherbird: could not download ${url}: ${reason}")
  endif()
  file(SHA256 "${partial}" actual)
  if(NOT actual STREQUAL expected)
    file(REMOVE "${partial}")
    message(FATAL_ERROR
      "cipherbird: ${asset} from ${url} has SHA-256 ${actual}, "
      "but ${pins} pins ${expected}; refusing to use it")
  endif()
  file(RENAME "${partial}" "${dest}")
endfunction()

# The mode: source, download, or the rule (source when the repository's
# sources are next to the plugin).
function(cipherbird_engine_mode out repository)
  set(mode "${CIPHERBIRD_ENGINE}")
  if(mode STREQUAL "" AND DEFINED ENV{CIPHERBIRD_ENGINE})
    set(mode "$ENV{CIPHERBIRD_ENGINE}")
  endif()
  if(mode STREQUAL "" OR mode STREQUAL "auto")
    if(EXISTS "${repository}/bridge/cipherbird_c.cpp")
      set(mode source)
    else()
      set(mode download)
    endif()
  endif()
  if(NOT mode MATCHES "^(source|download)$")
    message(FATAL_ERROR "cipherbird: CIPHERBIRD_ENGINE is '${mode}'; use source, download or auto")
  endif()
  set(${out} "${mode}" PARENT_SCOPE)
endfunction()

# The engine's inputs, so a source build reruns only when one changes.
function(cipherbird_engine_inputs repository platform out)
  file(GLOB_RECURSE inputs
    "${repository}/include/*.hpp" "${repository}/include/*.h"
    "${repository}/third_party/zstd/*"
    "${repository}/scripts/lib/*" "${repository}/scripts/${platform}/*")
  list(APPEND inputs
    "${repository}/bridge/cipherbird_c.cpp" "${repository}/bridge/cipherbird_c.h"
    "${repository}/bridge/cipherbird_zstd.hpp" "${repository}/CMakeLists.txt")
  set(${out} "${inputs}" PARENT_SCOPE)
endfunction()

# Sets out to the engine file for this build: asset is its release asset
# name, file_name the name Dart opens, platform linux or windows. In source
# mode the file is produced by the cipherbird_engine target during the build.
function(cipherbird_resolve_engine platform asset file_name out)
  get_filename_component(repository "${CIPHERBIRD_PLUGIN_ROOT}/../../.." ABSOLUTE)
  cipherbird_engine_mode(mode "${repository}")
  set(dir "${CMAKE_CURRENT_BINARY_DIR}/cipherbird_engine")
  file(MAKE_DIRECTORY "${dir}")
  set(engine "${dir}/${file_name}")

  if(mode STREQUAL "download")
    cipherbird_package_version(version)
    set(base_url "${CIPHERBIRD_ENGINE_BASE_URL}")
    if(base_url STREQUAL "" AND DEFINED ENV{CIPHERBIRD_ENGINE_BASE_URL})
      set(base_url "$ENV{CIPHERBIRD_ENGINE_BASE_URL}")
    endif()
    if(base_url STREQUAL "")
      set(base_url "${CIPHERBIRD_REPOSITORY_URL}/releases/download/v${version}")
    endif()
    cipherbird_fetch_engine("${base_url}" "${CIPHERBIRD_PLUGIN_ROOT}/desktop_engines.sha256"
      "${asset}" "${engine}")
    message(STATUS "cipherbird: ${asset} ${version}, SHA-256 pinned by the package")
    set(${out} "${engine}" PARENT_SCOPE)
    return()
  endif()

  if(NOT EXISTS "${repository}/bridge/cipherbird_c.cpp")
    message(FATAL_ERROR "cipherbird: CIPHERBIRD_ENGINE=source, but no CipherBird sources at ${repository}")
  endif()
  cipherbird_engine_inputs("${repository}" "${platform}" inputs)
  if(platform STREQUAL "linux")
    set(built "${repository}/build/linux/${CIPHERBIRD_LINUX_SLOT}/libcipherbird.so")
    find_program(CIPHERBIRD_BASH bash REQUIRED)
    set(command "${CIPHERBIRD_BASH}" "${repository}/scripts/linux/build_so.sh")
  else()
    set(built "${repository}/build/windows/x64/cipherbird.dll")
    set(msys2 "$ENV{MSYS2_ROOT}")
    if(msys2 STREQUAL "")
      set(msys2 "C:/msys64")
    endif()
    set(msystem "$ENV{CIPHERBIRD_MSYSTEM}")
    if(msystem STREQUAL "")
      set(msystem UCRT64)
    endif()
    if(NOT EXISTS "${msys2}/usr/bin/bash.exe")
      message(FATAL_ERROR
        "cipherbird: building the engine from source on Windows needs MSYS2 at ${msys2} "
        "(set MSYS2_ROOT if it is elsewhere); see the plugin README, or set "
        "CIPHERBIRD_ENGINE=download to use the pinned release engine")
    endif()
    set(command "${msys2}/usr/bin/env.exe" "MSYSTEM=${msystem}" "CHERE_INVOKING=1"
      "${msys2}/usr/bin/bash.exe" "-lc" "bash scripts/windows/build_dll.sh")
  endif()
  add_custom_command(
    OUTPUT "${engine}"
    COMMAND ${command}
    COMMAND "${CMAKE_COMMAND}" -E copy "${built}" "${engine}"
    DEPENDS ${inputs}
    WORKING_DIRECTORY "${repository}"
    COMMENT "cipherbird: building the ${platform} engine from ${repository}"
    USES_TERMINAL
    VERBATIM)
  add_custom_target(cipherbird_engine ALL DEPENDS "${engine}")
  set(${out} "${engine}" PARENT_SCOPE)
endfunction()
