cmake_minimum_required(VERSION 3.24)
project(zeta-security VERSION 0.1.0 LANGUAGES CXX)

include(CTest)
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

option(ZETA_SECURITY_SANITIZERS "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

# Sanitizers apply directory-wide (library, tests and in-tree
# upstreams alike) so every object is instrumented consistently;
# mixing instrumented and plain objects fails to link on Windows.
if(ZETA_SECURITY_SANITIZERS)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    message(FATAL_ERROR "ZETA_SECURITY_SANITIZERS requires Clang or GNU")
  endif()
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
endif()

# Upstream consumption: pinned Git submodules under libs/, built in-tree
# via add_subdirectory. No build-time downloads of any kind.
# Upstream test suites are not built as part of this project; their
# targets are consumed only.
set(ZETA_SECURITY_TESTING_SAVED ${BUILD_TESTING})
set(BUILD_TESTING OFF)
add_subdirectory(libs/zeta-runtime)
add_subdirectory(libs/zeta-process)
set(BUILD_TESTING ${ZETA_SECURITY_TESTING_SAVED})

add_library(zeta_security
  src/atomic_file.cpp
  src/credential_store.cpp
  src/error.cpp
  src/hooks.cpp
  src/outbox.cpp
  src/path_boundary.cpp
  src/redaction.cpp
)
add_library(zeta_security::zeta_security ALIAS zeta_security)

if(WIN32)
  target_sources(zeta_security PRIVATE src/credential_store_windows.cpp)
elseif(APPLE)
  target_sources(zeta_security PRIVATE src/credential_store_macos.cpp)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_sources(zeta_security PRIVATE src/credential_store_linux.cpp)
else()
  target_sources(zeta_security PRIVATE src/credential_store_unsupported.cpp)
endif()

target_include_directories(zeta_security PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_compile_features(zeta_security PUBLIC cxx_std_20)
set_target_properties(zeta_security PROPERTIES
  CXX_STANDARD 20
  CXX_STANDARD_REQUIRED ON
  CXX_EXTENSIONS OFF
  OUTPUT_NAME zeta_security)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(zeta_security PRIVATE -Wall -Wextra -Wpedantic)
elseif(MSVC)
  target_compile_options(zeta_security PRIVATE /W4)
endif()

# Sanitizer flags are directory-wide; see the top of this file.

# zeta_runtime provides the audit log sink used for hook-denial records
# (records carry fixed messages only, never request payloads).
# zeta_process is linked as part of the pinned upstream assembly.
target_link_libraries(zeta_security PRIVATE zeta_runtime zeta_process)

if(WIN32)
  # DPAPI: CryptProtectData / CryptUnprotectData (system API, no library).
  target_link_libraries(zeta_security PRIVATE Crypt32)
elseif(APPLE)
  # Keychain services are a system framework, not a third-party library.
  target_link_libraries(zeta_security PRIVATE "-framework Security" "-framework CoreFoundation")
endif()

install(TARGETS zeta_security EXPORT zeta-security-targets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT zeta-security-targets
  FILE zeta-security-targets.cmake
  NAMESPACE zeta_security::
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/zeta-security)
configure_package_config_file(
  ${CMAKE_CURRENT_SOURCE_DIR}/cmake/zeta-security-config.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/zeta-security-config.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/zeta-security)
write_basic_package_version_file(
  ${CMAKE_CURRENT_BINARY_DIR}/zeta-security-config-version.cmake
  VERSION ${PROJECT_VERSION}
  COMPATIBILITY SameMajorVersion)
install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/zeta-security-config.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/zeta-security-config-version.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/zeta-security)

if(BUILD_TESTING)
  # ASan executables need the Clang runtime DLL directory on PATH
  # at test time (Windows). Resolve it from the compiler resource
  # dir and enable it only when that directory exists.
  set(ZETA_SECURITY_ASAN_RUNTIME_DIR "")
  if(ZETA_SECURITY_SANITIZERS AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    execute_process(COMMAND ${CMAKE_CXX_COMPILER} -print-resource-dir
      OUTPUT_VARIABLE _zs_resdir OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(EXISTS "${_zs_resdir}/lib/windows")
      set(ZETA_SECURITY_ASAN_RUNTIME_DIR "${_zs_resdir}/lib/windows")
    endif()
  endif()

  foreach(zeta_security_test credential_store redaction hooks no_leak atomic_file path_boundary outbox)
    add_executable(zeta_security_${zeta_security_test}_test
      tests/${zeta_security_test}_test.cpp)
    target_link_libraries(zeta_security_${zeta_security_test}_test
      PRIVATE zeta_security)
    if(zeta_security_test STREQUAL "no_leak")
      # The leak scan inspects runtime log records directly.
      target_link_libraries(zeta_security_${zeta_security_test}_test
        PRIVATE zeta_runtime)
    endif()
    add_test(NAME ${zeta_security_test}
      COMMAND zeta_security_${zeta_security_test}_test)
    if(ZETA_SECURITY_ASAN_RUNTIME_DIR)
      set_tests_properties(${zeta_security_test} PROPERTIES
        ENVIRONMENT_MODIFICATION "PATH=path_list_append:${ZETA_SECURITY_ASAN_RUNTIME_DIR}")
    endif()
  endforeach()

  add_executable(zeta_security_smoke tests/smoke_test.cpp)
  target_link_libraries(zeta_security_smoke PRIVATE zeta_security)
  add_test(NAME smoke COMMAND zeta_security_smoke)
  if(ZETA_SECURITY_ASAN_RUNTIME_DIR)
    set_tests_properties(smoke PROPERTIES
      ENVIRONMENT_MODIFICATION "PATH=path_list_append:${ZETA_SECURITY_ASAN_RUNTIME_DIR}")
  endif()
endif()
