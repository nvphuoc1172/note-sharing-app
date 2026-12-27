cmake_minimum_required(VERSION 3.16)
project(NoteSharingApp VERSION 0.2.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(NOTESHARE_BUILD_TESTS "Build Lab02 automated tests from ../project_02_test" ON)

find_package(OpenSSL REQUIRED)
if(OPENSSL_VERSION VERSION_LESS "3.0.0")
    message(FATAL_ERROR "OpenSSL >= 3.0.0 is required, found ${OPENSSL_VERSION}")
endif()
find_package(Threads REQUIRED)

# ------------------------------------------------------------------------------
# Bundled third-party dependencies (SQLite3 C amalgamation + header-only libs)
# ------------------------------------------------------------------------------
add_library(noteshare_sqlite3 STATIC
    third_party/sqlite3/sqlite3.c
)
target_include_directories(noteshare_sqlite3 SYSTEM PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party
)
target_compile_definitions(noteshare_sqlite3 PRIVATE
    SQLITE_THREADSAFE=1
    SQLITE_DEFAULT_FOREIGN_KEYS=1
    SQLITE_OMIT_LOAD_EXTENSION=1
)
if(MSVC)
    target_compile_options(noteshare_sqlite3 PRIVATE /W0)
else()
    target_compile_options(noteshare_sqlite3 PRIVATE -w)
endif()

add_library(noteshare_third_party INTERFACE)
target_include_directories(noteshare_third_party SYSTEM INTERFACE
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party
)

# ------------------------------------------------------------------------------
# Core application library (modularized by responsibility)
# ------------------------------------------------------------------------------
set(NOTESHARE_COMMON_SOURCES
    src/common/clock.cpp
    src/common/encoding.cpp
    src/storage/database.cpp
)

# AUTH-01, AUTH-02: User authentication, session revocation & access control
set(NOTESHARE_AUTH_SOURCES
    src/auth/password_hasher.cpp
    src/auth/jwt_manager.cpp
    src/auth/user_repository.cpp
    src/auth/auth_service.cpp
    src/access_control/access_control.cpp
)

# CRYPT-01, CRYPT-02: Client-side AES-256-GCM, NSEC codec & key management
set(NOTESHARE_CRYPTO_SOURCES
    src/crypto/note_crypto.cpp
    src/crypto/key_manager.cpp
)

# APP-02: Note storage (SQLite + blobs/), ownership checks & CRUD service
set(NOTESHARE_NOTES_SOURCES
    src/notes/note_repository.cpp
    src/notes/note_service.cpp
)

# SHARE-01, SHARE-02: Ephemeral X25519 DH key exchange & expiring share URLs
set(NOTESHARE_SHARING_SOURCES
    src/sharing/dh_session.cpp
    src/sharing/share_repository.cpp
    src/sharing/share_service.cpp
)

set(NOTESHARE_TRANSPORT_SOURCES
    src/server/auth_routes.cpp
    src/server/note_routes.cpp
    src/server/share_routes.cpp
    src/server/app_server.cpp
    src/client/session_store.cpp
    src/client/api_client.cpp
    src/client/secure_note_client.cpp
)

add_library(noteshare_core STATIC
    ${NOTESHARE_COMMON_SOURCES}
    ${NOTESHARE_AUTH_SOURCES}
    ${NOTESHARE_CRYPTO_SOURCES}
    ${NOTESHARE_NOTES_SOURCES}
    ${NOTESHARE_SHARING_SOURCES}
    ${NOTESHARE_TRANSPORT_SOURCES}
)

target_include_directories(noteshare_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(noteshare_core PUBLIC
    noteshare_sqlite3
    noteshare_third_party
    OpenSSL::Crypto
    Threads::Threads
)

if(WIN32)
    target_compile_definitions(noteshare_core PUBLIC
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        _WIN32_WINNT=0x0A00
    )
    target_link_libraries(noteshare_core PUBLIC ws2_32 crypt32)
endif()

if(MSVC)
    target_compile_options(noteshare_core PRIVATE /W4 /utf-8)
else()
    target_compile_options(noteshare_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

# ------------------------------------------------------------------------------
# Executables: note_server and note_cli
# ------------------------------------------------------------------------------
add_executable(note_server src/server/server_main.cpp)
target_link_libraries(note_server PRIVATE noteshare_core)

add_executable(note_cli src/client/client_main.cpp)
target_link_libraries(note_cli PRIVATE noteshare_core)
if(WIN32)
    target_link_libraries(note_cli PRIVATE shell32)
endif()

if(MSVC)
    target_compile_options(note_server PRIVATE /W4 /utf-8)
    target_compile_options(note_cli PRIVATE /W4 /utf-8)
else()
    target_compile_options(note_server PRIVATE -Wall -Wextra -Wpedantic)
    target_compile_options(note_cli PRIVATE -Wall -Wextra -Wpedantic)
endif()

# ------------------------------------------------------------------------------
# Automated tests in ../project_02_test
# ------------------------------------------------------------------------------
set(NOTESHARE_TEST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../project_02_test" CACHE PATH "Path to project_02_test directory")

if(NOTESHARE_BUILD_TESTS AND EXISTS "${NOTESHARE_TEST_DIR}")
    enable_testing()

    function(noteshare_add_test_target target_name source_file)
        add_executable(${target_name} "${NOTESHARE_TEST_DIR}/${source_file}")
        target_include_directories(${target_name} PRIVATE "${NOTESHARE_TEST_DIR}")
        target_link_libraries(${target_name} PRIVATE noteshare_core)
        add_test(NAME ${target_name} COMMAND ${target_name})
        if(MSVC)
            target_compile_options(${target_name} PRIVATE /W4 /utf-8)
        else()
            target_compile_options(${target_name} PRIVATE -Wall -Wextra -Wpedantic)
        endif()
    endfunction()

    noteshare_add_test_target(auth_unit_tests auth_unit_tests.cpp)
    noteshare_add_test_target(auth_integration_tests auth_integration_tests.cpp)
    if(EXISTS "${NOTESHARE_TEST_DIR}/crypto_unit_tests.cpp")
        noteshare_add_test_target(crypto_unit_tests crypto_unit_tests.cpp)
    endif()
    if(EXISTS "${NOTESHARE_TEST_DIR}/e2e_integration_tests.cpp")
        noteshare_add_test_target(e2e_integration_tests e2e_integration_tests.cpp)
    endif()
    if(EXISTS "${NOTESHARE_TEST_DIR}/cli_integration_tests.cpp")
        noteshare_add_test_target(cli_integration_tests cli_integration_tests.cpp)
        add_dependencies(cli_integration_tests note_cli)
        target_compile_definitions(cli_integration_tests PRIVATE
            NOTESHARE_CLI_PATH="$<TARGET_FILE:note_cli>")
    endif()
    if(EXISTS "${NOTESHARE_TEST_DIR}/perf_benchmark.cpp")
        noteshare_add_test_target(perf_benchmark perf_benchmark.cpp)
    endif()
endif()
