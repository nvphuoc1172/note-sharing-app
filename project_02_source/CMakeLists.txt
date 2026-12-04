cmake_minimum_required(VERSION 3.16)
project(NoteSharingApp VERSION 0.1.0 LANGUAGES C CXX)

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
# Core application library (modularized for 4-member collaboration)
# ------------------------------------------------------------------------------
set(NOTESHARE_COMMON_SOURCES
    src/common/clock.cpp
    src/common/encoding.cpp
    src/storage/database.cpp
)

# [Member 1 - Ha] User authentication & resource access control (AUTH-01, AUTH-02)
set(NOTESHARE_AUTH_SOURCES
    src/auth/password_hasher.cpp
    src/auth/jwt_manager.cpp
    src/auth/user_repository.cpp
    src/auth/auth_service.cpp
    src/access_control/access_control.cpp
)

# [Member 2 - Nhat] Client-side AES-GCM & per-note key management (CRYPT-01, CRYPT-02)
set(NOTESHARE_CRYPTO_SOURCES
    # Add src/crypto/*.cpp here when implementing CRYPT-01 / CRYPT-02
)

# [Member 3 - Phong] Note storage, metadata CRUD & server/client wiring (APP-01, APP-02)
set(NOTESHARE_NOTES_SOURCES
    # Add src/notes/*.cpp here when implementing APP-02
)

# [Member 4 - Phuoc] Diffie-Hellman key exchange & expiring share URLs (SHARE-01, SHARE-02)
set(NOTESHARE_SHARING_SOURCES
    # Add src/sharing/*.cpp here when implementing SHARE-01 / SHARE-02
)

set(NOTESHARE_TRANSPORT_SOURCES
    src/server/auth_routes.cpp
    src/server/app_server.cpp
    src/client/session_store.cpp
    src/client/api_client.cpp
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

    add_executable(auth_unit_tests "${NOTESHARE_TEST_DIR}/auth_unit_tests.cpp")
    target_include_directories(auth_unit_tests PRIVATE "${NOTESHARE_TEST_DIR}")
    target_link_libraries(auth_unit_tests PRIVATE noteshare_core)
    add_test(NAME auth_unit_tests COMMAND auth_unit_tests)

    add_executable(auth_integration_tests "${NOTESHARE_TEST_DIR}/auth_integration_tests.cpp")
    target_include_directories(auth_integration_tests PRIVATE "${NOTESHARE_TEST_DIR}")
    target_link_libraries(auth_integration_tests PRIVATE noteshare_core)
    add_test(NAME auth_integration_tests COMMAND auth_integration_tests)

    if(MSVC)
        target_compile_options(auth_unit_tests PRIVATE /W4 /utf-8)
        target_compile_options(auth_integration_tests PRIVATE /W4 /utf-8)
    else()
        target_compile_options(auth_unit_tests PRIVATE -Wall -Wextra -Wpedantic)
        target_compile_options(auth_integration_tests PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endif()
