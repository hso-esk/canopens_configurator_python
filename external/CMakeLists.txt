cmake_minimum_required(VERSION 3.16)
project(crypto_wrapper C)

set(BUILD_SHARED_LIBS ON CACHE BOOL "" FORCE)

set(SPSEC_CRYPTO_BACKEND "wolfssl" CACHE STRING "Crypto backend to build: wolfssl or mbedtls")
set_property(CACHE SPSEC_CRYPTO_BACKEND PROPERTY STRINGS wolfssl mbedtls)
string(TOLOWER "${SPSEC_CRYPTO_BACKEND}" SPSEC_CRYPTO_BACKEND)

if(SPSEC_CRYPTO_BACKEND STREQUAL "wolfssl")
    # Options for wolfSSL
    set(WOLFSSL_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(WOLFSSL_CRYPT_TESTS OFF CACHE BOOL "" FORCE)

    add_subdirectory(wolfssl)

    # Apply ASCON configuration to the wolfssl target
    if(TARGET wolfssl)
        target_compile_definitions(wolfssl PUBLIC
            WOLFSSL_ASCON
            HAVE_ASCON
            WOLFSSL_EXPERIMENTAL_SETTINGS
            WOLFSSL_MIN_AUTH_TAG_SZ=8
        )
        # Add ascon.c source file which is missing from default build
        target_sources(wolfssl PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/wolfssl/wolfcrypt/src/ascon.c")
    endif()
elseif(SPSEC_CRYPTO_BACKEND STREQUAL "mbedtls")
    # Options for MbedTLS
    set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
    set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
    set(USE_SHARED_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)

    add_subdirectory(mbedtls)
else()
    message(FATAL_ERROR "Invalid SPSEC_CRYPTO_BACKEND='${SPSEC_CRYPTO_BACKEND}'. Expected 'wolfssl' or 'mbedtls'.")
endif()
