# The SOME/IP stack the ETS mock DUT is built against: found here, and refused unless
# it is the stack third_party/someip-stack.json declares.
#
# Each find used to take whatever version it found. The hosted CI job built CommonAPI
# 3.2.0 while the self-hosted smoke runner used its host's 3.2.4, and nothing noticed,
# because nothing compared either to an intended version. A component that is not the
# declared one now fails the configure, names what it found and where, and says how to
# get the declared stack (scripts/setup-someip-stack.sh, which builds exactly this
# declaration). Bypassing the check would mean testing a stack nobody declared.
#
# vsomeip is found but not version-checked, on purpose: its identity is the source
# tree scripts/setup-vsomeip.sh built (the vendored submodule's commit, or a consumer's
# own tree through TC8_VSOMEIP_SRC), not a version number this file could compare.
#
# Leaves behind: the imported targets Boost::*, vsomeip3, CommonAPI and
# CommonAPI-SomeIP, and the generator programs in COMMONAPI_CORE_GEN and
# COMMONAPI_SOMEIP_GEN.

include_guard(GLOBAL)

if(CMAKE_VERSION VERSION_LESS 3.19)
    message(FATAL_ERROR "TC8_BUILD_MOCK_DUT reads third_party/someip-stack.json with "
        "string(JSON), which needs CMake 3.19 or newer; this is CMake ${CMAKE_VERSION}.")
endif()

set(_tc8_stack_decl "${PROJECT_SOURCE_DIR}/third_party/someip-stack.json")
set_property(DIRECTORY "${PROJECT_SOURCE_DIR}" APPEND PROPERTY
    CMAKE_CONFIGURE_DEPENDS "${_tc8_stack_decl}")
file(READ "${_tc8_stack_decl}" _tc8_stack_json)

set(_tc8_stack_hint
    "Build the declared stack and configure against the prefix it prints:\n"
    "  cmake -S . -B build -DCMAKE_PREFIX_PATH=\"$(scripts/setup-someip-stack.sh)\"\n"
    "(README, \"The SOME/IP stack\").")

# _tc8_stack_package(<package> <declaration component>): find the package at exactly the
# declared version, or fail naming what was found instead. A macro so the package's
# variables reach the caller's scope as a plain find_package would leave them. Never from
# the user package registry (~/.cmake/packages): its entries name other projects' build
# trees, which no declaration covers.
macro(_tc8_stack_package _package _component)
    string(JSON _tc8_want GET "${_tc8_stack_json}" ${_component} version)
    find_package(${_package} ${_tc8_want} EXACT CONFIG QUIET NO_CMAKE_PACKAGE_REGISTRY)
    if(NOT ${_package}_FOUND)
        find_package(${_package} CONFIG QUIET NO_CMAKE_PACKAGE_REGISTRY)
        if(${_package}_FOUND)
            set(_tc8_have "${${_package}_VERSION} (${${_package}_DIR})")
        else()
            set(_tc8_have "none")
        endif()
        message(FATAL_ERROR "${_package} ${_tc8_want} is the version "
            "third_party/someip-stack.json declares; found: ${_tc8_have}.\n"
            ${_tc8_stack_hint})
    endif()
endmacro()

# _tc8_stack_generator(<result variable> <program> <declaration component>): find the
# code generator and check it reports the declared version. The check starts a JVM, so
# its outcome is remembered for this program file and version and not repeated on every
# configure.
macro(_tc8_stack_generator _var _program _component)
    string(JSON _tc8_want GET "${_tc8_stack_json}" ${_component} version)
    find_program(${_var} ${_program})
    if(NOT ${_var})
        message(FATAL_ERROR "${_program} ${_tc8_want} (third_party/someip-stack.json) "
            "is not on CMAKE_PREFIX_PATH or PATH.\n" ${_tc8_stack_hint})
    endif()
    file(REAL_PATH "${${_var}}" _tc8_real)
    if(NOT "${_TC8_STACK_CHECKED_${_var}}" STREQUAL "${_tc8_real};${_tc8_want}")
        execute_process(COMMAND "${${_var}}" -v
            OUTPUT_VARIABLE _tc8_out ERROR_VARIABLE _tc8_out
            RESULT_VARIABLE _tc8_rc TIMEOUT 120)
        string(REPLACE "." "\\." _tc8_want_re "${_tc8_want}")
        if(NOT _tc8_rc EQUAL 0)
            message(FATAL_ERROR "${${_var}} -v failed (${_tc8_rc}); the CommonAPI "
                "generators need a Java runtime (8 or newer) on PATH.\n${_tc8_out}")
        elseif(NOT _tc8_out MATCHES "(^|[^0-9.])${_tc8_want_re}([^0-9]|$)")
            message(FATAL_ERROR "${${_var}} is not ${_program} ${_tc8_want}, "
                "the version third_party/someip-stack.json declares. It says:\n"
                "${_tc8_out}\n" ${_tc8_stack_hint})
        endif()
        set(_TC8_STACK_CHECKED_${_var} "${_tc8_real};${_tc8_want}" CACHE INTERNAL
            "${_program} at this path was checked to be the declared version")
    endif()
endmacro()

# Boost first: vsomeip3's package configuration looks for Boost itself, and must find
# the declared one rather than whichever its own search reaches first.
_tc8_stack_package(Boost boost)
find_package(vsomeip3 REQUIRED NO_CMAKE_PACKAGE_REGISTRY)
_tc8_stack_package(CommonAPI commonapi_core_runtime)
_tc8_stack_package(CommonAPI-SomeIP commonapi_someip_runtime)
_tc8_stack_generator(COMMONAPI_CORE_GEN commonapi-core-generator commonapi_core_generator)
_tc8_stack_generator(COMMONAPI_SOMEIP_GEN commonapi-someip-generator commonapi_someip_generator)
