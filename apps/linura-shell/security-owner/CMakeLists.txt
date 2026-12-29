cmake_minimum_required(VERSION 3.24)
project(linura-security-owner VERSION 0.10 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 6.4 REQUIRED COMPONENTS Core DBus Gui Qml Quick QuickControls2)
find_package(PkgConfig REQUIRED)
pkg_check_modules(WAYLAND_CLIENT REQUIRED IMPORTED_TARGET wayland-client)
pkg_check_modules(WAYLAND_PROTOCOLS REQUIRED wayland-protocols>=1.34)
pkg_check_modules(XKBCOMMON REQUIRED IMPORTED_TARGET xkbcommon>=1.6)
pkg_get_variable(WAYLAND_PROTOCOL_DIR wayland-protocols pkgdatadir)
find_program(WAYLAND_SCANNER wayland-scanner REQUIRED)

add_library(linura-security-owner-foundation STATIC
    native_scope.cpp
    native_launch.cpp
    native_deadline.cpp
    lock_mechanism.cpp
    process_guard.cpp
    native_startup.cpp
    session_bootstrap.cpp
    compositor_probe.cpp
    native_display_layout.cpp native_display_layout.h
    native_display_guard.cpp
    native_display_restoration.cpp native_display_restoration.h
    native_display_finalization.cpp native_display_finalization.h
    native_display_ordinary_release.h
    native_display_kept_adoption.cpp native_display_kept_adoption.h
    native_display_prompt.cpp native_display_prompt.h
    native_display_review.cpp native_display_review.h
    native_display_attempt.cpp native_display_attempt.h
    native_display_watchdog.cpp native_display_watchdog.h
    native_wayland_readiness.cpp
)
target_include_directories(linura-security-owner-foundation PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(linura-security-owner-foundation PUBLIC
    Qt6::Core Qt6::DBus Qt6::Gui Qt6::Quick PkgConfig::WAYLAND_CLIENT
)
target_compile_definitions(linura-security-owner-foundation PUBLIC QT_NO_KEYWORDS)
target_compile_options(linura-security-owner-foundation PRIVATE
    -Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion
)

add_library(linura-security-owner-mechanisms STATIC
    native_prompt.cpp native_prompt.h
    native_approval.cpp native_approval.h
    native_lock_protocol.cpp native_lock_protocol.h
    native_managed_lock_backend.cpp native_managed_lock_backend.h
    secret_buffer.cpp secret_buffer.h
    peer_guard.cpp peer_guard.h
    native_sleep_fence.cpp native_sleep_fence.h
    native_sleep_probe.cpp native_sleep_probe.h
    native_transition_fence.cpp native_transition_fence.h
)
target_link_libraries(linura-security-owner-mechanisms PUBLIC
    linura-security-owner-foundation Qt6::Core Qt6::DBus
)
target_compile_options(linura-security-owner-mechanisms PRIVATE
    -Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion
)

add_library(linura-security-owner-input STATIC
    secret_entry.cpp secret_entry.h
    native_accessibility.cpp native_accessibility.h
    native_network_credentials.cpp native_network_credentials.h
)
target_link_libraries(linura-security-owner-input PUBLIC
    linura-security-owner-mechanisms Qt6::Gui Qt6::Quick
)
target_compile_options(linura-security-owner-input PRIVATE
    -Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion
)

set(LINURA_SECURITY_OWNER_UI_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../ui" CACHE PATH
    "Canonical first-party Linura UI source directory")
set(presentation_ui_sources)
foreach(component IN ITEMS LinuraTheme LinuraSurface LinuraText LinuraButton)
    set(source "${LINURA_SECURITY_OWNER_UI_SOURCE_DIR}/${component}.qml")
    set_source_files_properties("${source}" PROPERTIES QT_RESOURCE_ALIAS "ui/${component}.qml")
    list(APPEND presentation_ui_sources "${source}")
endforeach()
add_library(linura-security-owner-presentation STATIC
    native_presentation.cpp native_presentation.h
)
target_link_libraries(linura-security-owner-presentation PUBLIC
    linura-security-owner-input Qt6::Qml Qt6::Quick Qt6::QuickControls2
)
qt_add_resources(linura-security-owner-presentation linura_security_owner_presentation
    PREFIX "/linura/security-owner" FILES LockPresentation.qml ${presentation_ui_sources}
)
target_compile_options(linura-security-owner-presentation PRIVATE
    -Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion
)

set(LOCK_XML "${WAYLAND_PROTOCOL_DIR}/staging/ext-session-lock/ext-session-lock-v1.xml")
set(LOCK_HEADER "${CMAKE_CURRENT_BINARY_DIR}/ext-session-lock-v1-client-protocol.h")
set(LOCK_CODE "${CMAKE_CURRENT_BINARY_DIR}/ext-session-lock-v1-protocol.c")
add_custom_command(OUTPUT "${LOCK_HEADER}" "${LOCK_CODE}"
    COMMAND "${WAYLAND_SCANNER}" client-header "${LOCK_XML}" "${LOCK_HEADER}"
    COMMAND "${WAYLAND_SCANNER}" private-code "${LOCK_XML}" "${LOCK_CODE}"
    DEPENDS "${LOCK_XML}" VERBATIM
)
set(XDG_XML "${WAYLAND_PROTOCOL_DIR}/stable/xdg-shell/xdg-shell.xml")
set(XDG_HEADER "${CMAKE_CURRENT_BINARY_DIR}/xdg-shell-client-protocol.h")
set(XDG_CODE "${CMAKE_CURRENT_BINARY_DIR}/xdg-shell-protocol.c")
add_custom_command(OUTPUT "${XDG_HEADER}" "${XDG_CODE}"
    COMMAND "${WAYLAND_SCANNER}" client-header "${XDG_XML}" "${XDG_HEADER}"
    COMMAND "${WAYLAND_SCANNER}" private-code "${XDG_XML}" "${XDG_CODE}"
    DEPENDS "${XDG_XML}" VERBATIM
)
set(OUTPUT_XML "${CMAKE_CURRENT_SOURCE_DIR}/protocols/wlr-output-management-unstable-v1.xml")
set(OUTPUT_HEADER "${CMAKE_CURRENT_BINARY_DIR}/wlr-output-management-unstable-v1-client-protocol.h")
set(OUTPUT_CODE "${CMAKE_CURRENT_BINARY_DIR}/wlr-output-management-unstable-v1-protocol.c")
add_custom_command(OUTPUT "${OUTPUT_HEADER}" "${OUTPUT_CODE}"
    COMMAND "${WAYLAND_SCANNER}" client-header "${OUTPUT_XML}" "${OUTPUT_HEADER}"
    COMMAND "${WAYLAND_SCANNER}" private-code "${OUTPUT_XML}" "${OUTPUT_CODE}"
    DEPENDS "${OUTPUT_XML}" VERBATIM
)
get_filename_component(PINNED_DISPLAY_SOURCE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../linura-hyprland-display" ABSOLUTE)
include("${PINNED_DISPLAY_SOURCE}/integration_identity.cmake")
linura_display_integration_identity("${PINNED_DISPLAY_SOURCE}" "${CMAKE_CURRENT_BINARY_DIR}")
set(PINNED_DISPLAY_XML "${PINNED_DISPLAY_SOURCE}/protocols/linura-display-management-v1.xml")
set(PINNED_DISPLAY_HEADER "${CMAKE_CURRENT_BINARY_DIR}/linura-display-management-v1-client-protocol.h")
set(PINNED_DISPLAY_CODE "${CMAKE_CURRENT_BINARY_DIR}/linura-display-management-v1-protocol.c")
add_custom_command(OUTPUT "${PINNED_DISPLAY_HEADER}" "${PINNED_DISPLAY_CODE}"
    COMMAND "${WAYLAND_SCANNER}" client-header "${PINNED_DISPLAY_XML}" "${PINNED_DISPLAY_HEADER}"
    COMMAND "${WAYLAND_SCANNER}" private-code "${PINNED_DISPLAY_XML}" "${PINNED_DISPLAY_CODE}"
    DEPENDS "${PINNED_DISPLAY_XML}" VERBATIM
)
set(PROTECTED_DISPLAY_XML "${PINNED_DISPLAY_SOURCE}/protocols/linura-protected-display-v1.xml")
set(PROTECTED_DISPLAY_HEADER "${CMAKE_CURRENT_BINARY_DIR}/linura-protected-display-v1-client-protocol.h")
set(PROTECTED_DISPLAY_CODE "${CMAKE_CURRENT_BINARY_DIR}/linura-protected-display-v1-protocol.c")
add_custom_command(OUTPUT "${PROTECTED_DISPLAY_HEADER}" "${PROTECTED_DISPLAY_CODE}"
    COMMAND "${WAYLAND_SCANNER}" client-header "${PROTECTED_DISPLAY_XML}" "${PROTECTED_DISPLAY_HEADER}"
    COMMAND "${WAYLAND_SCANNER}" private-code "${PROTECTED_DISPLAY_XML}" "${PROTECTED_DISPLAY_CODE}"
    DEPENDS "${PROTECTED_DISPLAY_XML}" VERBATIM)
add_library(linura-security-owner-wayland STATIC
    native_wayland_lock.cpp native_wayland_lock.h
    native_display_topology.cpp native_display_topology.h
    native_display_connection.cpp native_display_connection.h
    "${PROTECTED_DISPLAY_HEADER}" "${PROTECTED_DISPLAY_CODE}"
    native_keyboard.cpp native_keyboard.h
    native_compose.cpp native_compose.h
    "${LOCK_HEADER}" "${LOCK_CODE}" "${XDG_HEADER}" "${XDG_CODE}"
    "${OUTPUT_HEADER}" "${OUTPUT_CODE}"
    "${PINNED_DISPLAY_HEADER}" "${PINNED_DISPLAY_CODE}"
)
target_include_directories(linura-security-owner-wayland PRIVATE "${PINNED_DISPLAY_SOURCE}")
set(compose_source "${CMAKE_CURRENT_SOURCE_DIR}/compose/en_US.UTF-8")
set_source_files_properties("${compose_source}" PROPERTIES
    QT_RESOURCE_ALIAS "compose/en_US.UTF-8"
)
qt_add_resources(linura-security-owner-wayland linura_security_owner_compose
    PREFIX "/linura/security-owner" FILES "${compose_source}"
)
target_include_directories(linura-security-owner-wayland PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(linura-security-owner-wayland PUBLIC
    linura-security-owner-mechanisms linura-security-owner-input Qt6::Gui
    PkgConfig::WAYLAND_CLIENT PkgConfig::XKBCOMMON
)
target_compile_options(linura-security-owner-wayland PRIVATE
    -Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion
)

option(LINURA_SECURITY_OWNER_NATIVE_AUTH
    "Build the official native Polkit/PAM authentication components" ON)
if(LINURA_SECURITY_OWNER_NATIVE_AUTH)
    pkg_check_modules(POLKIT_AGENT REQUIRED IMPORTED_TARGET polkit-agent-1)
    add_library(linura-security-owner-auth STATIC
        native_assistive.cpp native_assistive.h native_assistive_model.h
        polkit_conversation.cpp polkit_conversation.h
        authentication_agent.cpp authentication_agent.h
    )
    target_link_libraries(linura-security-owner-auth PUBLIC
        linura-security-owner-input PkgConfig::POLKIT_AGENT
    )
    target_compile_options(linura-security-owner-auth PRIVATE
        -Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion
    )
    set(LINURA_SECURITY_OWNER_CONTRACT
        "${CMAKE_CURRENT_SOURCE_DIR}/../../../interfaces/dbus/org.linura.SecurityOwner1.xml"
        CACHE FILEPATH "Canonical private native-owner D-Bus interface")
    if(NOT EXISTS "${LINURA_SECURITY_OWNER_CONTRACT}")
        message(FATAL_ERROR "Canonical SecurityOwner1 contract is required")
    endif()
    set(LINURA_SECURITY_OWNER_PACKAGING_DIR
        "${CMAKE_CURRENT_SOURCE_DIR}/../../../packaging" CACHE PATH
        "Canonical native-owner deployment assets")
    add_library(linura-security-owner-runtime STATIC
        native_display_flow.cpp native_display_flow.h
        native_display_startup.cpp native_display_startup.h native_replacement_protection.h
        native_runtime.cpp native_runtime.h
        native_unlock_status.cpp native_unlock_status.h
        native_endpoint.cpp native_endpoint.h
        native_network_agent.cpp native_network_agent.h native_network_login.h
    )
    target_include_directories(linura-security-owner-runtime PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_link_libraries(linura-security-owner-runtime PUBLIC
        linura-security-owner-auth linura-security-owner-wayland
        linura-security-owner-presentation
    )
    target_compile_options(linura-security-owner-runtime PRIVATE
        -Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion
    )
    add_executable(linura-security-owner main.cpp)
    target_link_libraries(linura-security-owner PRIVATE linura-security-owner-runtime)
    target_compile_options(linura-security-owner PRIVATE
        -Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion
    )
    install(TARGETS linura-security-owner RUNTIME DESTINATION lib/linura)
    install(FILES "${LINURA_SECURITY_OWNER_PACKAGING_DIR}/security-owner/fonts.conf"
        DESTINATION share/linura/security-owner)
    install(FILES
        "${LINURA_SECURITY_OWNER_PACKAGING_DIR}/systemd/system/linura-security-owner@.service"
        "${LINURA_SECURITY_OWNER_PACKAGING_DIR}/systemd/system/linura-security-owner@.path"
        DESTINATION lib/systemd/system)
    install(FILES
        "${LINURA_SECURITY_OWNER_PACKAGING_DIR}/systemd/system/user@.service.d/50-linura-security-owner.conf"
        DESTINATION lib/systemd/system/user@.service.d)
    install(FILES "${LINURA_SECURITY_OWNER_CONTRACT}"
        DESTINATION share/dbus-1/interfaces)
    # The endpoint deliberately has no ownable bus name. Ship the narrow
    # sender-scoped admission rule with the native service, not only its XML API.
    install(FILES
        "${LINURA_SECURITY_OWNER_PACKAGING_DIR}/dbus-1/system.d/org.linura.SecurityOwner1.conf"
        DESTINATION share/dbus-1/system.d)
    # CMake stages the fixed hook; only a root package transaction establishes
    # the final file capability, never a CI/developer installation.
    install(PROGRAMS
        "${LINURA_SECURITY_OWNER_PACKAGING_DIR}/security-owner/install-capability.sh"
        DESTINATION lib/linura RENAME linura-security-owner-install-capability)
    install(FILES
        "${LINURA_SECURITY_OWNER_PACKAGING_DIR}/arch/hooks/90-linura-security-owner-capability.hook"
        DESTINATION share/libalpm/hooks)
endif()

include(CTest)
if(BUILD_TESTING)
    pkg_check_modules(WAYLAND_SERVER REQUIRED IMPORTED_TARGET wayland-server)
    find_package(Threads REQUIRED)
    set(PROTECTED_COMPONENT_SERVER_HEADER "${CMAKE_CURRENT_BINARY_DIR}/linura-protected-display-v1-server-protocol.h")
    add_custom_command(OUTPUT "${PROTECTED_COMPONENT_SERVER_HEADER}"
        COMMAND "${WAYLAND_SCANNER}" server-header "${PROTECTED_DISPLAY_XML}" "${PROTECTED_COMPONENT_SERVER_HEADER}"
        DEPENDS "${PROTECTED_DISPLAY_XML}" VERBATIM)
    set(PINNED_DISPLAY_SERVER_HEADER "${CMAKE_CURRENT_BINARY_DIR}/linura-display-management-v1-server-protocol.h")
    add_custom_command(OUTPUT "${PINNED_DISPLAY_SERVER_HEADER}"
        COMMAND "${WAYLAND_SCANNER}" server-header "${PINNED_DISPLAY_XML}" "${PINNED_DISPLAY_SERVER_HEADER}"
        DEPENDS "${PINNED_DISPLAY_XML}" VERBATIM)
    add_executable(linura-security-owner-display-connection-tests
        tests/native_display_connection.cpp "${PINNED_DISPLAY_SERVER_HEADER}"
        "${PINNED_DISPLAY_SOURCE}/display_transaction.cpp"
        "${PINNED_DISPLAY_SOURCE}/compositor_display_service.cpp"
        "${PINNED_DISPLAY_SOURCE}/wire_endpoint.cpp"
        "${PINNED_DISPLAY_SOURCE}/protected_wire.cpp" "${PROTECTED_COMPONENT_SERVER_HEADER}")
    target_include_directories(linura-security-owner-display-connection-tests PRIVATE
        "${PINNED_DISPLAY_SOURCE}" "${CMAKE_CURRENT_BINARY_DIR}")
    target_link_libraries(linura-security-owner-display-connection-tests PRIVATE
        linura-security-owner-wayland PkgConfig::WAYLAND_SERVER Threads::Threads)
    target_compile_options(linura-security-owner-display-connection-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion)
    add_test(NAME security-owner-pinned-display-connection-boundary
        COMMAND linura-security-owner-display-connection-tests)
    set_tests_properties(security-owner-pinned-display-connection-boundary PROPERTIES TIMEOUT 15)

    add_executable(linura-security-owner-display-attempt-tests tests/native_display_attempt.cpp)
    target_link_libraries(linura-security-owner-display-attempt-tests PRIVATE linura-security-owner-foundation)
    target_compile_options(linura-security-owner-display-attempt-tests PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
    add_test(NAME security-owner-display-attempt-boundary COMMAND linura-security-owner-display-attempt-tests)
    set_tests_properties(security-owner-display-attempt-boundary PROPERTIES TIMEOUT 10)

    add_executable(linura-security-owner-display-watchdog-tests tests/native_display_watchdog.cpp)
    target_link_libraries(linura-security-owner-display-watchdog-tests PRIVATE linura-security-owner-foundation)
    target_compile_options(linura-security-owner-display-watchdog-tests PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
    add_test(NAME security-owner-display-watchdog-boundary COMMAND linura-security-owner-display-watchdog-tests)
    set_tests_properties(security-owner-display-watchdog-boundary PROPERTIES TIMEOUT 10)

    add_executable(linura-security-owner-display-restoration-tests
        tests/native_display_restoration.cpp tests/native_display_finalization.cpp)
    target_link_libraries(linura-security-owner-display-restoration-tests PRIVATE linura-security-owner-wayland)
    target_compile_definitions(linura-security-owner-display-restoration-tests PRIVATE
        "LINURA_DISPLAY_RESTORATION_FIXTURE_PATH=\"${CMAKE_CURRENT_SOURCE_DIR}/../../../crates/linura-core/src/display_recovery/fixtures/original-baseline.txt\"")
    target_compile_definitions(linura-security-owner-display-restoration-tests PRIVATE
        "LINURA_DISPLAY_FINALIZATION_FIXTURE_PATH=\"${CMAKE_CURRENT_SOURCE_DIR}/../../../crates/linura-core/src/display_recovery/fixtures/original-finalization.txt\"")
    target_compile_options(linura-security-owner-display-restoration-tests PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
    add_test(NAME security-owner-display-restoration-boundary COMMAND linura-security-owner-display-restoration-tests)
    set_tests_properties(security-owner-display-restoration-boundary PROPERTIES TIMEOUT 10)

    add_executable(linura-security-owner-kept-adoption-tests tests/native_display_kept_adoption.cpp)
    target_link_libraries(linura-security-owner-kept-adoption-tests PRIVATE linura-security-owner-foundation)
    target_compile_definitions(linura-security-owner-kept-adoption-tests PRIVATE
        "LINURA_DISPLAY_KEPT_FIXTURES=\"${CMAKE_CURRENT_SOURCE_DIR}/../../../crates/linura-core/src/display_recovery/fixtures\"")
    target_compile_options(linura-security-owner-kept-adoption-tests PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
    add_test(NAME security-owner-kept-adoption-boundary COMMAND linura-security-owner-kept-adoption-tests)
    set_tests_properties(security-owner-kept-adoption-boundary PROPERTIES TIMEOUT 10)

    add_executable(linura-security-owner-display-layout-tests tests/native_display_layout.cpp)
    target_link_libraries(linura-security-owner-display-layout-tests PRIVATE linura-security-owner-wayland)
    target_compile_options(linura-security-owner-display-layout-tests PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
    add_test(NAME security-owner-display-layout-boundary COMMAND linura-security-owner-display-layout-tests)
    set_tests_properties(security-owner-display-layout-boundary PROPERTIES TIMEOUT 10)

    set(OUTPUT_SERVER_HEADER "${CMAKE_CURRENT_BINARY_DIR}/wlr-output-management-unstable-v1-server-protocol.h")
    add_custom_command(OUTPUT "${OUTPUT_SERVER_HEADER}"
        COMMAND "${WAYLAND_SCANNER}" server-header "${OUTPUT_XML}" "${OUTPUT_SERVER_HEADER}"
        DEPENDS "${OUTPUT_XML}" VERBATIM)
    add_executable(linura-security-owner-display-topology-tests
        tests/native_display_topology.cpp "${OUTPUT_SERVER_HEADER}")
    target_include_directories(linura-security-owner-display-topology-tests PRIVATE
        "${CMAKE_CURRENT_BINARY_DIR}")
    target_link_libraries(linura-security-owner-display-topology-tests PRIVATE
        linura-security-owner-wayland PkgConfig::WAYLAND_SERVER)
    target_compile_options(linura-security-owner-display-topology-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
    add_test(NAME security-owner-display-topology-wire-boundary
        COMMAND linura-security-owner-display-topology-tests)
    set_tests_properties(security-owner-display-topology-wire-boundary PROPERTIES TIMEOUT 30)

    add_executable(linura-security-owner-readiness-tests tests/native_wayland_readiness.cpp)
    target_link_libraries(linura-security-owner-readiness-tests PRIVATE
        linura-security-owner-foundation PkgConfig::WAYLAND_SERVER
    )
    target_compile_options(linura-security-owner-readiness-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror
    )
    add_test(NAME security-owner-compositor-readiness
        COMMAND linura-security-owner-readiness-tests
    )
    set_tests_properties(security-owner-compositor-readiness PROPERTIES TIMEOUT 10)

    add_executable(linura-security-owner-mechanism-tests tests/mechanisms.cpp)
    target_link_libraries(linura-security-owner-mechanism-tests PRIVATE
        linura-security-owner-mechanisms linura-security-owner-input
    )
    target_compile_options(linura-security-owner-mechanism-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror
    )
    add_test(NAME security-owner-mechanisms COMMAND linura-security-owner-mechanism-tests)
    set_tests_properties(security-owner-mechanisms PROPERTIES TIMEOUT 20)

    add_executable(linura-security-owner-lock-protocol-tests tests/native_lock_protocol.cpp)
    target_link_libraries(linura-security-owner-lock-protocol-tests PRIVATE
        linura-security-owner-mechanisms
    )
    target_compile_options(linura-security-owner-lock-protocol-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror
    )
    add_test(NAME security-owner-lock-protocol-boundary
        COMMAND linura-security-owner-lock-protocol-tests
    )
    set_tests_properties(security-owner-lock-protocol-boundary PROPERTIES TIMEOUT 20)

    add_executable(linura-security-owner-input-tests tests/protected_input.cpp)
    target_link_libraries(linura-security-owner-input-tests PRIVATE linura-security-owner-input)
    target_compile_options(linura-security-owner-input-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror
    )
    add_test(NAME security-owner-protected-input COMMAND linura-security-owner-input-tests)
    set_tests_properties(security-owner-protected-input PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 20
    )

    # S18-7 fixed native activation/deactivation method encoder does NOT
    # transmit. Keep its negative-target/wire regression independently
    # testable without a real NetworkManager daemon or a privileged session.
    add_executable(linura-security-owner-connection-method-tests
        tests/native_connection_method.cpp
        native_connection_method.cpp native_connection_method.h)
    target_link_libraries(linura-security-owner-connection-method-tests PRIVATE
        linura-security-owner-mechanisms)
    target_compile_options(linura-security-owner-connection-method-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror
    )
    add_test(NAME security-owner-connection-method-contract
        COMMAND linura-security-owner-connection-method-tests)
    set_tests_properties(security-owner-connection-method-contract PROPERTIES TIMEOUT 20)

    # Keep the draft sender out of the protected owner. Only a separately
    # attested original-user worker may eventually dispatch a join.
    add_executable(linura-security-owner-connection-dispatch-tests
        tests/native_connection_dispatch.cpp
        native_connection_method.cpp native_connection_method.h
        native_connection_dispatch.cpp native_connection_dispatch.h)
    target_link_libraries(linura-security-owner-connection-dispatch-tests PRIVATE
        linura-security-owner-input)
    target_compile_options(linura-security-owner-connection-dispatch-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
    add_test(NAME security-owner-connection-dispatch-contract
        COMMAND linura-security-owner-connection-dispatch-tests)
    set_tests_properties(security-owner-connection-dispatch-contract PROPERTIES TIMEOUT 20)

    # S18-4 protected input component remains independently testable. The
    # native SecretAgent has a separate on-wire contract and scope suite.
    add_executable(linura-security-owner-network-credentials-tests
        tests/native_network_credentials.cpp)
    target_link_libraries(linura-security-owner-network-credentials-tests PRIVATE
        linura-security-owner-input)
    target_compile_options(linura-security-owner-network-credentials-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror
    )
    add_test(NAME security-owner-native-network-credentials
        COMMAND linura-security-owner-network-credentials-tests)
    set_tests_properties(security-owner-native-network-credentials PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 20
    )

    if(LINURA_SECURITY_OWNER_NATIVE_AUTH)
        add_executable(linura-security-owner-network-agent-tests
            tests/native_network_agent.cpp)
        target_link_libraries(linura-security-owner-network-agent-tests PRIVATE
            linura-security-owner-runtime
        )
        target_compile_options(linura-security-owner-network-agent-tests PRIVATE
            -UNDEBUG -Wall -Wextra -Wpedantic -Werror
        )
        add_test(NAME security-owner-network-agent-boundary
            COMMAND linura-security-owner-network-agent-tests)
        set_tests_properties(security-owner-network-agent-boundary PROPERTIES
            ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 20
        )
    endif()

    add_executable(linura-security-owner-compose-tests tests/native_compose.cpp)
    target_link_libraries(linura-security-owner-compose-tests PRIVATE
        linura-security-owner-wayland
    )
    target_compile_options(linura-security-owner-compose-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror
    )
    add_test(NAME security-owner-compose-boundary
        COMMAND linura-security-owner-compose-tests
    )
    set_tests_properties(security-owner-compose-boundary PROPERTIES TIMEOUT 20)

    add_executable(linura-security-owner-presentation-tests tests/native_presentation.cpp)
    target_link_libraries(linura-security-owner-presentation-tests PRIVATE
        linura-security-owner-presentation
    )
    target_compile_options(linura-security-owner-presentation-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror
    )
    add_test(NAME security-owner-native-presentation
        COMMAND linura-security-owner-presentation-tests
    )
    set_tests_properties(security-owner-native-presentation PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 20
    )

    set(LOCK_SERVER_HEADER "${CMAKE_CURRENT_BINARY_DIR}/ext-session-lock-v1-server-protocol.h")
    add_custom_command(OUTPUT "${LOCK_SERVER_HEADER}"
        COMMAND "${WAYLAND_SCANNER}" server-header "${LOCK_XML}" "${LOCK_SERVER_HEADER}"
        DEPENDS "${LOCK_XML}" VERBATIM
    )
    set(XDG_SERVER_HEADER "${CMAKE_CURRENT_BINARY_DIR}/xdg-shell-server-protocol.h")
    add_custom_command(OUTPUT "${XDG_SERVER_HEADER}"
        COMMAND "${WAYLAND_SCANNER}" server-header "${XDG_XML}" "${XDG_SERVER_HEADER}"
        DEPENDS "${XDG_XML}" VERBATIM
    )
    set(PROTECTED_DISPLAY_SERVER_HEADER "${CMAKE_CURRENT_BINARY_DIR}/linura-protected-display-v1-server-protocol.h")
    add_custom_command(OUTPUT "${PROTECTED_DISPLAY_SERVER_HEADER}"
        COMMAND "${WAYLAND_SCANNER}" server-header "${PROTECTED_DISPLAY_XML}" "${PROTECTED_DISPLAY_SERVER_HEADER}"
        DEPENDS "${PROTECTED_DISPLAY_XML}" VERBATIM)
    add_executable(linura-security-owner-wayland-tests
        tests/native_wayland_lock.cpp "${LOCK_SERVER_HEADER}" "${XDG_SERVER_HEADER}"
        "${OUTPUT_SERVER_HEADER}" "${PINNED_DISPLAY_SERVER_HEADER}" "${PROTECTED_DISPLAY_SERVER_HEADER}"
        "${PINNED_DISPLAY_SOURCE}/display_transaction.cpp"
        "${PINNED_DISPLAY_SOURCE}/compositor_display_service.cpp"
        "${PINNED_DISPLAY_SOURCE}/wire_endpoint.cpp"
        "${PINNED_DISPLAY_SOURCE}/protected_wire.cpp"
    )
    target_include_directories(linura-security-owner-wayland-tests PRIVATE
        "${CMAKE_CURRENT_BINARY_DIR}" "${PINNED_DISPLAY_SOURCE}"
    )
    target_link_libraries(linura-security-owner-wayland-tests PRIVATE
        linura-security-owner-wayland linura-security-owner-presentation PkgConfig::WAYLAND_SERVER
    )
    target_compile_options(linura-security-owner-wayland-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror
    )
    add_test(NAME security-owner-wayland-wire-boundary
        COMMAND linura-security-owner-wayland-tests
    )
    set_tests_properties(security-owner-wayland-wire-boundary PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 30
    )
    add_test(NAME security-owner-native-probe-progress
        COMMAND linura-security-owner-wayland-tests --native-probe-progress
    )
    set_tests_properties(security-owner-native-probe-progress PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 20
    )

    add_executable(linura-security-owner-sleep-tests tests/native_sleep_fence.cpp)
    target_link_libraries(linura-security-owner-sleep-tests PRIVATE
        linura-security-owner-mechanisms)
    target_compile_options(linura-security-owner-sleep-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror
    )
    add_test(NAME security-owner-native-sleep-coverage-fence
        COMMAND linura-security-owner-sleep-tests)
    set_tests_properties(security-owner-native-sleep-coverage-fence PROPERTIES TIMEOUT 20)

    add_executable(linura-security-owner-transition-tests tests/native_transition_fence.cpp)
    target_link_libraries(linura-security-owner-transition-tests PRIVATE
        linura-security-owner-mechanisms)
    target_compile_options(linura-security-owner-transition-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror
    )
    add_test(NAME security-owner-transition-coverage-fence
        COMMAND linura-security-owner-transition-tests)
    set_tests_properties(security-owner-transition-coverage-fence PROPERTIES TIMEOUT 20)

    add_executable(linura-security-owner-launch-tests tests/native_launch.cpp)
    target_link_libraries(linura-security-owner-launch-tests PRIVATE
        linura-security-owner-mechanisms)
    target_compile_options(linura-security-owner-launch-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror
    )
    add_test(NAME security-owner-launch-wire-boundary
        COMMAND linura-security-owner-launch-tests)
    set_tests_properties(security-owner-launch-wire-boundary PROPERTIES TIMEOUT 20)

    find_program(LINURA_TEST_DBUS_DAEMON dbus-daemon REQUIRED)
    target_compile_definitions(linura-security-owner-connection-dispatch-tests PRIVATE
        LINURA_TEST_DBUS_DAEMON="${LINURA_TEST_DBUS_DAEMON}")
    add_executable(linura-security-owner-display-startup-reply-tests tests/native_display_startup_reply.cpp)
    target_link_libraries(linura-security-owner-display-startup-reply-tests PRIVATE linura-security-owner-mechanisms)
    target_compile_definitions(linura-security-owner-display-startup-reply-tests PRIVATE
        LINURA_TEST_DBUS_DAEMON="${LINURA_TEST_DBUS_DAEMON}")
    target_compile_options(linura-security-owner-display-startup-reply-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion)
    add_test(NAME security-owner-display-startup-reply-boundary COMMAND linura-security-owner-display-startup-reply-tests)
    set_tests_properties(security-owner-display-startup-reply-boundary PROPERTIES TIMEOUT 15)
    add_executable(linura-security-owner-sleep-supervisor-tests tests/native_sleep_supervisor.cpp)
    target_link_libraries(linura-security-owner-sleep-supervisor-tests PRIVATE
        linura-security-owner-mechanisms)
    target_compile_definitions(linura-security-owner-sleep-supervisor-tests PRIVATE
        LINURA_TEST_DBUS_DAEMON="${LINURA_TEST_DBUS_DAEMON}")
    target_compile_options(linura-security-owner-sleep-supervisor-tests PRIVATE
        -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
    add_test(NAME security-owner-sleep-supervisor-reply-boundary
        COMMAND linura-security-owner-sleep-supervisor-tests)
    set_tests_properties(security-owner-sleep-supervisor-reply-boundary PROPERTIES TIMEOUT 20)
    if(LINURA_SECURITY_OWNER_NATIVE_AUTH)
        add_executable(linura-security-owner-assistive-tests tests/native_assistive.cpp)
        target_link_libraries(linura-security-owner-assistive-tests PRIVATE
            linura-security-owner-auth
        )
        target_compile_options(linura-security-owner-assistive-tests PRIVATE
            -UNDEBUG -Wall -Wextra -Wpedantic -Werror
        )
        add_test(NAME security-owner-assistive-metadata-boundary
            COMMAND linura-security-owner-assistive-tests
        )
        set_tests_properties(security-owner-assistive-metadata-boundary PROPERTIES TIMEOUT 20)

        add_executable(linura-security-owner-runtime-tests tests/native_runtime.cpp)
        target_link_libraries(linura-security-owner-runtime-tests PRIVATE
            linura-security-owner-runtime)
        target_compile_options(linura-security-owner-runtime-tests PRIVATE
            -UNDEBUG -Wall -Wextra -Wpedantic -Werror
        )
        add_test(NAME security-owner-runtime-boundary
            COMMAND linura-security-owner-runtime-tests
                "${LINURA_SECURITY_OWNER_CONTRACT}" "$<TARGET_FILE:linura-security-owner>")
        set_tests_properties(security-owner-runtime-boundary PROPERTIES
            ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 20
        )
        add_executable(linura-security-owner-auth-tests tests/authentication_boundary.cpp)
        target_link_libraries(linura-security-owner-auth-tests PRIVATE
            linura-security-owner-auth
        )
        target_compile_options(linura-security-owner-auth-tests PRIVATE
            -UNDEBUG -Wall -Wextra -Wpedantic -Werror
        )
        add_test(NAME security-owner-authentication-boundary
            COMMAND linura-security-owner-auth-tests
        )
        set_tests_properties(security-owner-authentication-boundary PROPERTIES
            ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 20
        )
    endif()
endif()
