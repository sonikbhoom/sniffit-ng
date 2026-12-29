cmake_minimum_required(VERSION 3.16)
project(sniffit_ng VERSION 0.2.6 LANGUAGES C)

include(GNUInstallDirs)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

include(CTest)
find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)
pkg_check_modules(NCURSESW REQUIRED IMPORTED_TARGET ncursesw)
pkg_check_modules(CURL REQUIRED IMPORTED_TARGET libcurl)
pkg_check_modules(SQLITE3 REQUIRED IMPORTED_TARGET sqlite3>=3.31)
option(SNIFFIT_NG_ENABLE_SANITIZERS "Build with AddressSanitizer and UBSan" OFF)
option(SNIFFIT_NG_BUILD_PACKET_FUZZER "Build the Clang/libFuzzer Ethernet/SLL packet parser target" OFF)
set(SNIFFIT_NG_CUSTOM_HTTP_DECODER_SOURCE "" CACHE FILEPATH
    "Optional user-supplied HTTP metadata extension source (disabled by default)")
set(SNIFFIT_NG_CUSTOM_PROTOCOL_DECODER_SOURCE "" CACHE FILEPATH
    "Optional user-supplied protocol decoder extension source (disabled by default)")

add_library(sniffit_packet STATIC src/packet.c)
target_include_directories(sniffit_packet PUBLIC include)

add_library(sniffit_ipv6_reassembly STATIC src/ipv6_reassembly.c)
target_include_directories(sniffit_ipv6_reassembly PUBLIC include)

add_library(sniffit_inspect STATIC src/packet_inspect.c)
target_include_directories(sniffit_inspect PUBLIC include)
target_link_libraries(sniffit_inspect PUBLIC sniffit_packet)

add_library(sniffit_decoder_modes STATIC src/decoder_modes.c)
target_include_directories(sniffit_decoder_modes PUBLIC include)

if(SNIFFIT_NG_BUILD_PACKET_FUZZER)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "SNIFFIT_NG_BUILD_PACKET_FUZZER requires Clang with libFuzzer")
    endif()
    add_executable(fuzz_packet tests/fuzz_packet.c src/packet.c)
    target_include_directories(fuzz_packet PRIVATE include)
    target_compile_options(fuzz_packet PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer
    )
    target_link_options(fuzz_packet PRIVATE -fsanitize=fuzzer,address,undefined)
endif()

add_library(sniffit_decode STATIC
    src/protocol_decode.c
    src/decode_icmp.c
    src/decode_tcp.c
    src/decode_telnet.c
    src/decode_ssh.c
    src/decode_http.c
    src/decode_udp.c
    src/decode_ssdp.c
    src/decode_igmp.c
    src/decode_snmp.c
    src/decode_vrrp.c
    src/decode_dns.c
    src/decode_dhcp4.c
    src/decode_ntp.c
    src/decode_tls.c
    src/decode_quic.c
    src/decode_rtp.c
    src/decode_rtcp.c
    src/decode_syslog.c
    src/decode_radius.c
    src/decode_tacacs.c
    src/decode_icmpv6.c
    src/decode_ndp.c
    src/decode_dhcp6.c
    src/decode_ospf3.c
    src/decode_ripng.c
    src/decode_arp.c
    src/decode_lldp.c
    src/decode_cdp.c
    src/decode_stp.c
    src/decode_rstp.c
    src/decode_lacp.c
    src/decode_bgp.c
    src/decode_ospf2.c
    src/decode_isis.c
    src/decode_rip.c
    src/decode_hsrp.c
    src/decode_glbp.c
    src/decode_mpls.c
    src/decode_gre.c
    src/decode_ipip.c
    src/decode_vxlan.c
    src/decode_geneve.c
)
if(SNIFFIT_NG_CUSTOM_HTTP_DECODER_SOURCE)
    target_sources(sniffit_decode PRIVATE "${SNIFFIT_NG_CUSTOM_HTTP_DECODER_SOURCE}")
else()
    target_sources(sniffit_decode PRIVATE src/decode_http_extension_default.c)
endif()
if(SNIFFIT_NG_CUSTOM_PROTOCOL_DECODER_SOURCE)
    target_sources(sniffit_decode PRIVATE "${SNIFFIT_NG_CUSTOM_PROTOCOL_DECODER_SOURCE}")
else()
    target_sources(sniffit_decode PRIVATE src/decode_protocol_extension_default.c)
endif()
target_include_directories(sniffit_decode PUBLIC include PRIVATE src)
target_link_libraries(sniffit_decode PUBLIC sniffit_packet sniffit_decoder_modes)

add_library(sniffit_scan STATIC src/scan_classify.c)
target_include_directories(sniffit_scan PUBLIC include)
target_link_libraries(sniffit_scan PUBLIC sniffit_packet)

add_library(sniffit_detection_nemesiis STATIC src/detection_nemesiis.c)
target_include_directories(sniffit_detection_nemesiis PUBLIC include)
target_link_libraries(sniffit_detection_nemesiis PUBLIC sniffit_packet)

add_library(sniffit_detection_log STATIC src/detection_log.c)
target_include_directories(sniffit_detection_log PUBLIC include)
target_link_libraries(sniffit_detection_log PUBLIC sniffit_detection_nemesiis sniffit_capture)
target_compile_definitions(sniffit_detection_log PRIVATE _DEFAULT_SOURCE)

add_library(sniffit_flow STATIC src/flow.c)
target_include_directories(sniffit_flow PUBLIC include)
target_link_libraries(sniffit_flow PUBLIC sniffit_packet sniffit_decode sniffit_scan sniffit_detection_nemesiis)

add_library(sniffit_capture STATIC src/capture.c)
target_include_directories(sniffit_capture PUBLIC include)
target_link_libraries(sniffit_capture PUBLIC PkgConfig::PCAP)
target_compile_definitions(sniffit_capture PRIVATE _DEFAULT_SOURCE)

add_library(sniffit_pcap_writer STATIC src/pcap_writer.c)
target_include_directories(sniffit_pcap_writer PUBLIC include)
target_link_libraries(sniffit_pcap_writer PUBLIC PkgConfig::PCAP)
target_compile_definitions(sniffit_pcap_writer PRIVATE _DEFAULT_SOURCE)

add_library(sniffit_arp STATIC
    src/arp_state.c src/arp_log.c src/arp_rotation.c src/arp_config.c src/arp_replay.c src/arp_analysis.c
    src/arp_view.c src/arp_vendor.c
)
target_include_directories(sniffit_arp PUBLIC include)
target_link_libraries(sniffit_arp PUBLIC sniffit_decode sniffit_capture sniffit_pcap_writer)

add_library(sniffit_arp_ui STATIC src/arp_ui.c)
target_include_directories(sniffit_arp_ui PUBLIC include)
target_link_libraries(sniffit_arp_ui PUBLIC sniffit_arp PkgConfig::NCURSESW)

add_library(sniffit_stp_state STATIC src/stp_state.c)
add_library(sniffit_lacp_state STATIC src/lacp_state.c)
add_library(sniffit_routing_state STATIC src/routing_state.c)
target_include_directories(sniffit_lacp_state PUBLIC include)
target_include_directories(sniffit_routing_state PUBLIC include)
target_include_directories(sniffit_stp_state PUBLIC include)

add_library(sniffit_monitor STATIC src/monitor.c)
target_include_directories(sniffit_monitor PUBLIC include)
target_link_libraries(sniffit_monitor PUBLIC sniffit_capture sniffit_flow sniffit_ipv6_reassembly sniffit_stp_state sniffit_lacp_state sniffit_routing_state)

add_library(sniffit_payload_log STATIC src/payload_log.c)
target_include_directories(sniffit_payload_log PUBLIC include)
target_link_libraries(sniffit_payload_log PUBLIC sniffit_packet)
target_compile_definitions(sniffit_payload_log PRIVATE _DEFAULT_SOURCE)

add_library(sniffit_priority_log STATIC src/priority_log.c)
target_include_directories(sniffit_priority_log PUBLIC include)
target_link_libraries(sniffit_priority_log PUBLIC sniffit_packet sniffit_config)
target_compile_definitions(sniffit_priority_log PRIVATE _DEFAULT_SOURCE)

add_library(sniffit_privilege STATIC src/privilege.c)
target_include_directories(sniffit_privilege PUBLIC include)

add_library(sniffit_scan_db STATIC src/scan_db.c)
target_include_directories(sniffit_scan_db PUBLIC include)
target_link_libraries(sniffit_scan_db PUBLIC sniffit_scan sniffit_capture PkgConfig::SQLITE3)
target_compile_definitions(sniffit_scan_db PRIVATE _DEFAULT_SOURCE)

add_library(sniffit_network_info STATIC src/network_info.c)
target_include_directories(sniffit_network_info PUBLIC include)
target_compile_definitions(sniffit_network_info PRIVATE _DEFAULT_SOURCE)
target_link_libraries(sniffit_network_info PUBLIC PkgConfig::CURL)

add_library(sniffit_config STATIC src/config.c)
target_include_directories(sniffit_config PUBLIC include)
target_link_libraries(sniffit_config PUBLIC sniffit_decoder_modes)

add_library(sniffit_ui STATIC src/ui.c src/ui_startup.c)
target_include_directories(sniffit_ui PUBLIC include)
target_sources(sniffit_ui PRIVATE src/ui_window.c src/icmp_payload_view.c)
target_link_libraries(sniffit_ui PUBLIC sniffit_monitor sniffit_config sniffit_scan PkgConfig::NCURSESW)

set(SNIFFIT_NG_FRONTEND_LIBRARIES
    sniffit_ui sniffit_payload_log sniffit_priority_log sniffit_pcap_writer sniffit_privilege
    sniffit_network_info sniffit_config sniffit_inspect sniffit_detection_log
)

function(add_sniffit_ng_frontend target profile)
    add_executable(${target} src/main.c)
    target_compile_definitions(${target} PRIVATE
        SNIFFIT_NG_VERSION="${PROJECT_VERSION}"
        SNIFFIT_NG_SERVICE_PROFILE=${profile}
    )
    target_link_libraries(${target} PRIVATE ${SNIFFIT_NG_FRONTEND_LIBRARIES})
endfunction()

add_sniffit_ng_frontend(sniffit-ng SN_UI_SERVICE_GENERAL)
add_sniffit_ng_frontend(sniffit-dns SN_UI_SERVICE_DNS)
add_sniffit_ng_frontend(sniffit-lan SN_UI_SERVICE_LAN)
add_sniffit_ng_frontend(sniffit-routing SN_UI_SERVICE_ROUTING)
add_sniffit_ng_frontend(sniffit-scancap SN_UI_SERVICE_SCAN)
target_compile_definitions(sniffit-scancap PRIVATE SNIFFIT_NG_SCAN_DATABASE=1)
target_link_libraries(sniffit-scancap PRIVATE sniffit_scan_db)

add_executable(arpwatch-ng-tui src/arp_main.c)
target_link_libraries(arpwatch-ng-tui PRIVATE
    sniffit_arp_ui sniffit_privilege sniffit_network_info
)

# Both applications are part of the default build; this target names them explicitly.
add_custom_target(apps DEPENDS
    sniffit-ng sniffit-dns sniffit-lan sniffit-routing sniffit-scancap arpwatch-ng-tui
)

install(TARGETS sniffit-ng sniffit-dns sniffit-lan sniffit-routing sniffit-scancap arpwatch-ng-tui
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
install(PROGRAMS scripts/sniffit-ng-scanmap.py
    DESTINATION ${CMAKE_INSTALL_BINDIR}
    RENAME sniffit-ng-scanmap
)
install(PROGRAMS scripts/sniffit-scancap-assemble.py
    DESTINATION ${CMAKE_INSTALL_BINDIR}
    RENAME sniffit-scancap-assemble
)
install(FILES scripts/scanmap-report.html scripts/scanmap-world.geojson
    DESTINATION ${CMAKE_INSTALL_DATADIR}/sniffit-ng
)
install(FILES README.md LICENSE
    DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/sniffit-ng
)
install(FILES LICENSE
    DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/sniffit-ng
    RENAME copyright
)
install(FILES sniffit-ng.conf.example
    DESTINATION ${CMAKE_INSTALL_DATADIR}/sniffit-ng
)
install(FILES arpwatch-ng.conf.example
    DESTINATION ${CMAKE_INSTALL_DATADIR}/arpwatch-ng
)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(sniffit_packet PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_inspect PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_decoder_modes PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_flow PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_decode PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_capture PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_pcap_writer PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_arp PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_arp_ui PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_monitor PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_payload_log PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_priority_log PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_privilege PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_network_info PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_config PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_ui PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit-ng PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit-scancap PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_detection_nemesiis PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_detection_log PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(sniffit_scan_db PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
    target_compile_options(arpwatch-ng-tui PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
    )
endif()

if(BUILD_TESTING)
    add_executable(test_packet tests/test_packet.c)
    target_link_libraries(test_packet PRIVATE sniffit_packet)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_packet PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME packet_parser COMMAND test_packet)

    add_executable(test_ipv6_reassembly tests/test_ipv6_reassembly.c)
    target_link_libraries(test_ipv6_reassembly PRIVATE sniffit_ipv6_reassembly)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_ipv6_reassembly PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME ipv6_reassembly COMMAND test_ipv6_reassembly)

    add_executable(test_protocol_decode tests/test_protocol_decode.c)
    target_include_directories(test_protocol_decode PRIVATE src)
    target_link_libraries(test_protocol_decode PRIVATE sniffit_decode)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_protocol_decode PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME protocol_decoders COMMAND test_protocol_decode)

    add_executable(test_flow tests/test_flow.c)
    target_link_libraries(test_flow PRIVATE sniffit_flow)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_flow PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME flow_state COMMAND test_flow)

    add_executable(test_capture tests/test_capture.c)
    target_link_libraries(test_capture PRIVATE sniffit_capture sniffit_packet PkgConfig::PCAP)
    target_compile_definitions(test_capture PRIVATE _DEFAULT_SOURCE)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_capture PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME capture_offline COMMAND test_capture)

    add_executable(test_pcap_writer tests/test_pcap_writer.c)
    target_link_libraries(test_pcap_writer PRIVATE sniffit_pcap_writer sniffit_capture sniffit_arp)
    target_compile_definitions(test_pcap_writer PRIVATE _DEFAULT_SOURCE)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_pcap_writer PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME pcap_writer COMMAND test_pcap_writer)

    add_executable(test_capture_pipeline tests/test_capture_pipeline.c)
    target_link_libraries(test_capture_pipeline PRIVATE
        sniffit_monitor sniffit_inspect sniffit_arp PkgConfig::PCAP
    )
    target_compile_definitions(test_capture_pipeline PRIVATE _DEFAULT_SOURCE)
    target_compile_definitions(test_capture_pipeline PRIVATE
        ARP_CLI_PATH="$<TARGET_FILE:arpwatch-ng-tui>"
    )
    add_dependencies(test_capture_pipeline arpwatch-ng-tui)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_capture_pipeline PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME capture_pipeline COMMAND test_capture_pipeline)
    add_test(NAME arp_cli_help COMMAND arpwatch-ng-tui --help)
    add_test(NAME arp_cli_live_tui_requires_terminal
        COMMAND arpwatch-ng-tui --interface lo --config /dev/null --tui)
    set_tests_properties(arp_cli_live_tui_requires_terminal PROPERTIES WILL_FAIL TRUE)

    add_executable(test_arp_analysis tests/test_arp_analysis.c)
    target_link_libraries(test_arp_analysis PRIVATE sniffit_arp)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_arp_analysis PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME arp_analysis COMMAND test_arp_analysis)

    add_executable(test_arp_view tests/test_arp_view.c)
    target_link_libraries(test_arp_view PRIVATE sniffit_arp)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_arp_view PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME arp_view COMMAND test_arp_view)

    add_executable(test_arp_capture_filter tests/test_arp_capture_filter.c)
    target_link_libraries(test_arp_capture_filter PRIVATE sniffit_arp PkgConfig::PCAP)
    target_compile_definitions(test_arp_capture_filter PRIVATE _DEFAULT_SOURCE)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_arp_capture_filter PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME arp_capture_filter COMMAND test_arp_capture_filter)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        find_library(ARP_UTIL_LIBRARY util)
        add_executable(test_arp_ui_pty tests/test_arp_ui_pty.c)
        target_link_libraries(test_arp_ui_pty PRIVATE sniffit_arp_ui ${ARP_UTIL_LIBRARY})
        target_compile_definitions(test_arp_ui_pty PRIVATE
            ARP_CLI_PATH="$<TARGET_FILE:arpwatch-ng-tui>"
            _DEFAULT_SOURCE
        )
        add_dependencies(test_arp_ui_pty arpwatch-ng-tui)
        if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
            target_compile_options(test_arp_ui_pty PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
            )
        endif()
        add_test(NAME arp_ui_pty COMMAND test_arp_ui_pty)
        set_tests_properties(arp_ui_pty PROPERTIES TIMEOUT 30)
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(test_capture_live tests/test_capture_live.c)
        target_link_libraries(test_capture_live PRIVATE
            sniffit_capture sniffit_packet sniffit_privilege
        )
        target_compile_definitions(test_capture_live PRIVATE _DEFAULT_SOURCE)
        if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
            target_compile_options(test_capture_live PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
            )
        endif()
        add_test(NAME capture_live_loopback COMMAND test_capture_live)
        set_tests_properties(capture_live_loopback PROPERTIES
            SKIP_RETURN_CODE 77
            TIMEOUT 10
        )
    endif()

    add_executable(test_monitor tests/test_monitor.c)
    target_link_libraries(test_monitor PRIVATE sniffit_monitor sniffit_stp_state)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_monitor PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME monitor_pipeline COMMAND test_monitor)

    add_executable(test_stp_state tests/test_stp_state.c)
    target_link_libraries(test_stp_state PRIVATE sniffit_stp_state)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_stp_state PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME stp_state COMMAND test_stp_state)

    add_executable(test_lacp_state tests/test_lacp_state.c)
    target_link_libraries(test_lacp_state PRIVATE sniffit_lacp_state)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_lacp_state PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME lacp_state COMMAND test_lacp_state)

    add_executable(test_routing_state tests/test_routing_state.c)
    target_link_libraries(test_routing_state PRIVATE sniffit_routing_state)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_routing_state PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME routing_state COMMAND test_routing_state)

    add_executable(test_payload_log tests/test_payload_log.c)
    target_link_libraries(test_payload_log PRIVATE sniffit_payload_log)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_payload_log PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME payload_logging COMMAND test_payload_log)

    add_executable(test_privilege tests/test_privilege.c)
    target_link_libraries(test_privilege PRIVATE sniffit_privilege)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_privilege PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME privilege_drop COMMAND test_privilege)
    set_tests_properties(privilege_drop PROPERTIES SKIP_RETURN_CODE 77)

    add_test(NAME cli_help COMMAND sniffit-ng --help)
    add_test(NAME cli_version COMMAND sniffit-ng --version)
    add_test(NAME cli_inspection_requires_ack
        COMMAND sniffit-ng --read-pcap /dev/null --inspect-payloads)
    set_tests_properties(cli_inspection_requires_ack PROPERTIES WILL_FAIL TRUE)
    add_test(NAME cli_write_pcap_requires_source
        COMMAND sniffit-ng --write-pcap ${CMAKE_CURRENT_BINARY_DIR}/unused-output.pcap)
    set_tests_properties(cli_write_pcap_requires_source PROPERTIES WILL_FAIL TRUE)

    add_executable(test_priority_log tests/test_priority_log.c)
    target_link_libraries(test_priority_log PRIVATE sniffit_priority_log)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_priority_log PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME priority_log COMMAND test_priority_log)

    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        add_test(NAME scanmap_tool
            COMMAND ${Python3_EXECUTABLE} -m unittest discover -s ${CMAKE_CURRENT_SOURCE_DIR}/tests/scanmap -v)
    endif()

    add_executable(test_ui_window tests/test_ui_window.c src/ui_window.c)
    target_include_directories(test_ui_window PRIVATE include)
    target_link_libraries(test_ui_window PRIVATE sniffit_scan)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_ui_window PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME ui_window COMMAND test_ui_window)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        find_library(UTIL_LIBRARY util)
        add_executable(test_ui_pty tests/test_ui_pty.c)
        target_link_libraries(test_ui_pty PRIVATE sniffit_ui ${UTIL_LIBRARY})
        target_compile_definitions(test_ui_pty PRIVATE
            GENERAL_CLI_PATH="$<TARGET_FILE:sniffit-ng>"
            DNS_CLI_PATH="$<TARGET_FILE:sniffit-dns>"
            LAN_CLI_PATH="$<TARGET_FILE:sniffit-lan>"
            ROUTING_CLI_PATH="$<TARGET_FILE:sniffit-routing>"
            SCANCAP_CLI_PATH="$<TARGET_FILE:sniffit-scancap>"
        )
        add_dependencies(test_ui_pty sniffit-ng sniffit-dns sniffit-lan sniffit-routing sniffit-scancap)
        if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
            target_compile_options(test_ui_pty PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
            )
        endif()
        add_test(NAME ui_curses_pty COMMAND test_ui_pty)
        set_tests_properties(ui_curses_pty PROPERTIES TIMEOUT 15)
    endif()

    add_executable(test_config tests/test_config.c)
    target_link_libraries(test_config PRIVATE sniffit_config)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_config PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME config_validation COMMAND test_config)

    add_executable(test_network_info tests/test_network_info.c)
    target_link_libraries(test_network_info PRIVATE sniffit_network_info)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_network_info PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME network_info COMMAND test_network_info)

    add_executable(test_icmp_payload_view
        tests/test_icmp_payload_view.c src/icmp_payload_view.c
    )
    target_include_directories(test_icmp_payload_view PRIVATE include)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_icmp_payload_view PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME icmp_payload_view COMMAND test_icmp_payload_view)

    add_executable(test_detection_log tests/test_detection_log.c)
    target_link_libraries(test_detection_log PRIVATE sniffit_detection_log)
    target_compile_definitions(test_detection_log PRIVATE _DEFAULT_SOURCE)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_detection_log PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME detection_log COMMAND test_detection_log)

    add_executable(test_detection_nemesiis tests/test_detection_nemesiis.c)
    target_link_libraries(test_detection_nemesiis PRIVATE sniffit_detection_nemesiis)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_detection_nemesiis PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME detection_nemesiis COMMAND test_detection_nemesiis)

    add_executable(test_scan_classify tests/test_scan_classify.c)
    target_link_libraries(test_scan_classify PRIVATE sniffit_monitor PkgConfig::PCAP)
    target_compile_definitions(test_scan_classify PRIVATE _DEFAULT_SOURCE)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_scan_classify PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME scan_classify COMMAND test_scan_classify)

    add_executable(test_scan_db tests/test_scan_db.c)
    target_link_libraries(test_scan_db PRIVATE sniffit_scan_db PkgConfig::SQLITE3)
    target_compile_definitions(test_scan_db PRIVATE _DEFAULT_SOURCE)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_scan_db PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        )
    endif()
    add_test(NAME scan_db COMMAND test_scan_db ${CMAKE_CURRENT_BINARY_DIR}/scan-db-fixture)
    set_tests_properties(scan_db PROPERTIES FIXTURES_SETUP scan_db_fixture)
    if(Python3_Interpreter_FOUND)
        add_test(NAME scancap_assemble
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/sniffit-scancap-assemble.py
                --dir ${CMAKE_CURRENT_BINARY_DIR}/scan-db-fixture/scancap
                --output ${CMAKE_CURRENT_BINARY_DIR}/scan-db-fixture/assembled.sqlite3
                --force --report)
        set_tests_properties(scancap_assemble PROPERTIES
            FIXTURES_REQUIRED scan_db_fixture
            PASS_REGULAR_EXPRESSION "fingerprint_change.*198\\.51\\.100\\.7")
    endif()
    add_test(NAME scancap_cli_version COMMAND sniffit-scancap --version)
endif()

if(BUILD_TESTING AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    get_property(test_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
    foreach(test_target IN LISTS test_targets)
        if(test_target MATCHES "^test_")
            target_compile_options(${test_target} PRIVATE -UNDEBUG)
        endif()
    endforeach()
endif()

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND SNIFFIT_NG_ENABLE_SANITIZERS)
    foreach(target sniffit_packet sniffit_decoder_modes sniffit_detection_nemesiis sniffit_detection_log sniffit_scan sniffit_scan_db sniffit_flow sniffit_capture sniffit_pcap_writer sniffit_arp sniffit_arp_ui sniffit_monitor sniffit_payload_log sniffit_priority_log sniffit_privilege sniffit_network_info sniffit_config sniffit_ui sniffit-ng sniffit-dns sniffit-lan sniffit-routing sniffit-scancap arpwatch-ng-tui test_priority_log test_ui_window test_ui_pty test_config test_network_info test_icmp_payload_view test_pcap_writer test_arp_capture_filter test_arp_ui_pty test_scan_classify test_scan_db test_detection_nemesiis test_detection_log)
        target_compile_options(${target} PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(${target} PUBLIC -fsanitize=address,undefined)
    endforeach()
endif()

set(CPACK_PACKAGE_NAME "sniffit-ng")
set(CPACK_PACKAGE_VENDOR "Sniffit NG contributors")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Defensive network protocol monitor")
set(CPACK_PACKAGE_DESCRIPTION
    "Sniffit NG provides a general flow monitor and shared-core DNS, mDNS, LAN IPv4, routing, tunnel, and scan-capture profiles, bounded protocol state summaries, and the separate arpwatch-ng-tui ARP monitor.")
set(CPACK_PACKAGE_LICENSE "Apache-2.0")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGE_CONTACT "Sniffit NG maintainers")
set(CPACK_PACKAGE_HOMEPAGE_URL "https://github.com/sonikbhoom/sniffit-ng")
set(CPACK_PACKAGE_DIRECTORY "${CMAKE_BINARY_DIR}/packages")
set(CPACK_PACKAGE_FILE_NAME "${CPACK_PACKAGE_NAME}-${PROJECT_VERSION}-${CMAKE_SYSTEM_PROCESSOR}")
set(CPACK_PACKAGING_INSTALL_PREFIX "/usr")
set(SNIFFIT_NG_RPM_SIGNING_KEY "" CACHE STRING
    "Optional GPG secret-key name used by scripts/sign-rpm-package.sh")
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(CPACK_GENERATOR "RPM;DEB")
    set(CPACK_RPM_PACKAGE_RELEASE "1")
    set(CPACK_RPM_PACKAGE_LICENSE "Apache-2.0")
    set(CPACK_RPM_PACKAGE_AUTOREQPROV ON)
    set(CPACK_RPM_PACKAGE_REQUIRES "python3")
    set(CPACK_DEBIAN_PACKAGE_MAINTAINER "Sniffit NG maintainers")
    set(CPACK_DEBIAN_PACKAGE_SECTION "net")
    set(CPACK_DEBIAN_PACKAGE_DEPENDS
        "libc6, libncursesw6, libtinfo6, libpcap0.8 | libpcap0.8t64, libcurl4 | libcurl4t64, libsqlite3-0, python3")
    set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
else()
    set(CPACK_GENERATOR "TGZ")
endif()

include(CPack)
