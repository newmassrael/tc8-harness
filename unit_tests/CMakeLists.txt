# Unit tests (GoogleTest). TC8 SCXML state-machine cases live in tests/
# at the repo root; this directory is for C++-level harness unit tests.

# GoogleTest at one pinned tag, from wherever the build environment holds it.
# An installed GoogleTest of exactly that version is taken first (CMake 3.24+:
# FIND_PACKAGE_ARGS); the environment flake.nix declares installs it, so a build
# there fetches nothing at configure time. Anywhere else FetchContent clones the
# tag, as before (Ubuntu's libgtest-dev ships sources only, and a distribution's
# installed GoogleTest is some other version, which EXACT turns away). Both
# routes define the same GTest:: targets the tests link. flake.nix checks that
# the tag here and the commit it builds name the same release.
include(FetchContent)
set(_tc8_gtest_find_package "")
if(CMAKE_VERSION VERSION_GREATER_EQUAL 3.24)
    set(_tc8_gtest_find_package FIND_PACKAGE_ARGS 1.14.0 EXACT CONFIG NAMES GTest)
endif()
FetchContent_Declare(googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG        v1.14.0
    ${_tc8_gtest_find_package}
)
# Prevent GoogleTest from overriding the parent project's compiler /
# linker settings on Windows. No-op on Linux but harmless.
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

# The harness internals under test — pcap capture, the expect/summary CLI helpers,
# the SCE case registry + spec inventory, and the socket responders — live in the
# tc8_harness_core library defined at the top level, which the tester executable ALSO
# links. Every test therefore exercises the exact objects the main binary ships.
# (This was a separate testable archive defined here until the shared core folded
# both consumers onto one set, removing the tester<->tests duplication.)
# Threads is imported for the test executables that link it directly (below);
# tc8_harness_core already carries it transitively via tc8_stimulus.
find_package(Threads REQUIRED)

# DELIBERATE: test TUs are NOT strict-gated. GoogleTest's own macros (EXPECT_*/
# TEST) and headers expand C-style casts and sign conversions that -Wold-style-cast
# / -Wsign-conversion / -Werror would flag in every test, drowning real signal.
# The code UNDER test is strict-gated where it lives (tc8_harness_core + the
# engine/DUT libraries carry tc8_enable_strict_warnings); the tests exercise it.
function(tc8_add_unit_test name)
    add_executable(${name} ${name}.cpp)
    target_link_libraries(${name} PRIVATE
        tc8_harness_core
        GTest::gtest
        GTest::gtest_main
    )
    target_include_directories(${name} PRIVATE
        ${PROJECT_SOURCE_DIR}/include
    )
    add_test(NAME ${name} COMMAND ${name})
endfunction()

# Strict-set compile witness for tc8/net/link_control.h (the only net header
# with no strict production consumer — rtnetlink.h is now strict-compiled via the
# strict-gated tc8_linux_backend, but link_control.h is included only by unit-test
# TUs, which are not strict-gated). Without this, a glibc-macro cast/conversion
# leak into link_control.h would surface only when a strict first-party consumer
# (an OEM conformance case) hit it. This OBJECT target compiles it UNDER the strict
# gate so the contract is build-enforced and cannot regress. Compile, no link.
add_library(net_headers_strict_guard OBJECT net_headers_strict_guard.cpp)
# tc8/net/link_control.h is namespaced under the public include/ root.
target_include_directories(net_headers_strict_guard PRIVATE
    ${PROJECT_SOURCE_DIR}/include)
tc8_enable_strict_warnings(net_headers_strict_guard)

# Compile-only witness: the testability server builds for a single-task target
# (-DTC8_REACTOR_SINGLE_THREAD), i.e. with no std::thread/mutex/future and no
# owned-thread reactor entry. Object only, no link/run — the runtime single-task
# proof is reactor_single_thread_test; this guards that protocol_server.cpp itself
# stays compilable on the no-threads path (the T2G / RTOS build), so a stray
# threaded call there is caught in CI, not only when the arm build runs.
add_library(testability_single_thread_check OBJECT
    ${PROJECT_SOURCE_DIR}/src/testability/protocol_server.cpp)
target_compile_definitions(testability_single_thread_check PRIVATE TC8_REACTOR_SINGLE_THREAD)
target_include_directories(testability_single_thread_check PRIVATE
    ${PROJECT_SOURCE_DIR}/include
)

# Hermetic functional cover for the rtnetlink walk helpers (nlmsgOk/Next, rtaOk/
# Next, nlmsgData/rtaData): a synthetic RTM_NEWNEIGH dump walked in memory, no
# privilege. The privileged netns neighbor fixture self-skips without CAP_NET_ADMIN
# and walks an empty lo table, so rtaOk/rtaNext/rtaData run nowhere else in the
# hosted CI lane. Needs only the header (src on the include path) + GTest.
add_executable(rtnetlink_walk_test rtnetlink_walk_test.cpp)
# tc8/net/rtnetlink.h is namespaced under the public include/ root.
target_include_directories(rtnetlink_walk_test PRIVATE
    ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(rtnetlink_walk_test PRIVATE GTest::gtest GTest::gtest_main)
add_test(NAME rtnetlink_walk_test COMMAND rtnetlink_walk_test)

# The reactor compiled for a single-task (no-std::thread) target: -DTC8_REACTOR_
# SINGLE_THREAD excludes <thread>/<mutex>/<future> and the owned-thread entry, so
# this proves the caller-driven core builds and runs where libstdc++ is
# --disable-threads (the T2G / RTOS target). Header-only under test + an in-TU fake
# multiplexer, so it links nothing but GTest and never sees the default reactor.
add_executable(reactor_single_thread_test reactor_single_thread_test.cpp)
target_compile_definitions(reactor_single_thread_test PRIVATE TC8_REACTOR_SINGLE_THREAD)
target_include_directories(reactor_single_thread_test PRIVATE
    ${PROJECT_SOURCE_DIR}/include
)
target_link_libraries(reactor_single_thread_test PRIVATE GTest::gtest GTest::gtest_main)
add_test(NAME reactor_single_thread_test COMMAND reactor_single_thread_test)

tc8_add_unit_test(captured_frame_observer_test)
# The live state stream's file contract (`test --state-stream`); the runner wiring
# that feeds it is pinned in run_capture_test below.
tc8_add_unit_test(state_stream_test)
# The case's own specification steps (`spec_steps.h`) and how they reach that stream.
tc8_add_unit_test(spec_steps_test)
tc8_add_unit_test(bpf_filter_test)
# bpf_filter_test pcap_compiles every group filter to prove the VLAN-aware
# wrap is valid libpcap syntax, so it links libpcap.
target_link_libraries(bpf_filter_test PRIVATE libpcap::libpcap)
# Capture-loss accounting (tc8::CaptureStats + PcapSource::stats()). Exercises
# PcapSource out of the shared testable lib, so it pins the same translation unit
# the main binary runs, and links libpcap for it exactly as bpf_filter_test does
# for the sibling capture source. The live counters need a real capture, so the
# in-tree gate is the offline branch (a savefile reports "not measured", never a
# fabricated zero) plus the tri-state predicate; a live run's `capture :`
# teardown line covers the rest.
tc8_add_unit_test(capture_stats_test)
# Link outages: the tracker, the window-bounded completeness claim, and the timer
# that brings a bounced tester link back up (sce_integration/tester_link.h).
tc8_add_unit_test(link_outage_test)
target_compile_definitions(capture_stats_test PRIVATE
    TC8_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_link_libraries(capture_stats_test PRIVATE libpcap::libpcap)

# The state stream's passive frame observer: the header reader and the tap thread, over
# the committed decode fixture (a live handle needs a privilege this suite lacks; the
# on/off comparison against a real run covers the rest).
tc8_add_unit_test(frame_tap_test)
target_compile_definitions(frame_tap_test PRIVATE
    TC8_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_link_libraries(frame_tap_test PRIVATE libpcap::libpcap)

# The stimulus-axis twin of capture_stats_test above: a verdict rests on both
# "could we have observed it" and "did the stimulus actually happen", and this
# covers the second. Header-only, so no extra link deps.
tc8_add_unit_test(unperformed_stimulus_test)

# The start-order barrier's reader: what the launcher's --go-file says about the
# DUT. Feeds the ledger above (an unproven DUT records an unperformed stimulus),
# and is the half the orchestrator's own Rust tests cannot reach — they pin the
# WRITER. Header-only, so no extra link deps.
tc8_add_unit_test(dut_ready_signal_test)

# A stimulus awaiting an observation: the hold-and-replay that keeps capture order
# intact for the state machine, the unperformed record of an unmet wait, and the
# owning copy of a captured event that holding depends on.
tc8_add_unit_test(stimulus_observation_test)

tc8_add_unit_test(case_registry_test)
# AES-CMAC engine: the RFC 4493 published vectors (the four example MACs plus the
# key-length guard) pin FIPS-197 AES-128 and the CMAC construction. Pure byte
# math, no I/O — links the tc8_crypto engine on top of the shared testable lib.
tc8_add_unit_test(aes_cmac_test)
target_link_libraries(aes_cmac_test PRIVATE tc8_crypto)
# Partial Networking filter: synthetic PNC masks (no OEM cluster IDs) exercise
# the AND-and-test mechanism, the byte offset, short-PDU handling, and the
# fail-fast config guards.
tc8_add_unit_test(pn_filter_test)
target_link_libraries(pn_filter_test PRIVATE tc8_pn)
# CRC Routines: the catalog "123456789" check values (0x4B / 0x29B1) pin the
# CRC-8/SAE-J1850 and CRC-16/CCITT-FALSE definitions against a published external
# reference, so the E2E profiles built on them inherit a verified CRC.
tc8_add_unit_test(crc_test)
target_link_libraries(crc_test PRIVATE tc8_crc)
# E2E Profile 5: protect outputs and check verdicts pinned to the AUTOSAR FO PRS
# E2EProtocol Profile 5 worked vectors (Data ID 0x1234), so the CRC coverage,
# Data ID feed order, little-endian CRC placement, and counter SM are verified.
tc8_add_unit_test(e2e_test)
target_link_libraries(e2e_test PRIVATE tc8_e2e)
# COM signal packing: little-endian (Intel) and big-endian (Motorola sawtooth)
# layouts pinned with hand-derived vectors + pack/unpack round-trips.
tc8_add_unit_test(com_test)
target_link_libraries(com_test PRIVATE tc8_com)
# NM state machine: the canonical AUTOSAR transitions and timer expiries driven
# deterministically through mainFunction()/requestNetwork()/rxNmPdu().
tc8_add_unit_test(nm_test)
target_link_libraries(nm_test PRIVATE tc8_nm)
# SOME/IP-TP transport: segment/reassemble round-trips, the spec example vectors
# (PRS_SOMEIP §4.2.1.4 Table 4.10), out-of-order, overflow, and reception timeout.
tc8_add_unit_test(someiptp_test)
target_link_libraries(someiptp_test PRIVATE tc8_someiptp)
# Synthetic demo middleware module: a fake MiddlewareContext + in-memory backend
# drive the module's lifecycle hermetically, proving the seam composes with the
# engines (the SDK template, examples/demo_middleware_module/).
tc8_add_unit_test(demo_module_test)
target_sources(demo_module_test PRIVATE
    ${PROJECT_SOURCE_DIR}/examples/demo_middleware_module/demo_module.cpp)
# nm/com/e2e/crypto resolve via tc8_harness_core; pn and someiptp are their own
# engine libs, so the demo (which now composes them too) links them explicitly.
target_link_libraries(demo_module_test PRIVATE tc8_pn tc8_someiptp)
target_include_directories(demo_module_test PRIVATE
    ${PROJECT_SOURCE_DIR}/examples/demo_middleware_module)
target_link_libraries(demo_module_test PRIVATE tc8_nm tc8_com tc8_e2e tc8_crypto)

# SCXML-authored middleware module: the same seam as demo_module above, but the
# module's SEQUENCING is authored in examples/scxml_module/utm_module.scxml and
# emitted to C++ by SCE rather than hand-written. The adapter only translates,
# so these tests are the check that the machine (not the adapter) decides which
# primitives a state accepts. Hermetic without a fake context or backend: this
# module owns no data plane, so the Result ID is the whole observable.
tc8_add_unit_test(scxml_module_test)
sce_add_state_machine(
    TARGET     scxml_module_test
    SCXML_FILE ${PROJECT_SOURCE_DIR}/examples/scxml_module/utm_module.scxml)
target_sources(scxml_module_test PRIVATE
    ${PROJECT_SOURCE_DIR}/examples/scxml_module/utm_module_adapter.cpp)
target_include_directories(scxml_module_test PRIVATE
    ${PROJECT_SOURCE_DIR}/examples/scxml_module)
# The generated machine derives from the SCE static execution engine, so the
# emitting target needs the engine's headers and compiled base.
target_link_libraries(scxml_module_test PRIVATE sce_base)
# ETS DUT emission engine (dut/dut_service/ets_emission.*). It is self-contained
# (no CommonAPI/vsomeip deps), so it is compiled directly into the test rather
# than linked from the tc8-dut executable. Covers the trigger-policy timing logic
# (incl. the zero-duration single-shot regression) and the controller's source
# dispatch + owned counters, driven deterministically via the step(now) seam.
# (Threads::Threads is already imported above for tc8_harness_core.)
add_executable(ets_emission_test
    ets_emission_test.cpp
    ${PROJECT_SOURCE_DIR}/dut/dut_service/ets_emission.cpp)
target_include_directories(ets_emission_test PRIVATE
    ${PROJECT_SOURCE_DIR}/dut/dut_service)
target_link_libraries(ets_emission_test PRIVATE
    GTest::gtest GTest::gtest_main Threads::Threads)
add_test(NAME ets_emission_test COMMAND ets_emission_test)

# DUT client-role Method Request wire builder (dut/dut_service/client_mode.*).
# Self-contained raw-UDP firmware (no CommonAPI/vsomeip), compiled directly like
# ets_emission_test. Pins the client-role outbound call wire layout.
add_executable(client_mode_wire_test
    client_mode_wire_test.cpp
    ${PROJECT_SOURCE_DIR}/dut/dut_service/client_mode.cpp)
target_include_directories(client_mode_wire_test PRIVATE
    ${PROJECT_SOURCE_DIR}/dut/dut_service
    ${PROJECT_SOURCE_DIR}/include)
# client_mode.cpp includes tc8/someip/..., namespaced under the public include/ root.
target_link_libraries(client_mode_wire_test PRIVATE
    GTest::gtest GTest::gtest_main Threads::Threads)
add_test(NAME client_mode_wire_test COMMAND client_mode_wire_test)

# Availability-gated Request buffer (dut/dut_service/pending_requests.h): the
# timing-robust callMethod policy split out of VsomeipEtsClientControl so it is
# testable without vsomeip. Drives submit/flush with a recording sender, pinning
# send-when-available, park-when-not, in-order flush, drain, and key isolation.
add_executable(pending_requests_test pending_requests_test.cpp)
target_include_directories(pending_requests_test PRIVATE
    ${PROJECT_SOURCE_DIR}/dut/dut_service)
target_link_libraries(pending_requests_test PRIVATE
    GTest::gtest GTest::gtest_main)
add_test(NAME pending_requests_test COMMAND pending_requests_test)

# Request/release bookkeeping of the client's discovered (service, instance) pairs
# (dut/dut_service/service_requests.h), split out of VsomeipEtsClientControl for the same
# reason: the vsomeip bindings are injected, so the call SEQUENCE the stack sees is
# pinned with a recording fake. The case that matters is release-then-request, which
# must reach request_service twice (a fresh discovery), with no double release at teardown.
add_executable(service_requests_test service_requests_test.cpp)
target_include_directories(service_requests_test PRIVATE
    ${PROJECT_SOURCE_DIR}/dut/dut_service)
target_link_libraries(service_requests_test PRIVATE
    GTest::gtest GTest::gtest_main)
add_test(NAME service_requests_test COMMAND service_requests_test)

# Dynamic UTF-8 string field served through the IEtsEventSink seam
# (dut/dut_service/ets_string_field.h): the wire codec, and the get / set / notify
# behaviour against a recording sink. Synthetic ids; no vsomeip.
add_executable(ets_string_field_test ets_string_field_test.cpp)
target_include_directories(ets_string_field_test PRIVATE
    ${PROJECT_SOURCE_DIR}/dut/dut_service
    ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(ets_string_field_test PRIVATE
    GTest::gtest GTest::gtest_main)
add_test(NAME ets_string_field_test COMMAND ets_string_field_test)

# Response<->Request session correlation (dut/dut_service/response_correlation.h):
# the policy split out of VsomeipEtsClientControl that drops a Response whose
# Session ID matches no Request the DUT sent, so a raw vsomeip client ignores an
# uncorrelated Response like a CommonAPI proxy would. Pins record/accept-once,
# unrecorded + wrong-session rejection, and per-(service,instance,method) isolation.
add_executable(response_correlation_test response_correlation_test.cpp)
target_include_directories(response_correlation_test PRIVATE
    ${PROJECT_SOURCE_DIR}/dut/dut_service)
target_link_libraries(response_correlation_test PRIVATE
    GTest::gtest GTest::gtest_main)
add_test(NAME response_correlation_test COMMAND response_correlation_test)

# DUT-side pollable drain owner (dut/dut_service/pollable_host.h): the receiver an
# extension adopts via IEtsIoHost, drained on the DUT main loop. Backs a fake
# pollable with a non-blocking socketpair so the poll()/onReadable() drain path is
# exercised without a DUT or vsomeip.
add_executable(pollable_host_test pollable_host_test.cpp)
target_include_directories(pollable_host_test PRIVATE
    ${PROJECT_SOURCE_DIR}/dut/dut_service
    ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(pollable_host_test PRIVATE
    GTest::gtest GTest::gtest_main)
add_test(NAME pollable_host_test COMMAND pollable_host_test)

# Warm-suspendInterface lifecycle channel (dut/dut_service/lifecycle_signal.h): the
# Waker-backed queue the detached suspend thread posts Suspend/Reactivate to and the DUT
# main loop drains to dispatch onSuspend/onReactivate (FIFO, lossless, prompt — resolved
# TD-13). Header-only; needs dut/dut_service (the header) + include (tc8/testability/
# io_multiplexer.h for Waker) + this dir (fake_waker.h) + GTest + Threads (the
# concurrent-losslessness test).
find_package(Threads REQUIRED)
add_executable(lifecycle_signal_test lifecycle_signal_test.cpp)
target_include_directories(lifecycle_signal_test PRIVATE
    ${PROJECT_SOURCE_DIR}/dut/dut_service
    ${PROJECT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(lifecycle_signal_test PRIVATE
    GTest::gtest GTest::gtest_main Threads::Threads)
add_test(NAME lifecycle_signal_test COMMAND lifecycle_signal_test)

# Warm-suspendInterface dispatcher (dut/dut_service/lifecycle_dispatcher.h): the
# drain->switch->hook marshalling extracted from dut_main so the enum->hook wiring is
# unit-tested (a transposed switch arm is caught behaviorally) — the extract-and-test parity
# the retired ResumeEdge had. Uses the vsomeip-free ETS facade interfaces (header-only) as
# no-op stubs; needs dut/dut_service + this dir (fake_waker.h) on top of the macro's src/include.
tc8_add_unit_test(lifecycle_dispatcher_test)
target_include_directories(lifecycle_dispatcher_test PRIVATE
    ${PROJECT_SOURCE_DIR}/dut/dut_service
    ${CMAKE_CURRENT_SOURCE_DIR})

tc8_add_unit_test(expect_parser_test)
# The declaration register and the evaluation of a case's declaration requirements.
tc8_add_unit_test(declaration_register_test)
tc8_add_unit_test(someip_sd_builder_test)
tc8_add_unit_test(reliable_teardown_service_test)
tc8_add_unit_test(tcp_client_test)
# The TCP trait base's frame dispatch over a machine with and without a `tcp_observed`
# event: a case that moves on events of its own must still compile.
tc8_add_unit_test(tcp_dispatch_test)
# A case's applicability to the DUT's configuration: trait detection and the skip verdict.
tc8_add_unit_test(case_applicability_test)
# Tester server-role RPC reply builders (buildMethodResponse/buildMethodError):
# byte-level assertions pin the SOME/IP header per PRS_SOMEIP_00701/00757 and
# the Request-ID echo the DUT client correlates on.
tc8_add_unit_test(someip_rpc_reply_test)
tc8_add_unit_test(arp_builder_test)
# Tester-side ARP responder: the pure buildArpReplyForRequest match/reply layout
# and macOfInterface, with no privilege. The live socket/thread plumbing is
# proven separately in arp_responder_privileged_test (needs a veth pair).
tc8_add_unit_test(arp_responder_test)
# Tester-side method responder: the pure parseMethodRequest match/extract over a
# built Eth+IPv4+UDP+SOME/IP Request frame, with no privilege. The live AF_PACKET
# socket plumbing shares the ArpResponder pattern (privileged path covered there).
tc8_add_unit_test(method_responder_test)
# Tester-as-TCP-server accept surface (client-role topology): TcpServer/TcpConnection over a
# loopback round-trip — accept + peer endpoint, server send, peer-FIN observe,
# multi-accept. No privilege (loopback only); no DUT required.
tc8_add_unit_test(tcp_server_test)
# Autonomous TCP-accept adapter (client-role topology): TcpAcceptService folds a non-blocking
# accept into the capture-loop drain (IPollableService) so a DUT that opens the
# reliable connection on its own schedule is accepted without blocking. Loopback
# round-trip, no privilege, no DUT.
tc8_add_unit_test(tcp_accept_service_test)
tc8_add_unit_test(ipv4_frame_builder_test)
tc8_add_unit_test(icmp_echo_test)
tc8_add_unit_test(icmpv4_builder_test)
tc8_add_unit_test(ipv4_decode_test)
# The RFC 791 header walk the capture path reads options with (tc8/wire/ipv4_header.h).
tc8_add_unit_test(ipv4_header_test)
# The other wire decoders the capture path reads every layer with (TD-69).
tc8_add_unit_test(wire_decoders_test)
tc8_add_unit_test(tcp_segment_builder_test)
# The retransmission window policy and the "more than linear" RTO growth property.
tc8_add_unit_test(tcp_retransmission_timing_test)
tc8_add_unit_test(udp_datagram_builder_test)
# Fixed source-port UDP emit (sendUdpUnicast): loopback round-trip asserts the
# datagram leaves from the caller-chosen source port.
tc8_add_unit_test(udp_emit_test)
# The per-stream SD Session counter every SD emitter draws from: numbering, wrap, a
# chosen Session moving the stream, and a late report of a drawn one not moving it back;
# plus a loopback round-trip through emitSubscribeEventgroupRaw.
tc8_add_unit_test(sd_session_test)
# SOME/IP-TP tester-side emit: loopback round-trip (Segmenter -> sendUdpUnicast ->
# Reassembler) proves the emitted segments are spec-valid.
tc8_add_unit_test(someip_tp_emit_test)
tc8_add_unit_test(udp_captured_test)
# The DUT's receive answer as the cases grade it: when a window's outcome counts
# as an answer, and what it carries into UdpCaptured.
tc8_add_unit_test(udp_receive_answer_test)
# The TCP state query's vocabulary (establishment derived from a named state) and
# the unacknowledged UDP send's refusals.
tc8_add_unit_test(dut_tcp_state_test)
# The conjunction of a TC8 case's iterations (iteration_verdict.h).
tc8_add_unit_test(iteration_verdict_test)
# Composition of a backend with registered DUT-control extensions (dut_control_compose.h).
tc8_add_unit_test(dut_control_extension_test)
tc8_add_unit_test(someip_captured_test)
# decode-pcap presentation layer (cli/packet_summary.*, TD-08): per-protocol
# summary builders + makeCandidate in isolation. Covers the shared UT decoder
# (TD-06 utSummary) and the SD wire-total / sub-240-DHCP display fixes (TD-09).
tc8_add_unit_test(packet_summary_test)
# Pins the DHCPv4 BOOTP fixed-header SSOT (dhcpv4_wire.def, TD-02). The .def now
# has a single C++ consumer — the documentation site no longer re-decodes the
# wire (TD-05), so there is no Python mirror left to gate.
tc8_add_unit_test(dhcpv4_wire_test)
# SOME/IP dispatcher datagram grouping: synthetic UDP datagrams carrying N
# concatenated SOME/IP messages drive deliver(), asserting each emitted event
# is stamped with its 0-based index and the datagram's message count; the TCP
# feed() path leaves the count-0 sentinel (no datagram boundary).
tc8_add_unit_test(someip_dispatcher_test)
# Method Request destination helper: derives the DUT endpoint from cfg.someip
# (the --expect surface) and guards the TCP-port-leak regression. Header-only
# logic, no DUT — links the shared testable lib for TestConfig.
tc8_add_unit_test(someip_method_dest_test)
tc8_add_unit_test(tcp_captured_test)
tc8_add_unit_test(upper_tester_client_test)
tc8_add_unit_test(testability_client_test)
# Server-side integration: drives the real DUT-side TestabilityServer
# (vsomeip-independent) with the client wrappers over loopback, covering the
# UDP and TCP service-primitive backends end to end. Links the shared
# tc8_testability_server library (whose PUBLIC includes carry the server header),
# so it builds whenever the DUT component does — no by-path source duplication.
if(TARGET tc8_testability_server)
    tc8_add_unit_test(testability_server_test)
    target_link_libraries(testability_server_test PRIVATE tc8_testability_server)
    # The PosixBackendNeighbor privileged writes (rtnetlink RTM_NEW/DELNEIGH, the
    # /proc neigh sysctl) self-skip without CAP_NET_ADMIN, so the plain run above
    # only covers their error paths. Re-run them inside an unprivileged user+net
    # namespace (no sudo) so the success paths are exercised in the hosted CI ctest
    # too; the wrapper exits 77 (SKIP) where user namespaces are unavailable.
    add_test(NAME posix_neighbor_privileged
        COMMAND ${PROJECT_SOURCE_DIR}/scripts/run-netns-test.sh
            $<TARGET_FILE:testability_server_test>
            --gtest_filter=PosixBackendNeighbor.*)
    set_tests_properties(posix_neighbor_privileged PROPERTIES SKIP_RETURN_CODE 77)
    # The reusable Reactor (include/tc8/testability/reactor.h) exercised in isolation
    # against the real POSIX IoMultiplexer — no ProtocolServer/module — proving the
    # extracted event loop stands on its own. Links tc8_testability_server for
    # LinuxSocketBackend (the IoMultiplexer) and the server header include path.
    tc8_add_unit_test(reactor_test)
    target_link_libraries(reactor_test PRIVATE tc8_testability_server)
    # Tester-side interface link-state fault injector (net::setLinkState, rtnetlink
    # RTM_NEWLINK). Links tc8_testability_server for the LinuxSocketBackend the
    # CAP_NET_ADMIN probe (netns_test_util hasNetAdmin) uses. The privileged toggle
    # self-skips without CAP_NET_ADMIN; re-run it in a no-sudo user+net namespace.
    tc8_add_unit_test(link_control_test)
    target_link_libraries(link_control_test PRIVATE tc8_testability_server)
    add_test(NAME link_state_privileged
        COMMAND ${PROJECT_SOURCE_DIR}/scripts/run-netns-test.sh
            $<TARGET_FILE:link_control_test>
            --gtest_filter=SetLinkState.*)
    set_tests_properties(link_state_privileged PROPERTIES SKIP_RETURN_CODE 77)
    # A live capture source across a link outage over a veth pair (CAP_NET_RAW +
    # CAP_NET_ADMIN): the same handle delivers again once the link is back, the
    # premise RunCapture's outage handling rests on; and the whole path a case takes,
    # bounceTesterLink from a stimulus with the capture pump, the packet pipeline and
    # a TestRunner over a test-only machine, compiled in as run_capture_test does.
    # Same gating + scaffolding as arp_responder_privileged_test.
    tc8_add_unit_test(capture_link_outage_privileged_test)
    sce_add_state_machine(
        TARGET     capture_link_outage_privileged_test
        SCXML_FILE ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/link_bounce_during_capture.scxml)
    target_sources(capture_link_outage_privileged_test PRIVATE
        ${PROJECT_SOURCE_DIR}/src/cli/commands/run_capture.cpp
        ${PROJECT_SOURCE_DIR}/src/cli/commands/signal_handler.cpp
        ${PROJECT_SOURCE_DIR}/src/harness/packet_pipeline.cpp)
    target_include_directories(capture_link_outage_privileged_test PRIVATE
        ${PROJECT_SOURCE_DIR}/src/cli/commands/include)
    target_link_libraries(capture_link_outage_privileged_test PRIVATE
        tc8_testability_server sce_base libtins::libtins libpcap::libpcap)
    add_test(NAME capture_link_outage_privileged
        COMMAND ${PROJECT_SOURCE_DIR}/scripts/run-netns-test.sh
            $<TARGET_FILE:capture_link_outage_privileged_test>
            --gtest_filter=CaptureLinkOutage.*)
    set_tests_properties(capture_link_outage_privileged PROPERTIES SKIP_RETURN_CODE 77)
    # Live ArpResponder over a veth pair (CAP_NET_RAW + CAP_NET_ADMIN). Links
    # tc8_testability_server for the netns_test_util veth/CAP_NET_ADMIN scaffolding
    # (LinuxSocketBackend + the dut include path). The plain run self-skips without
    # privilege; the netns re-run exercises the success path with no sudo.
    tc8_add_unit_test(arp_responder_privileged_test)
    target_link_libraries(arp_responder_privileged_test PRIVATE tc8_testability_server)
    add_test(NAME arp_responder_privileged
        COMMAND ${PROJECT_SOURCE_DIR}/scripts/run-netns-test.sh
            $<TARGET_FILE:arp_responder_privileged_test>
            --gtest_filter=ArpResponderLive.*)
    set_tests_properties(arp_responder_privileged PROPERTIES SKIP_RETURN_CODE 77)
    # Live MethodResponder over a veth pair (CAP_NET_RAW + CAP_NET_ADMIN): the
    # AF_PACKET RX bind, drain, PACKET_OUTGOING self-skip, reply build, and
    # emitMethodReply egress the pure parseMethodRequest test cannot reach. Same
    # gating + scaffolding as arp_responder_privileged_test.
    tc8_add_unit_test(method_responder_privileged_test)
    target_link_libraries(method_responder_privileged_test PRIVATE tc8_testability_server)
    add_test(NAME method_responder_privileged
        COMMAND ${PROJECT_SOURCE_DIR}/scripts/run-netns-test.sh
            $<TARGET_FILE:method_responder_privileged_test>
            --gtest_filter=MethodResponderLive.*)
    set_tests_properties(method_responder_privileged PROPERTIES SKIP_RETURN_CODE 77)
endif()
# Server-side integration: drives the real DUT-side Upper Tester server core
# (tc8::ut::UpperTesterServer) over loopback with injected POSIX adapters,
# covering the opcode dispatch, capability derivation, TCP session lifecycle,
# and UDP backends end to end — the hermetic oracle the netns case suite alone
# previously provided. Links the UT server lib plus tc8_testability_server for
# the shared net::SocketBackend (LinuxSocketBackend) adapter.
if(TARGET tc8_upper_tester_server AND TARGET tc8_testability_server)
    tc8_add_unit_test(ut_server_test)
    target_link_libraries(ut_server_test PRIVATE
        tc8_upper_tester_server tc8_testability_server)
    # OpConditionArpCache's TC8 §4.2.3 static-entry pair: request parsing +
    # net::OpStatus mapping in the UT core, driven with the tester's own builders.
    # Links the UT server lib for its upper_tester/ include root, and the testability
    # server lib for the reference DUT's LinuxSocketBackend that the privileged half
    # drives against a real kernel neighbour table.
    tc8_add_unit_test(arp_static_entry_test)
    target_link_libraries(arp_static_entry_test PRIVATE
        tc8_upper_tester_server tc8_testability_server)
    add_test(NAME arp_static_entry_privileged
        COMMAND ${PROJECT_SOURCE_DIR}/scripts/run-netns-test.sh
            $<TARGET_FILE:arp_static_entry_test>
            --gtest_filter=ArpStaticEntryPrivileged.*)
    set_tests_properties(arp_static_entry_privileged PROPERTIES SKIP_RETURN_CODE 77)
    # The awaited UT request hears its reply at L2, whatever MAC the DUT addressed
    # it to: a veth pair and a fake DUT that answers to a MAC nobody owns. The
    # allocator half runs unprivileged; the tap half needs the namespace.
    tc8_add_unit_test(ut_await_tap_test)
    target_link_libraries(ut_await_tap_test PRIVATE tc8_testability_server)
    add_test(NAME ut_await_tap_privileged
        COMMAND ${PROJECT_SOURCE_DIR}/scripts/run-netns-test.sh
            $<TARGET_FILE:ut_await_tap_test>
            --gtest_filter=UtAwaitTap.*)
    set_tests_properties(ut_await_tap_privileged PROPERTIES SKIP_RETURN_CODE 77)
    # The testability counterpart: the service-primitive call hears its answer at L2
    # when the run has a wire, and a call that completes a named step marks the
    # answer. Same veth + foreign-MAC fake DUT; the tester pins the DUT's MAC through
    # the reference LinuxSocketBackend so the kernel-routed negative control fails on
    # the reply alone. Links tc8_testability_server for that backend.
    tc8_add_unit_test(testability_tap_test)
    target_link_libraries(testability_tap_test PRIVATE tc8_testability_server)
    add_test(NAME testability_tap_privileged
        COMMAND ${PROJECT_SOURCE_DIR}/scripts/run-netns-test.sh
            $<TARGET_FILE:testability_tap_test>
            --gtest_filter=TestabilityTap.*)
    set_tests_properties(testability_tap_privileged PROPERTIES SKIP_RETURN_CODE 77)
endif()
# Opcode-UT TCP control adapter, driven against a mock UT responder (the real
# opcode server needs a netns/veth topology, not loopback).
tc8_add_unit_test(opcode_tcp_control_test)
tc8_add_unit_test(iface_enumeration_test)
tc8_add_unit_test(spec_inventory_test)
# The --vs-spec gap report's suite scoping: one catalog per report.
tc8_add_unit_test(spec_coverage_test)
# Which catalog entry answers which inventory axis — the per-axis split a case
# alias depends on (execution axes from the target, verdict axes its own).
tc8_add_unit_test(case_spec_test)
# Verdict SSOT parser: drives the runner's donedata->verdict flattening with
# the *real* SCE DoneDataHelper encoding (emitContentLiteral), so it links
# sce_base to pin the engine's string-content wrapping contract.
tc8_add_unit_test(verdict_donedata_test)
target_link_libraries(verdict_donedata_test PRIVATE sce_base)

# The absence hypotheses (docs/verdict_policy.md §2.1): the qualification rule
# and the liveness-anchor selection, both pure, so no capture or DUT is needed.
tc8_add_unit_test(absence_qualification_test)

# The 802.1Q round-trip test decodes the builder's output with libtins —
# the same decoder the live dissector uses — so it links libtins on top
# of the shared testable library. (libtins::libtins is declared by the top-level
# CMakeLists.txt before unit_tests/ is added.)
tc8_add_unit_test(dot1q_test)
target_link_libraries(dot1q_test PRIVATE libtins::libtins)

# packet_pipeline_test drives the real dissect pipeline (packet_pipeline.cpp is
# not in tc8_harness_core) with libtins-built TCP frames to pin the
# reliable-transport SOME/IP frame timestamp (observed_ts_us) fix.
tc8_add_unit_test(packet_pipeline_test)
target_sources(packet_pipeline_test PRIVATE ${PROJECT_SOURCE_DIR}/src/harness/packet_pipeline.cpp)
target_link_libraries(packet_pipeline_test PRIVATE libtins::libtins)

# What an adopted background service sees while a stimulus awaits an observation
# (tc8/pollable_service.h), through the production path: the CLI capture pump, the
# real packet pipeline and a TestRunner over a test-only machine, fed by the
# committed decode fixture. The pump and the pipeline are tester TUs, not
# tc8_harness_core, so they are compiled in as packet_pipeline_test does.
tc8_add_unit_test(run_capture_test)
sce_add_state_machine(
    TARGET     run_capture_test
    SCXML_FILE ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/services_during_await.scxml)
target_sources(run_capture_test PRIVATE
    ${PROJECT_SOURCE_DIR}/src/cli/commands/run_capture.cpp
    ${PROJECT_SOURCE_DIR}/src/cli/commands/signal_handler.cpp
    ${PROJECT_SOURCE_DIR}/src/harness/packet_pipeline.cpp)
target_include_directories(run_capture_test PRIVATE
    ${PROJECT_SOURCE_DIR}/src/cli/commands/include)
target_compile_definitions(run_capture_test PRIVATE
    TC8_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_link_libraries(run_capture_test PRIVATE sce_base libtins::libtins libpcap::libpcap)

# SOMEIP_ETS_097's reconnect attribution: the case's own machine and dispatch,
# generated from its committed SCXML, driven through the arms the reference DUT
# never reaches on the wire (it retries a refused connect without limit).
tc8_add_unit_test(someip_ets_097_attribution_test)
sce_add_state_machine(
    TARGET     someip_ets_097_attribution_test
    SCXML_FILE ${PROJECT_SOURCE_DIR}/tests/someip_ets_097/someip_ets_097.scxml)
target_link_libraries(someip_ets_097_attribution_test PRIVATE sce_base)

# IEtsExtension / IEtsEventSink seam: a fake sink drives the in-tree demo
# extension hermetically (no vsomeip, no DUT), proving the offer/notify/onMethod
# contract. Compiles the demo's TC8_ETS_EXTENSION_SRC slot file too, so the OEM
# starter template is build-verified. The seam header is vsomeip-free, so this
# stays a pure-logic unit test.
tc8_add_unit_test(demo_ets_extension_test)
target_sources(demo_ets_extension_test PRIVATE
    ${PROJECT_SOURCE_DIR}/examples/demo_ets_extension/demo_ets_extension.cpp)
target_include_directories(demo_ets_extension_test PRIVATE
    ${PROJECT_SOURCE_DIR}/dut/dut_service
    ${PROJECT_SOURCE_DIR}/examples/demo_ets_extension)

# The demo DUT-control extension (examples/demo_dut_extension): the translation from a DUT's own
# primitive to the seam's vocabulary, and the negative control that a claim is read by its
# answer. Hermetic: a canned primitive stands in for the backend.
tc8_add_unit_test(demo_dut_extension_test)
target_sources(demo_dut_extension_test PRIVATE
    ${PROJECT_SOURCE_DIR}/examples/demo_dut_extension/demo_dut_extension.cpp)
target_include_directories(demo_dut_extension_test PRIVATE
    ${PROJECT_SOURCE_DIR}/examples/demo_dut_extension)

# Boot-time regression guard for the PRODUCTION ETS event-sink (makeEtsEventSink).
# The demo test above drives the seam logic with a fake sink (vsomeip-free), but
# cannot prove the real VsomeipEtsEventSink retrieves the CommonAPI-owned vsomeip
# application — the part that silently broke. This boots the real tc8-dut and
# asserts it resolved that application (no "OEM event surface disabled"), pinning
# the CommonAPI/vsomeip application-keying contract makeEtsEventSink relies on.
# Gated on the real DUT target (present only when CommonAPI/vsomeip are found).
if(TARGET tc8-dut)
    add_test(NAME ets_event_sink_boot
        COMMAND ${PROJECT_SOURCE_DIR}/scripts/ets-event-sink-boot-check.sh
                $<TARGET_FILE:tc8-dut>)
    # Two boots of at most 10 s each (5 s, then 5 s after SIGTERM); the bound is
    # what ends the test if the script itself is ever made to wait unbounded again.
    set_tests_properties(ets_event_sink_boot PROPERTIES TIMEOUT 60)
endif()

# Golden-output gate for `tc8-harness decode-pcap`, the documentation-site pcap
# exporter that replaced the deleted Python wire decoder (docs/tech-debt.md
# TD-05). Replays a committed fixture pcap + transition trace through the real
# binary and asserts the emitted PacketCapture JSON is byte-identical to the
# committed expected file — the automated drift guard that took over from the
# removed `.def` --check gates (a one-time equivalence proof is not a wired
# gate). Regenerate via unit_tests/fixtures/gen_decode_pcap_fixture.py.
if(TARGET tc8-harness)
    add_test(NAME decode_pcap_golden
        COMMAND ${CMAKE_COMMAND}
            -DBIN=$<TARGET_FILE:tc8-harness>
            -DPCAP=${PROJECT_SOURCE_DIR}/unit_tests/fixtures/decode_pcap_sample.pcap
            -DTRACE=${PROJECT_SOURCE_DIR}/unit_tests/fixtures/decode_pcap_sample.trace.json
            -DEXPECTED=${PROJECT_SOURCE_DIR}/unit_tests/fixtures/decode_pcap_sample.expected.json
            -DOUT=${CMAKE_CURRENT_BINARY_DIR}/decode_pcap_golden.out.json
            -P ${CMAKE_CURRENT_SOURCE_DIR}/run_decode_pcap_golden.cmake)
endif()
