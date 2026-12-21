// The retransmission window policy (tcp_retransmission_timing.h), the wait for the
// DUT's retransmission counter (tcp_retransmission_series.h) and the growth property
// TCP_RETRANSMISSION_TO_04 grades (TcpRetransmissionSeriesCaptured).
#include <chrono>
#include <cstdint>
#include <optional>

#include <gtest/gtest.h>

#include "sce_integration/tcp_case_captured.h"
#include "sce_integration/tcp_retransmission_series.h"
#include "sce_integration/tcp_retransmission_timing.h"

namespace {

using std::chrono::microseconds;
using std::chrono::milliseconds;
using ::tc8::sce::tcp::nextRetransmissionBound;

// The window follows the DUT's own RTO, with a quarter more and one second.
TEST(NextRetransmissionBound, FollowsTheDutsRto) {
    EXPECT_EQ(nextRetransmissionBound(microseconds(400'000), microseconds(0)), milliseconds(1500));
    EXPECT_EQ(nextRetransmissionBound(microseconds(8'000'000), microseconds(0)), milliseconds(11000));
}

// The sender that ended without a verdict under the fixed 8 s window: initial RTO 3 s,
// doubling, so the third retransmission comes 12 s after the second (on a 500 ms tick
// about 10 s). The window for it covers that.
TEST(NextRetransmissionBound, CoversASenderWithTheRfc1122InitialRto) {
    EXPECT_GT(nextRetransmissionBound(microseconds(12'000'000), microseconds(5'000'000)),
              milliseconds(12'000));
}

// Without an RTO the window is three observed intervals, and before any interval the
// RFC 1122 initial RTO.
TEST(NextRetransmissionBound, FallsBackToTheWireThenToTheInitialRto) {
    EXPECT_EQ(nextRetransmissionBound(microseconds(0), microseconds(2'000'000)), milliseconds(8500));
    EXPECT_EQ(nextRetransmissionBound(microseconds(0), microseconds(0)), milliseconds(4750));
}

// RFC 6298 §2.5 lets a sender cap its RTO at any value of at least 60 s; no window
// waits longer than one sized for that.
TEST(NextRetransmissionBound, NeverExceedsTheRfc6298Cap) {
    EXPECT_EQ(nextRetransmissionBound(microseconds(600'000'000), microseconds(0)), milliseconds(76000));
}

::tc8::TcpRetransmissionSeriesCaptured rtos(std::uint32_t r1, std::uint32_t r2, std::uint32_t r3) {
    ::tc8::TcpRetransmissionSeriesCaptured c;
    c.ut_tcpi_p1_rto_us = r1;
    c.ut_tcpi_p2_rto_us = r2;
    c.ut_tcpi_p3_rto_us = r3;
    return c;
}

// The pass criterion is growth faster than linear: the steps between RTO values grow.
TEST(TcpRetransmissionTo04Growth, DoublingIsMoreThanLinear) {
    const auto linux_like = rtos(400'000, 800'000, 1'600'000);
    EXPECT_TRUE(linux_like.rto_increasing_2());
    EXPECT_TRUE(linux_like.rto_increasing_3());
    EXPECT_TRUE(linux_like.rto_growth_more_than_linear());
    // An initial RTO of 3 s on a coarse timer (lwIP up to 2.1.x): 6, 12, 24 s.
    EXPECT_TRUE(rtos(6'000'000, 12'000'000, 24'000'000).rto_growth_more_than_linear());
}

// A linear backoff grows on every step and is not "more than linear": the check the
// case used to make (growth alone) passed it.
TEST(TcpRetransmissionTo04Growth, LinearGrowthIsNot) {
    const auto linear = rtos(2'000'000, 3'000'000, 4'000'000);
    EXPECT_TRUE(linear.rto_increasing_2());
    EXPECT_TRUE(linear.rto_increasing_3());
    EXPECT_FALSE(linear.rto_growth_more_than_linear());
}

TEST(TcpRetransmissionTo04Growth, AConstantRtoDoesNotIncrease) {
    const auto constant = rtos(1'000'000, 1'000'000, 1'000'000);
    EXPECT_FALSE(constant.rto_increasing_2());
    EXPECT_FALSE(constant.rto_growth_more_than_linear());
}

// The DUT counting more retransmissions than the capture showed is a capture miss, not
// a DUT that stopped.
TEST(TcpRetransmissionTo04Growth, TheDutsCountTellsACaptureMissFromSilence) {
    ::tc8::TcpRetransmissionSeriesCaptured c;
    c.retransmissions_seen = 1;
    c.missed_query_valid = true;
    c.missed_retransmits = 2;
    EXPECT_TRUE(c.retransmission_missed_by_capture());
    c.missed_retransmits = 1;
    EXPECT_FALSE(c.retransmission_missed_by_capture());
    c.missed_query_valid = false;
    c.missed_retransmits = 5;
    EXPECT_FALSE(c.retransmission_missed_by_capture());
}

// A counter the DUT answers but keeps below the wire is told from one that cannot be read.
TEST(TcpRetransmissionTo04Growth, TheDutsCounterBehindTheWireIsItsOwnFinding) {
    ::tc8::TcpRetransmissionSeriesCaptured c;
    EXPECT_FALSE(c.retransmission_count_behind_wire());
    c.count_behind_wire_phase = 3;
    EXPECT_TRUE(c.retransmission_count_behind_wire());
}

namespace counter {

using ::tc8::sce::DutTcpInfo;
using ::tc8::sce::tcp::awaitRetransmissionCount;
using ::tc8::sce::tcp::RetransmissionCount;

DutTcpInfo counting(std::uint8_t retransmits, std::uint32_t rto_us) {
    DutTcpInfo i;
    i.retransmits = retransmits;
    i.rto_us = rto_us;
    return i;
}

}  // namespace counter

// A tail loss probe puts the wire one copy ahead of the counter: the read that counts k
// comes some reads after the copy, and it is the read whose RTO is kept.
TEST(RetransmissionCount, WaitsForTheCounterToReachTheCopyTheWireShowed) {
    using namespace counter;
    int reads = 0;
    const auto got = awaitRetransmissionCount(
        [&reads]() -> std::optional<DutTcpInfo> {
            ++reads;
            return reads < 4 ? counting(1, 402000) : counting(2, 804000);
        },
        2, milliseconds(1000), milliseconds(1));
    EXPECT_EQ(got.outcome, RetransmissionCount::Counted);
    EXPECT_EQ(got.info.retransmits, 2);
    EXPECT_EQ(got.info.rto_us, 804000U);
    EXPECT_EQ(reads, 4);
}

// The counter answers and stays below k for the whole window: behind the wire, with the
// last count it showed.
TEST(RetransmissionCount, ACounterThatStaysBelowIsBehindTheWire) {
    using namespace counter;
    const auto got = awaitRetransmissionCount(
        []() -> std::optional<DutTcpInfo> { return counting(1, 402000); }, 2, milliseconds(20),
        milliseconds(1));
    EXPECT_EQ(got.outcome, RetransmissionCount::BehindTheWire);
    EXPECT_EQ(got.info.retransmits, 1);
}

// No read answers: unreadable, which the case grades as a test system fault.
TEST(RetransmissionCount, NoAnswerIsUnreadable) {
    using namespace counter;
    const auto got = awaitRetransmissionCount(
        []() -> std::optional<DutTcpInfo> { return std::nullopt; }, 1, milliseconds(20),
        milliseconds(1));
    EXPECT_EQ(got.outcome, RetransmissionCount::Unreadable);
}

// One answer in the window is enough to say the counter is behind, not unreadable.
TEST(RetransmissionCount, OneAnswerMakesItBehindNotUnreadable) {
    using namespace counter;
    int reads = 0;
    const auto got = awaitRetransmissionCount(
        [&reads]() -> std::optional<DutTcpInfo> {
            ++reads;
            if (reads == 2) return counting(0, 201000);
            return std::nullopt;
        },
        1, milliseconds(20), milliseconds(1));
    EXPECT_EQ(got.outcome, RetransmissionCount::BehindTheWire);
    EXPECT_EQ(got.info.retransmits, 0);
}

// Karn: the second segment goes out under twice the RTO the first went out under,
// within TC8's Millisec Tolerance.
TEST(TcpKarn, TheBackedOffRtoSurvivesTheAckOfARetransmittedSegment) {
    ::tc8::TcpKarnCaptured c;
    c.initial_rto_us = 201'000;    // Linux after a fast handshake
    c.ut_tcpi_p2_rto_us = 402'000;
    EXPECT_TRUE(c.backed_off_rto_kept());
    c.initial_rto_us = 3'000'000;  // the RFC 1122 initial RTO
    c.ut_tcpi_p2_rto_us = 6'000'000;
    EXPECT_TRUE(c.backed_off_rto_kept());
}

// A DUT that samples the ambiguous round-trip recomputes the RTO, and one that never
// backed off keeps the initial value: neither is twice.
TEST(TcpKarn, ARecomputedOrUnbackedRtoIsNot) {
    ::tc8::TcpKarnCaptured c;
    c.initial_rto_us = 201'000;
    c.ut_tcpi_p2_rto_us = 230'000;
    EXPECT_FALSE(c.backed_off_rto_kept());
    c.initial_rto_us = 1'000'000;
    c.ut_tcpi_p2_rto_us = 1'000'000;
    EXPECT_FALSE(c.backed_off_rto_kept());
}

// RFC 6298 §2.1: 1 second, within TC8's Millisec Tolerance. The old band let 1.5 s pass.
TEST(TcpInitialRto, OneSecondWithinTheMillisecTolerance) {
    ::tc8::TcpInitialRtoCaptured c;
    c.ut_tcpi_p1_rto_us = 1'000'000;
    EXPECT_TRUE(c.initial_rto_per_rfc6298());
    c.ut_tcpi_p1_rto_us = 1'100'000;
    EXPECT_TRUE(c.initial_rto_per_rfc6298());
    c.ut_tcpi_p1_rto_us = 1'500'000;
    EXPECT_FALSE(c.initial_rto_per_rfc6298());
    c.ut_tcpi_p1_rto_us = 3'000'000;  // the RFC 1122 value RFC 6298 replaced
    EXPECT_FALSE(c.initial_rto_per_rfc6298());
}

}  // namespace
