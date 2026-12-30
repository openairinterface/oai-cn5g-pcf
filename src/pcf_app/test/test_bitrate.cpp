/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

// Tests for the 3GPP BitRate arithmetic helper (src/common/utils/bitrate.hpp)
// used to sum per-service-data-flow data rates per TS 29.513 Table 7.3.3-2.
// Dependency-free (no models/gtest-only), so it runs on any host.

#include <gtest/gtest.h>

#include <optional>
#include <string>

#include "bitrate.hpp"

using namespace oai::utils::bitrate;

TEST(Bitrate, ParsesEachUnitAsDecimal) {
  EXPECT_EQ(to_bps("1500 bps").value(), 1500ULL);
  EXPECT_EQ(to_bps("500 Kbps").value(), 500000ULL);
  EXPECT_EQ(to_bps("10 Mbps").value(), 10000000ULL);
  EXPECT_EQ(to_bps("1 Gbps").value(), 1000000000ULL);
  EXPECT_EQ(to_bps("1 Tbps").value(), 1000000000000ULL);
}

TEST(Bitrate, AcceptsOptionalSpace) {
  EXPECT_EQ(to_bps("10Mbps").value(), 10000000ULL);
  EXPECT_EQ(to_bps("10 Mbps").value(), 10000000ULL);
}

TEST(Bitrate, ParsesFractionalValues) {
  EXPECT_EQ(to_bps("10.5 Mbps").value(), 10500000ULL);
  EXPECT_EQ(to_bps("0.5 Gbps").value(), 500000000ULL);
}

TEST(Bitrate, RejectsMalformedOrUnsupportedUnits) {
  EXPECT_FALSE(to_bps("").has_value());
  EXPECT_FALSE(to_bps("garbage").has_value());
  EXPECT_FALSE(to_bps("Mbps").has_value());
  EXPECT_FALSE(to_bps("10 Pbps").has_value());  // Pbps not in the accepted set
  EXPECT_FALSE(to_bps("10 mbps").has_value());  // wrong case
}

TEST(Bitrate, FormatsUsingLargestExactUnit) {
  EXPECT_EQ(from_bps(10000000ULL), "10 Mbps");
  EXPECT_EQ(from_bps(10500000ULL), "10500 Kbps");  // not Mbps-exact -> Kbps
  EXPECT_EQ(from_bps(1500ULL), "1500 bps");        // not Kbps-exact -> bps
  EXPECT_EQ(from_bps(0ULL), "0 bps");
  EXPECT_EQ(from_bps(1000000000000ULL), "1 Tbps");
}

TEST(Bitrate, RoundTripsExactValues) {
  EXPECT_EQ(from_bps(to_bps("500 Kbps").value()), "500 Kbps");
  EXPECT_EQ(from_bps(to_bps("2 Gbps").value()), "2 Gbps");
}

TEST(Bitrate, FormattedOutputIsAlwaysReparseable) {
  for (uint64_t v :
       {0ULL, 1500ULL, 10500000ULL, 10000000ULL, 1000000000000ULL}) {
    auto s = from_bps(v);
    ASSERT_TRUE(to_bps(s).has_value()) << "not reparseable: " << s;
    EXPECT_EQ(to_bps(s).value(), v) << s;
  }
}

TEST(BitrateSum, SumsTwoPresentRates) {
  EXPECT_EQ(
      sum(std::string("10 Mbps"), std::string("500 Kbps")).value(),
      "10500 Kbps");
  EXPECT_EQ(
      sum(std::string("1 Mbps"), std::string("1 Mbps")).value(), "2 Mbps");
}

TEST(BitrateSum, TreatsAbsentOrUnparseableOperandsAsZero) {
  EXPECT_EQ(sum(std::string("10 Mbps"), std::nullopt).value(), "10 Mbps");
  EXPECT_EQ(sum(std::nullopt, std::string("2 Mbps")).value(), "2 Mbps");
  EXPECT_EQ(
      sum(std::string("garbage"), std::string("2 Mbps")).value(), "2 Mbps");
}

TEST(BitrateSum, ReturnsNulloptWhenBothAbsent) {
  EXPECT_FALSE(sum(std::nullopt, std::nullopt).has_value());
  EXPECT_FALSE(sum(std::string("garbage"), std::nullopt).has_value());
}

TEST(Bitrate, RejectsIntegerMultiplicationOverflow) {
  EXPECT_FALSE(to_bps("4503599627370496 Tbps").has_value());
  EXPECT_FALSE(to_bps("18446744073709552 Kbps").has_value());
}

TEST(Bitrate, HandlesUint64Boundary) {
  EXPECT_EQ(to_bps("18446744073709551615 bps"), 18446744073709551615ULL);
  EXPECT_FALSE(to_bps("18446744073709551616 bps").has_value());
}

TEST(Bitrate, ParsesLongFractionWithoutThrowing) {
  EXPECT_EQ(to_bps("1.12345678901234567890123456789 Mbps"), 1123456ULL);
}

TEST(Bitrate, ParsesFractionWithoutMultiplicationOverflow) {
  EXPECT_EQ(to_bps("0.999999999999 Tbps"), 999999999999ULL);
}

TEST(Bitrate, RejectsIntegerAndFractionOverflow) {
  EXPECT_FALSE(to_bps("18446744073709551.616 Kbps").has_value());
}

TEST(Bitrate, AcceptsLargestRepresentableFractionalValue) {
  EXPECT_EQ(to_bps("18446744073709551.615 Kbps"), 18446744073709551615ULL);
}

TEST(Bitrate, DistinguishesOverflowFromMalformedInput) {
  bool overflow = false;

  EXPECT_FALSE(to_bps("18446744073709551616 bps", overflow));
  EXPECT_TRUE(overflow);

  EXPECT_FALSE(to_bps("4503599627370496 Tbps", overflow));
  EXPECT_TRUE(overflow);

  EXPECT_FALSE(to_bps("invalid bitrate", overflow));
  EXPECT_FALSE(overflow);

  EXPECT_EQ(to_bps("10 Mbps", overflow), 10000000ULL);
  EXPECT_FALSE(overflow);
}

TEST(Bitrate, TruncatesSubBpsFractions) {
  EXPECT_EQ(to_bps("0.999999999999999999999 bps"), 0ULL);
  EXPECT_EQ(to_bps("1.23456789 Kbps"), 1234ULL);
  EXPECT_EQ(to_bps("0.000000000001 Tbps"), 1ULL);
}

TEST(Bitrate, AcceptsLeadingZeros) {
  EXPECT_EQ(to_bps("000000000000000000000000001.5 Mbps"), 1500000ULL);
}
