/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

// Tests for the 3GPP "SupportedFeatures" helpers
// (src/common/utils/supported_features.hpp). SupportedFeatures is a string of
// hexadecimal characters of any length; the last character holds features 1
// to 4 [TS 29.571 §5.2.2]. Npcf_SMPolicyControl defines 68 features
// [TS 29.512 §5.8], so the string is longer than 64 bits; the features
// supported by both ends are their intersection [TS 29.500 §6.6.2].

#include <gtest/gtest.h>

#include <string>

#include "supported_features.hpp"

using oai::utils::supported_features::from_feature;
using oai::utils::supported_features::intersect;
using oai::utils::supported_features::is_supported;
using oai::utils::supported_features::is_valid;

TEST(SupportedFeatures, FeatureNIsBitNMinusOneFromTheRight) {
  EXPECT_EQ(from_feature(1), "1");
  EXPECT_EQ(from_feature(4), "8");
  EXPECT_EQ(from_feature(18), "20000") << "Npcf_PolicyAuthorization TSN";
  EXPECT_EQ(from_feature(32), "80000000") << "Npcf_SMPolicyControl TSN";
  EXPECT_TRUE(is_supported("20000", 18));
  EXPECT_FALSE(is_supported("20000", 17));
  EXPECT_TRUE(is_supported("80000000", 32));
  EXPECT_FALSE(is_supported("8000000", 32)) << "one character short";
}

// An SMF that supports features beyond 64 (e.g. 65-68) still negotiates 32.
TEST(SupportedFeatures, HandlesMoreThan64Features) {
  const std::string smf = "f0000000080000000";  // features 32 and 65-68
  ASSERT_EQ(smf.size(), 17u);
  EXPECT_TRUE(is_supported(smf, 32));
  EXPECT_TRUE(is_supported(smf, 68));
  EXPECT_EQ(intersect(smf, "80000000"), "80000000");
}

TEST(SupportedFeatures, IntersectionIsPerCharacterWithoutLeadingZeros) {
  EXPECT_EQ(intersect("fffff", "20000"), "20000");
  EXPECT_EQ(intersect("1", "20000"), "0");
  EXPECT_EQ(intersect("0", "0"), "0");
  EXPECT_EQ(intersect("A0000", "2ffff"), "20000") << "upper case accepted";
}

// Only hex characters: no sign, prefix or space, which an integer parser
// would accept ("-1" would negotiate every feature).
TEST(SupportedFeatures, RefusesStringsThatAreNotHex) {
  EXPECT_FALSE(is_valid(""));
  EXPECT_FALSE(is_valid("-1"));
  EXPECT_FALSE(is_valid("0x20000"));
  EXPECT_FALSE(is_valid(" 20000"));
  EXPECT_FALSE(is_valid("2000g"));
  EXPECT_TRUE(is_valid("80000000"));
  EXPECT_EQ(intersect("-1", "20000"), "0");
  EXPECT_FALSE(is_supported("0x20000", 18));
}
