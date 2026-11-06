/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

// Tests for oai::utils::bytes::to_octets(), the decoder of the 3GPP "Bytes"
// type: a string with OpenAPI format "byte", i.e. base64-encoded characters
// [TS 29.571 §5.2.2]. The TSN AF sends the port and user plane node
// management containers in this type ("portManCont", "bridgeManCont",
// TS 29.514 §4.2.2.25), and the PCF refuses a container that does not
// decode [TS 29.500 §5.2.7.2].
//
// The vectors are TSN port management containers: a MANAGE PORT COMMAND
// [TS 24.539 §8.1.1] whose list length is a 2-octet big-endian value, ending
// with the deployment-specific parameter 8000H = "MOCK".

#include <gtest/gtest.h>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "bytes.hpp"

using oai::utils::bytes::to_octets;

namespace {

std::string octets_of(const std::vector<uint8_t>& values) {
  return std::string(values.begin(), values.end());
}

// DS-TT PMIC of the fixture, MANAGE PORT COMMAND (58 octets).
const std::vector<uint8_t> kDsttPmic = {
    0x01, 0x00, 0x37, 0x03, 0x00, 0xe9, 0x00, 0x29, 0x00, 0x27, 0x00, 0x01,
    0x00, 0x01, 0x01, 0x01, 0x00, 0x06, 0x08, 0x02, 0x00, 0x5e, 0xff, 0xfe,
    0x00, 0x00, 0x01, 0x00, 0x0c, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x0d,
    0x04, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x01, 0x01, 0x00, 0x21, 0x01,
    0x01, 0x03, 0x80, 0x00, 0x00, 0x04, 0x4d, 0x4f, 0x43, 0x4b};
const char* kDsttPmicBase64 =
    "AQA3AwDpACkAJwABAAEBAQAGCAIAXv/"
    "+AAABAAwEAAAAAQANBAAAAQAADgEBACEBAQOAAAAETU9"
    "DSw==";

// UMIC of the fixture, MANAGE USER PLANE NODE COMMAND (54 octets, no padding).
const std::vector<uint8_t> kUmic = {
    0x01, 0x00, 0x33, 0x03, 0x00, 0x7c, 0x00, 0x25, 0x00, 0x23, 0x00,
    0x01, 0x00, 0x01, 0x01, 0x01, 0x00, 0x06, 0x08, 0x02, 0x00, 0x5e,
    0xff, 0xfe, 0x00, 0x00, 0x01, 0x00, 0x0c, 0x04, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x0d, 0x04, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x01,
    0x01, 0x03, 0x80, 0x00, 0x00, 0x04, 0x4d, 0x4f, 0x43, 0x4b};
const char* kUmicBase64 =
    "AQAzAwB8ACUAIwABAAEBAQAGCAIAXv/+AAABAAwEAAAAAQANBAAAAQAADgEBA4AAAARNT0NL";

}  // namespace

// The DS-TT PMIC decodes to the 58 octets of the design vector: message type
// 01H, then the 2-octet list length 0037H, and the 8000H "MOCK" marker last.
TEST(Bytes, DecodesTheDsTtPortManagementContainerOfTheFixture) {
  const std::optional<std::string> octets = to_octets(kDsttPmicBase64);
  ASSERT_TRUE(octets.has_value());
  ASSERT_EQ(octets->size(), 58u);
  EXPECT_EQ(*octets, octets_of(kDsttPmic));

  const auto at = [&](std::size_t i) {
    return static_cast<uint8_t>((*octets)[i]);
  };
  EXPECT_EQ(at(0), 0x01) << "MANAGE PORT COMMAND";
  EXPECT_EQ((at(1) << 8) | at(2), 0x37) << "port management list length";
  EXPECT_EQ(octets->size(), 3u + ((at(1) << 8) | at(2)));
  EXPECT_EQ(octets->substr(54), "MOCK");
}

// A container whose length is a multiple of 3 octets has no padding.
TEST(Bytes, DecodesTheUserPlaneNodeContainerOfTheFixture) {
  const std::optional<std::string> octets = to_octets(kUmicBase64);
  ASSERT_TRUE(octets.has_value());
  EXPECT_EQ(*octets, octets_of(kUmic));
}

// One and two "=" pad characters [RFC 4648 §4].
TEST(Bytes, DecodesBothPaddingLengths) {
  EXPECT_EQ(to_octets("TU9DSw=="), std::optional<std::string>("MOCK"));
  EXPECT_EQ(to_octets("TU9D"), std::optional<std::string>("MOC"));
  EXPECT_EQ(to_octets("TU8="), std::optional<std::string>("MO"));
}

// An empty string is valid base64 for zero octets. Whether an empty container
// is acceptable is the caller's decision.
TEST(Bytes, DecodesTheEmptyString) {
  EXPECT_EQ(to_octets(""), std::optional<std::string>(""));
}

// A container with characters outside the base64 alphabet.
TEST(Bytes, RejectsCharactersOutsideTheAlphabet) {
  EXPECT_FALSE(to_octets("%%not-base64%%").has_value());
  EXPECT_FALSE(to_octets("AQA3AwDp-CkA").has_value())
      << "base64url, not base64";
  EXPECT_FALSE(to_octets("AQA3 AwDp").has_value());
}

TEST(Bytes, RejectsALengthThatIsNotAMultipleOfFour) {
  EXPECT_FALSE(to_octets("TU9DSw").has_value()) << "padding omitted";
  EXPECT_FALSE(to_octets("TU9DS").has_value());
}

TEST(Bytes, RejectsPaddingBeforeTheEnd) {
  EXPECT_FALSE(to_octets("TQ==TQ==").has_value());
  EXPECT_FALSE(to_octets("T===").has_value());
  EXPECT_FALSE(to_octets("TU=D").has_value());
}

// Pad bits that are not zero make a non-canonical encoding [RFC 4648 §3.5].
TEST(Bytes, RejectsNonZeroPadBits) {
  EXPECT_FALSE(to_octets("TR==").has_value());
  EXPECT_FALSE(to_octets("TU9=").has_value());
}
