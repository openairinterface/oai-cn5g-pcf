/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_BYTES_HPP_SEEN
#define FILE_BYTES_HPP_SEEN

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace oai::utils::bytes {

/**
 * @brief Decode a 3GPP "Bytes" string to its octets.
 *
 * "Bytes" is a string with OpenAPI format "byte", i.e. base64-encoded
 * characters [TS 29.571 §5.2.2]: the RFC 4648 §4 alphabet, padded with "=" to
 * a multiple of 4 characters. The TSN containers of Npcf_PolicyAuthorization
 * ("portManCont", "bridgeManCont") use it [TS 29.514 §4.2.2.25].
 *
 * @return the octets, or std::nullopt if the string is not base64: a
 *         character outside the alphabet, a length that is not a multiple of
 *         4, "=" anywhere but at the end, or pad bits that are not zero
 *         [RFC 4648 §3.5]. An empty string decodes to no octets.
 */
[[nodiscard]] inline std::optional<std::string> to_octets(
    const std::string& bytes) {
  const auto value_of = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };

  if (bytes.size() % 4 != 0) return std::nullopt;

  std::string octets;
  octets.reserve(bytes.size() / 4 * 3);
  for (std::size_t i = 0; i < bytes.size(); i += 4) {
    // Only the last quantum may end with one or two pad characters.
    std::size_t pad = 0;
    if (i + 4 == bytes.size() && bytes[i + 3] == '=') {
      pad = bytes[i + 2] == '=' ? 2 : 1;
    }

    uint32_t quantum = 0;
    for (std::size_t j = 0; j < 4; ++j) {
      int value = 0;
      if (j < 4 - pad) {
        value = value_of(bytes[i + j]);
        if (value < 0) return std::nullopt;
      }
      quantum = (quantum << 6) | static_cast<uint32_t>(value);
    }
    // The bits of the last character that do not reach a whole octet.
    if ((pad == 1 && (quantum & 0xFFu) != 0) ||
        (pad == 2 && (quantum & 0xFFFFu) != 0)) {
      return std::nullopt;
    }

    octets.push_back(static_cast<char>((quantum >> 16) & 0xFFu));
    if (pad < 2) octets.push_back(static_cast<char>((quantum >> 8) & 0xFFu));
    if (pad < 1) octets.push_back(static_cast<char>(quantum & 0xFFu));
  }
  return octets;
}

/**
 * @brief The number of octets a valid 3GPP "Bytes" string encodes, from its
 * length and padding alone (no decoding) [RFC 4648 §4]. For a string that
 * to_octets() refuses the result is meaningless.
 */
[[nodiscard]] inline std::size_t count_octets(const std::string& bytes) {
  if (bytes.size() < 4) return 0;
  std::size_t pad = 0;
  if (bytes[bytes.size() - 1] == '=') ++pad;
  if (bytes[bytes.size() - 2] == '=') ++pad;
  return bytes.size() / 4 * 3 - pad;
}

}  // namespace oai::utils::bytes

#endif  // FILE_BYTES_HPP_SEEN
