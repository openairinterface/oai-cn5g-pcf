/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_SUPPORTED_FEATURES_HPP_SEEN
#define FILE_SUPPORTED_FEATURES_HPP_SEEN

#include <algorithm>
#include <cctype>
#include <string>

namespace oai::utils::supported_features {

/**
 * Helpers for the 3GPP "SupportedFeatures" type [TS 29.571 §5.2.2]: a string
 * of hexadecimal characters of any length, where each character covers 4
 * features and the last character holds features 1 to 4 (feature n is bit
 * (n-1) % 4 of the character (n-1) / 4 positions from the right). APIs define
 * more than 64 features (TS 29.512 §5.8), so the string is handled per
 * character, never as an integer.
 */

/** True when `supp_feat` is a non-empty string of hex characters only. */
[[nodiscard]] inline bool is_valid(const std::string& supp_feat) {
  return !supp_feat.empty() &&
         std::all_of(supp_feat.begin(), supp_feat.end(), [](char c) {
           return std::isxdigit(static_cast<unsigned char>(c)) != 0;
         });
}

namespace detail {
inline int nibble_of(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return c - 'A' + 10;
}
}  // namespace detail

/**
 * True when feature `feature` (1-based) is set in `supp_feat`. A string that
 * is not valid supports no feature.
 */
[[nodiscard]] inline bool is_supported(
    const std::string& supp_feat, unsigned feature) {
  if (feature == 0 || !is_valid(supp_feat)) return false;
  const std::size_t from_right = (feature - 1) / 4;
  if (from_right >= supp_feat.size()) return false;
  const char c = supp_feat[supp_feat.size() - 1 - from_right];
  return ((detail::nibble_of(c) >> ((feature - 1) % 4)) & 1) != 0;
}

/**
 * The features set in both `a` and `b`, as a SupportedFeatures string in
 * lower-case hex without leading zeros ("0" when none) [TS 29.500 §6.6.2]. A
 * string that is not valid supports no feature.
 */
[[nodiscard]] inline std::string intersect(
    const std::string& a, const std::string& b) {
  static constexpr char kHex[] = "0123456789abcdef";
  if (!is_valid(a) || !is_valid(b)) return "0";
  const std::size_t n = std::min(a.size(), b.size());
  std::string out(n, '0');
  for (std::size_t i = 0; i < n; ++i) {
    const int both = detail::nibble_of(a[a.size() - 1 - i]) &
                     detail::nibble_of(b[b.size() - 1 - i]);
    out[n - 1 - i] = kHex[both];
  }
  const std::size_t first = out.find_first_not_of('0');
  return first == std::string::npos ? "0" : out.substr(first);
}

/** The SupportedFeatures string with only feature `feature` (1-based) set. */
[[nodiscard]] inline std::string from_feature(unsigned feature) {
  static constexpr char kHex[] = "0123456789abcdef";
  if (feature == 0) return "0";
  std::string out(1 + (feature - 1) / 4, '0');
  out[0] = kHex[1 << ((feature - 1) % 4)];
  return out;
}

}  // namespace oai::utils::supported_features

#endif  // FILE_SUPPORTED_FEATURES_HPP_SEEN
