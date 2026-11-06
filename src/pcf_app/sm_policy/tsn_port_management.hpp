/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_TSN_PORT_MANAGEMENT_HPP_SEEN
#define FILE_TSN_PORT_MANAGEMENT_HPP_SEEN

namespace oai::pcf::app::sm_policy {

/**
 * Npcf_SMPolicyControl feature "TimeSensitiveNetworking" [TS 29.512 §5.8]:
 * feature 32, the SupportedFeatures string "80000000" [TS 29.571 §5.2.2].
 */
inline constexpr unsigned kSmPolicyFeatureTimeSensitiveNetworking = 32;

}  // namespace oai::pcf::app::sm_policy

#endif  // FILE_TSN_PORT_MANAGEMENT_HPP_SEEN
