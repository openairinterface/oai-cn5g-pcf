/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_TSN_BINDING_HPP_SEEN
#define FILE_TSN_BINDING_HPP_SEEN

#include <cstddef>
#include <optional>
#include <string>

#include "AppSessionContextReqData.h"
#include "association_index.hpp"

namespace oai::pcf::app::sm_policy {

/**
 * @brief Result of session binding by the DS-TT port MAC address.
 *
 * `association_id` is set only when exactly one SM policy association
 * matches, since session binding associates the AF session with one and only
 * one PDU session [TS 29.513 §6.2]; `matches` counts the candidates either
 * way.
 */
struct dstt_mac_binding {
  std::optional<std::string> association_id;
  std::size_t matches = 0;
};

/**
 * True when `value` is a MacAddr48: six pairs of hex digits separated by '-'
 * [TS 29.571 §5.2.2].
 */
[[nodiscard]] bool is_mac_addr48(const std::string& value);

/**
 * @brief Session binding of a TSN AF request by the DS-TT port MAC address
 * ("ueMac" under feature TimeSensitiveNetworking, TS 29.514 §4.2.2.2).
 *
 * @param request the AppSessionContextReqData of
 * Npcf_PolicyAuthorization_Create
 * @param index the session-binding index of the live SM policy associations
 * @return the association the request binds to, if exactly one matches
 */
[[nodiscard]] dstt_mac_binding bind_by_dstt_mac(
    const oai::_3gpp::model::AppSessionContextReqData& request,
    const association_index& index);

}  // namespace oai::pcf::app::sm_policy

#endif  // FILE_TSN_BINDING_HPP_SEEN
