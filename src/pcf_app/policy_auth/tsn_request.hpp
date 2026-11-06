/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_TSN_REQUEST_HPP_SEEN
#define FILE_TSN_REQUEST_HPP_SEEN

#include <string>

#include "AppSessionContextReqData.h"
#include "pcf_policy_authorization_status_code.hpp"

namespace oai::pcf::app::policy_auth {

/**
 * Npcf_PolicyAuthorization feature 18 "TimeSensitiveNetworking"
 * [TS 29.514 §5.8], as a SupportedFeatures bit: feature n is bit n-1, so the
 * hex string is "20000" [TS 29.571 §5.2.2].
 */
inline constexpr unsigned long long kFeatureTimeSensitiveNetworking = 0x20000;

/**
 * True when the request carries an attribute that applies only under feature
 * TimeSensitiveNetworking: "tsnBridgeManCont", "tsnPortManContDstt",
 * "tsnPortManContNwtts", or a media component's "tsnQos", "tscaiInputUl" or
 * "tscaiInputDl" [TS 29.514 §5.6.2.3, §5.6.2.7].
 */
[[nodiscard]] bool has_tsn_attributes(
    const oai::_3gpp::model::AppSessionContextReqData& request);

/**
 * @brief Validates the TSN attributes of Npcf_PolicyAuthorization_Create.
 *
 * - Without the feature negotiated, any TSN attribute is refused with
 *   OPTIONAL_IE_INCORRECT [TS 29.514 §5.6.2.3, TS 29.500 §6.6.2].
 * - With it, a request with TSN containers must identify the DS-TT port's PDU
 *   session by "ueMac" (MANDATORY_IE_MISSING), which must be a MacAddr48
 *   (MANDATORY_IE_INCORRECT) [TS 29.514 §4.2.2.2, TS 29.571 §5.2.2].
 * - Each "portManCont" and "bridgeManCont" must be non-empty base64 "Bytes",
 *   and each "portNum" a Uinteger (OPTIONAL_IE_INCORRECT)
 *   [TS 29.514 §4.2.2.25, TS 29.500 §5.2.7.2]. The containers are relayed
 *   transparently, so nothing inside them is checked [TS 23.502 Annex F.2].
 *
 * @param tsn_negotiated feature TimeSensitiveNetworking is supported by both
 * the AF and the PCF
 * @param out_reason why the request is refused, for the log
 * @return an empty result, or the 400 status and cause of the refusal
 */
[[nodiscard]] handler_result validate_tsn_request(
    const oai::_3gpp::model::AppSessionContextReqData& request,
    bool tsn_negotiated, std::string& out_reason);

}  // namespace oai::pcf::app::policy_auth

#endif  // FILE_TSN_REQUEST_HPP_SEEN
