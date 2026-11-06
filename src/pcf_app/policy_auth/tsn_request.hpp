/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_TSN_REQUEST_HPP_SEEN
#define FILE_TSN_REQUEST_HPP_SEEN

#include "AppSessionContextReqData.h"
#include "AppSessionContextUpdateData.h"
#include "InvalidParam.h"
#include "pcf_policy_authorization_status_code.hpp"

namespace oai::pcf::app::policy_auth {

/**
 * Npcf_PolicyAuthorization feature "TimeSensitiveNetworking" [TS 29.514
 * §5.8]: feature 18, the SupportedFeatures string "20000" [TS 29.571 §5.2.2].
 */
inline constexpr unsigned kFeatureTimeSensitiveNetworking = 18;

/**
 * True when the request carries an attribute that applies only under feature
 * TimeSensitiveNetworking: "tsnBridgeManCont", "tsnPortManContDstt",
 * "tsnPortManContNwtts", or a media component's "tsnQos", "tscaiInputUl" or
 * "tscaiInputDl" [TS 29.514 §5.6.2.3, §5.6.2.5, §5.6.2.7, §5.6.2.8].
 */
[[nodiscard]] bool has_tsn_attributes(
    const oai::_3gpp::model::AppSessionContextReqData& request);
[[nodiscard]] bool has_tsn_attributes(
    const oai::_3gpp::model::AppSessionContextUpdateData& request);

/**
 * @brief Validates the TSN attributes of Npcf_PolicyAuthorization_Create.
 *
 * - Without the feature negotiated, any TSN attribute is refused with
 *   OPTIONAL_IE_INCORRECT [TS 29.514 §5.6.2.3, TS 29.500 §6.6.2].
 * - With it, a request with TSN containers must identify the DS-TT port's PDU
 *   session by "ueMac" (MANDATORY_IE_MISSING), which must be a MacAddr48
 *   (MANDATORY_IE_INCORRECT) [TS 29.514 §4.2.2.2, TS 29.571 §5.2.2].
 * - Each "portManCont" and "bridgeManCont" must be non-empty base64 "Bytes",
 *   each "portNum" a Uinteger, and "tsnPortManContNwtts" not empty
 *   (OPTIONAL_IE_INCORRECT) [TS 29.514 §4.2.2.25, §5.6.2.3; TS 29.500
 *   §5.2.7.2]. "portNum" is checked on the decoded model, an int32_t: the JSON
 *   decoder has already converted it, so only a negative value is refused
 *   and port numbers above INT32_MAX are not supported. The containers are
 *   relayed transparently, so nothing inside them is checked [TS 23.502 Annex
 *   F.2].
 *
 * @param tsn_negotiated feature TimeSensitiveNetworking is supported by both
 * the AF and the PCF
 * @param out_invalid_param on a refusal, the offending attribute as a JSON
 * pointer into the request body and the reason (also logged), for the
 * "invalidParams" of the ProblemDetails [TS 29.500 §5.2.7.2 NOTE 1]
 * @return an empty result, or the 400 status and cause of the refusal
 */
[[nodiscard]] handler_result validate_tsn_request(
    const oai::_3gpp::model::AppSessionContextReqData& request,
    bool tsn_negotiated, oai::_3gpp::model::InvalidParam& out_invalid_param);

/**
 * @brief Validates the TSN attributes of Npcf_PolicyAuthorization_Update
 * [TS 29.514 §4.2.3.24, §4.2.3.25] as validate_tsn_request() does, without
 * the "ueMac" checks (the binding attributes cannot change in a PATCH,
 * TS 29.514 §4.2.3.2).
 *
 * @param tsn_negotiated feature TimeSensitiveNetworking was negotiated when
 * the app-session was created
 */
[[nodiscard]] handler_result validate_tsn_update(
    const oai::_3gpp::model::AppSessionContextUpdateData& request,
    bool tsn_negotiated, oai::_3gpp::model::InvalidParam& out_invalid_param);

}  // namespace oai::pcf::app::policy_auth

#endif  // FILE_TSN_REQUEST_HPP_SEEN
