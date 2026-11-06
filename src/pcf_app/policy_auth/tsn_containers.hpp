/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_TSN_CONTAINERS_HPP_SEEN
#define FILE_TSN_CONTAINERS_HPP_SEEN

#include <string>

#include "SmPolicyDecision.h"

namespace oai::pcf::app::policy_auth {

/**
 * True when the SM policy association negotiated TimeSensitiveNetworking with
 * the SMF (sm_policy::kSmPolicyFeatureTimeSensitiveNetworking): `decision`
 * carries the negotiated features in "suppFeat" [TS 29.512 §5.6.2.4, §5.8].
 */
[[nodiscard]] bool is_tsn_negotiated_with_smf(
    const oai::_3gpp::model::SmPolicyDecision& decision);

/**
 * @brief Relays the UMIC and PMICs of a TSN AF request to the SMF.
 *
 * Copies "tsnPortManContDstt", "tsnPortManContNwtts" and "tsnBridgeManCont"
 * unchanged into `decision` [TS 29.514 §4.2.2.25, §4.2.3.25; TS 29.512
 * §4.2.3.23; TS 23.502 Annex F.2 step 7], only if the SMF negotiated
 * TimeSensitiveNetworking [TS 29.500 §6.6.2]; otherwise logs that they are
 * not relayed. The delta of the commit carries them to that commit's
 * UpdateNotify only (sm_policy_delta::tsn_relay); they are never stored in
 * the association's decision.
 *
 * @tparam RequestT AppSessionContextReqData (POST) or
 * AppSessionContextUpdateData (PATCH), validated by validate_tsn_request()
 * or validate_tsn_update(). Explicitly instantiated for both.
 * @param app_session_id the app-session, for the log
 * @param decision the working decision of the SM policy association
 */
template<typename RequestT>
void relay_tsn_containers(
    const RequestT& request, const std::string& app_session_id,
    oai::_3gpp::model::SmPolicyDecision& decision);

}  // namespace oai::pcf::app::policy_auth

#endif  // FILE_TSN_CONTAINERS_HPP_SEEN
