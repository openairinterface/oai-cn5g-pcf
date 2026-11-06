/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "tsn_containers.hpp"

#include <string>

#include "AppSessionContextReqData.h"
#include "AppSessionContextUpdateData.h"
#include "bytes.hpp"
#include "logger.hpp"
#include "sm_policy/tsn_port_management.hpp"
#include "supported_features.hpp"

namespace oai::pcf::app::policy_auth {

using oai::_3gpp::model::AppSessionContextReqData;
using oai::_3gpp::model::AppSessionContextUpdateData;
using oai::_3gpp::model::SmPolicyDecision;

bool is_tsn_negotiated_with_smf(const SmPolicyDecision& decision) {
  return decision.suppFeatIsSet() &&
         oai::utils::supported_features::is_supported(
             decision.getSuppFeat(),
             oai::pcf::app::sm_policy::kSmPolicyFeatureTimeSensitiveNetworking);
}

template<typename RequestT>
void relay_tsn_containers(
    const RequestT& request, const std::string& app_session_id,
    SmPolicyDecision& decision) {
  const bool has_containers = request.tsnPortManContDsttIsSet() ||
                              request.tsnPortManContNwttsIsSet() ||
                              request.tsnBridgeManContIsSet();
  if (!has_containers) return;

  if (!is_tsn_negotiated_with_smf(decision)) {
    Logger::pcf_app().info(fmt::format(
        "[TSN]: app-session {}: containers not relayed: the SMF did not "
        "negotiate TimeSensitiveNetworking (suppFeat \"{}\") "
        "[TS 29.512 §4.2.3.23]",
        app_session_id, decision.getSuppFeat()));
    return;
  }

  // The containers were validated (base64, non-empty), so their size follows
  // from the base64 length.
  std::string dstt = "none";
  if (request.tsnPortManContDsttIsSet()) {
    const auto pmic = request.getTsnPortManContDstt();
    dstt            = fmt::format(
        "port {} ({} octets)", pmic.getPortNum(),
        oai::utils::bytes::count_octets(pmic.getPortManCont()));
    decision.setTsnPortManContDstt(pmic);
  }
  std::size_t nwtts = 0;
  if (request.tsnPortManContNwttsIsSet()) {
    const auto pmics = request.getTsnPortManContNwtts();
    nwtts            = pmics.size();
    if (!pmics.empty()) decision.setTsnPortManContNwtts(pmics);
  }
  std::string umic = "none";
  if (request.tsnBridgeManContIsSet()) {
    const auto container = request.getTsnBridgeManCont();
    umic                 = fmt::format(
        "{} octets",
        oai::utils::bytes::count_octets(container.getBridgeManCont()));
    decision.setTsnBridgeManCont(container);
  }

  Logger::pcf_app().info(fmt::format(
      "[TSN]: app-session {}: DS-TT PMIC {}, {} NW-TT PMIC, UMIC {} relayed to "
      "SMF",
      app_session_id, dstt, nwtts, umic));
}

template void relay_tsn_containers<AppSessionContextReqData>(
    const AppSessionContextReqData&, const std::string&, SmPolicyDecision&);
template void relay_tsn_containers<AppSessionContextUpdateData>(
    const AppSessionContextUpdateData&, const std::string&, SmPolicyDecision&);

}  // namespace oai::pcf::app::policy_auth
