/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "tsn_binding.hpp"

#include <cctype>
#include <vector>

#include "logger.hpp"

namespace oai::pcf::app::sm_policy {

using oai::_3gpp::model::AppSessionContextReqData;

bool is_mac_addr48(const std::string& value) {
  // '^([0-9a-fA-F]{2})((-[0-9a-fA-F]{2}){5})$'
  if (value.size() != 17) return false;
  for (std::size_t i = 0; i < value.size(); ++i) {
    const bool separator = i % 3 == 2;
    if (separator ? value[i] != '-' :
                    !std::isxdigit(static_cast<unsigned char>(value[i]))) {
      return false;
    }
  }
  return true;
}

namespace {

// Placeholder for bind_by_dstt_mac(): binds by SUPI and DNN, when "ueMac" is a
// MacAddr48.
// TODO: bind by comparing "ueMac" with the MAC address of the DS-TT port as
// reported by the SMF within the TSC User Plane Node information
// [TS 29.513 §6.2 a), TS 23.502 §4.3.2.2.1, TS 29.512 §5.6.2.41 dsttAddr],
// keeping "supi" and "dnn" as further keys [TS 29.513 §6.2 b), c)]. The SMF
// does not report that MAC address yet, so the request binds by SUPI and DNN
// alone.
dstt_mac_binding bind_by_supi_and_dnn(
    const AppSessionContextReqData& request, const association_index& index) {
  const std::string supi = request.supiIsSet() ? request.getSupi() : "";
  const std::string dnn  = request.dnnIsSet() ? request.getDnn() : "";
  const std::string mac  = request.ueMacIsSet() ? request.getUeMac() : "";

  dstt_mac_binding binding;
  if (is_mac_addr48(mac) && !supi.empty() && !dnn.empty()) {
    const std::vector<std::string> ids =
        index.find_matching(std::nullopt, supi, dnn);
    binding.matches = ids.size();
    if (ids.size() == 1) binding.association_id = ids.front();
  }

  Logger::pcf_app().info(
      "[TSN]: SM policy association from bind_by_supi_and_dnn() -> %s "
      "(supi=%s, dnn=%s, ueMac=%s, matches=%zu)",
      binding.association_id ? "Npcf_SMPolicyControl_UpdateNotify" :
                               "500 PDU_SESSION_NOT_AVAILABLE",
      supi.c_str(), dnn.c_str(), mac.c_str(), binding.matches);
  return binding;
}

}  // namespace

dstt_mac_binding bind_by_dstt_mac(
    const AppSessionContextReqData& request, const association_index& index) {
  return bind_by_supi_and_dnn(request, index);
}

}  // namespace oai::pcf::app::sm_policy
