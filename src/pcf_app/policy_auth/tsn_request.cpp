/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "tsn_request.hpp"

#include <fmt/format.h>

#include <optional>
#include <utility>
#include <vector>

#include "PortManagementContainer.h"
#include "bytes.hpp"
#include "sm_policy/tsn_binding.hpp"

namespace oai::pcf::app::policy_auth {

using oai::_3gpp::model::AppSessionContextReqData;
using oai::_3gpp::model::PortManagementContainer;

namespace {

constexpr const char* kCauseMandatoryIeMissing   = "MANDATORY_IE_MISSING";
constexpr const char* kCauseMandatoryIeIncorrect = "MANDATORY_IE_INCORRECT";
constexpr const char* kCauseOptionalIeIncorrect  = "OPTIONAL_IE_INCORRECT";

handler_result refuse(
    const char* cause, std::string reason, std::string& out_reason) {
  out_reason = std::move(reason);
  return {.status = status_code::BAD_REQUEST, .problem_details = cause};
}

// A container holds a TS 24.539 message, which starts with its mandatory
// message type [TS 24.539 §8.1.1, §9.1], so it cannot be empty.
bool is_container(const std::string& bytes) {
  const std::optional<std::string> octets = oai::utils::bytes::to_octets(bytes);
  return octets.has_value() && !octets->empty();
}

// "portManCont" is Bytes and "portNum" a TsnPortNumber, i.e. a Uinteger
// [TS 29.512 §5.6.2.45, §5.6.3.2; TS 29.571 §5.2.2].
std::optional<std::string> check_port_management_container(
    const PortManagementContainer& container, const std::string& name) {
  if (!is_container(container.getPortManCont())) {
    return fmt::format("{}.portManCont is not a base64 container", name);
  }
  if (container.getPortNum() < 0) {
    return fmt::format(
        "{}.portNum {} is not a Uinteger", name, container.getPortNum());
  }
  return std::nullopt;
}

}  // namespace

bool has_tsn_attributes(const AppSessionContextReqData& request) {
  if (request.tsnBridgeManContIsSet() || request.tsnPortManContDsttIsSet() ||
      request.tsnPortManContNwttsIsSet()) {
    return true;
  }
  if (!request.medComponentsIsSet()) return false;
  for (const auto& [unused, media_component] : request.getMedComponents()) {
    (void) unused;
    if (media_component.tsnQosIsSet() || media_component.tscaiInputUlIsSet() ||
        media_component.tscaiInputDlIsSet()) {
      return true;
    }
  }
  return false;
}

handler_result validate_tsn_request(
    const AppSessionContextReqData& request, bool tsn_negotiated,
    std::string& out_reason) {
  if (!tsn_negotiated) {
    if (has_tsn_attributes(request)) {
      return refuse(
          kCauseOptionalIeIncorrect,
          fmt::format(
              "TSN attributes without feature 18 TimeSensitiveNetworking "
              "negotiated (suppFeat \"{}\") [TS 29.514 5.6.2.3]",
              request.getSuppFeat()),
          out_reason);
    }
    return {};
  }

  const bool has_containers = request.tsnPortManContDsttIsSet() ||
                              request.tsnPortManContNwttsIsSet() ||
                              request.tsnBridgeManContIsSet();
  if (!request.ueMacIsSet()) {
    if (has_containers) {
      return refuse(
          kCauseMandatoryIeMissing,
          "ueMac (DS-TT port MAC address) missing with TSN containers "
          "[TS 29.514 4.2.2.2]",
          out_reason);
    }
    return {};
  }
  if (!oai::pcf::app::sm_policy::is_mac_addr48(request.getUeMac())) {
    return refuse(
        kCauseMandatoryIeIncorrect,
        fmt::format(
            "ueMac \"{}\" is not a MacAddr48 [TS 29.571 5.2.2]",
            request.getUeMac()),
        out_reason);
  }

  std::vector<std::optional<std::string>> errors;
  if (request.tsnPortManContDsttIsSet()) {
    errors.push_back(check_port_management_container(
        request.getTsnPortManContDstt(), "tsnPortManContDstt"));
  }
  if (request.tsnPortManContNwttsIsSet()) {
    const auto& nwtts = request.getTsnPortManContNwtts();
    for (std::size_t i = 0; i < nwtts.size(); ++i) {
      errors.push_back(check_port_management_container(
          nwtts[i], fmt::format("tsnPortManContNwtts[{}]", i)));
    }
  }
  if (request.tsnBridgeManContIsSet() &&
      !is_container(request.getTsnBridgeManCont().getBridgeManCont())) {
    errors.emplace_back(
        "tsnBridgeManCont.bridgeManCont is not a base64 container");
  }
  for (auto& error : errors) {
    if (error.has_value()) {
      return refuse(
          kCauseOptionalIeIncorrect,
          fmt::format("{} [TS 29.514 4.2.2.25]", error.value()), out_reason);
    }
  }
  return {};
}

}  // namespace oai::pcf::app::policy_auth
