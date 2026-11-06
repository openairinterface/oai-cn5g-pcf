/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "tsn_request.hpp"

#include <fmt/format.h>

#include <optional>
#include <string>
#include <vector>

#include "PortManagementContainer.h"
#include "bytes.hpp"
#include "sm_policy/tsn_binding.hpp"

namespace oai::pcf::app::policy_auth {

using oai::_3gpp::model::AppSessionContextReqData;
using oai::_3gpp::model::AppSessionContextUpdateData;
using oai::_3gpp::model::InvalidParam;
using oai::_3gpp::model::PortManagementContainer;

namespace {

constexpr const char* kCauseMandatoryIeMissing   = "MANDATORY_IE_MISSING";
constexpr const char* kCauseMandatoryIeIncorrect = "MANDATORY_IE_INCORRECT";
constexpr const char* kCauseOptionalIeIncorrect  = "OPTIONAL_IE_INCORRECT";

// The body of both Npcf_PolicyAuthorization_Create and _Update holds the
// request data under "ascReqData" [TS 29.514 §5.6.2.2, §5.6.2.6].
constexpr const char* kRequestPointer = "/ascReqData";

// An attribute that is not valid: its JSON pointer and why.
struct invalid_attribute {
  std::string pointer;
  std::string reason;
};

handler_result refuse(
    const char* cause, const invalid_attribute& attribute,
    InvalidParam& out_invalid_param) {
  out_invalid_param.setParam(std::string(kRequestPointer) + attribute.pointer);
  out_invalid_param.setReason(attribute.reason);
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
std::optional<invalid_attribute> check_port_management_container(
    const PortManagementContainer& container, const std::string& pointer) {
  if (!is_container(container.getPortManCont())) {
    return invalid_attribute{
        pointer + "/portManCont",
        fmt::format(
            "{}/portManCont is not a base64 container [TS 29.514 §4.2.2.25]",
            pointer)};
  }
  if (container.getPortNum() < 0) {
    return invalid_attribute{
        pointer + "/portNum",
        fmt::format(
            "{}/portNum {} is not a Uinteger [TS 29.512 §5.6.3.2]", pointer,
            container.getPortNum())};
  }
  return std::nullopt;
}

// The containers of a Create or an Update request [TS 29.514 §4.2.2.25,
// §4.2.3.25].
template<typename RequestT>
std::optional<invalid_attribute> check_tsn_containers(const RequestT& request) {
  if (request.tsnPortManContDsttIsSet()) {
    auto invalid = check_port_management_container(
        request.getTsnPortManContDstt(), "/tsnPortManContDstt");
    if (invalid) return invalid;
  }
  if (request.tsnPortManContNwttsIsSet()) {
    const auto nwtts = request.getTsnPortManContNwtts();
    if (nwtts.empty()) {
      return invalid_attribute{
          "/tsnPortManContNwtts",
          "/tsnPortManContNwtts is empty (1..N) [TS 29.514 §5.6.2.3]"};
    }
    for (std::size_t i = 0; i < nwtts.size(); ++i) {
      auto invalid = check_port_management_container(
          nwtts[i], fmt::format("/tsnPortManContNwtts/{}", i));
      if (invalid) return invalid;
    }
  }
  if (request.tsnBridgeManContIsSet() &&
      !is_container(request.getTsnBridgeManCont().getBridgeManCont())) {
    return invalid_attribute{
        "/tsnBridgeManCont/bridgeManCont",
        "/tsnBridgeManCont/bridgeManCont is not a base64 container "
        "[TS 29.514 §4.2.2.25]"};
  }
  return std::nullopt;
}

// The JSON pointer of the first TSN attribute of the request, if any.
template<typename RequestT>
std::optional<std::string> find_tsn_attribute(const RequestT& request) {
  if (request.tsnPortManContDsttIsSet()) return "/tsnPortManContDstt";
  if (request.tsnPortManContNwttsIsSet()) return "/tsnPortManContNwtts";
  if (request.tsnBridgeManContIsSet()) return "/tsnBridgeManCont";
  if (!request.medComponentsIsSet()) return std::nullopt;
  for (const auto& [key, media_component] : request.getMedComponents()) {
    if (media_component.tsnQosIsSet())
      return "/medComponents/" + key + "/tsnQos";
    if (media_component.tscaiInputUlIsSet())
      return "/medComponents/" + key + "/tscaiInputUl";
    if (media_component.tscaiInputDlIsSet())
      return "/medComponents/" + key + "/tscaiInputDl";
  }
  return std::nullopt;
}

invalid_attribute tsn_without_feature(
    const std::string& pointer, const std::string& supp_feat) {
  return {
      pointer, fmt::format(
                   "{} without feature 18 TimeSensitiveNetworking negotiated "
                   "(suppFeat \"{}\") [TS 29.514 §5.6.2.3]",
                   pointer, supp_feat)};
}

}  // namespace

bool has_tsn_attributes(const AppSessionContextReqData& request) {
  return find_tsn_attribute(request).has_value();
}

bool has_tsn_attributes(const AppSessionContextUpdateData& request) {
  return find_tsn_attribute(request).has_value();
}

handler_result validate_tsn_request(
    const AppSessionContextReqData& request, bool tsn_negotiated,
    InvalidParam& out_invalid_param) {
  if (!tsn_negotiated) {
    const std::optional<std::string> attribute = find_tsn_attribute(request);
    if (attribute) {
      return refuse(
          kCauseOptionalIeIncorrect,
          tsn_without_feature(*attribute, request.getSuppFeat()),
          out_invalid_param);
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
          {"/ueMac",
           "ueMac (DS-TT port MAC address) missing with TSN containers "
           "[TS 29.514 §4.2.2.2]"},
          out_invalid_param);
    }
    return {};
  }
  if (!oai::pcf::app::sm_policy::is_mac_addr48(request.getUeMac())) {
    return refuse(
        kCauseMandatoryIeIncorrect,
        {"/ueMac", fmt::format(
                       "ueMac \"{}\" is not a MacAddr48 [TS 29.571 §5.2.2]",
                       request.getUeMac())},
        out_invalid_param);
  }

  const std::optional<invalid_attribute> invalid =
      check_tsn_containers(request);
  if (invalid) {
    return refuse(kCauseOptionalIeIncorrect, *invalid, out_invalid_param);
  }
  return {};
}

handler_result validate_tsn_update(
    const AppSessionContextUpdateData& request, bool tsn_negotiated,
    InvalidParam& out_invalid_param) {
  if (!tsn_negotiated) {
    const std::optional<std::string> attribute = find_tsn_attribute(request);
    if (attribute) {
      return refuse(
          kCauseOptionalIeIncorrect,
          tsn_without_feature(*attribute, "of the app-session"),
          out_invalid_param);
    }
    return {};
  }
  const std::optional<invalid_attribute> invalid =
      check_tsn_containers(request);
  if (invalid) {
    return refuse(kCauseOptionalIeIncorrect, *invalid, out_invalid_param);
  }
  return {};
}

}  // namespace oai::pcf::app::policy_auth
