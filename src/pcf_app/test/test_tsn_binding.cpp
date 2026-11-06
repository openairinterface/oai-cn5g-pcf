/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

// Tests for the TSN AF entry: Npcf_PolicyAuthorization_Create keyed by the
// DS-TT port MAC address, its validation, the negotiation of feature 18,
// session binding through bind_by_dstt_mac(), and the
// Npcf_SMPolicyControl_UpdateNotify it triggers. They drive the real handlers
// (SM policy create, Policy Authorization's POST /app-sessions) over a real
// policy_storage_yaml, with the request decoded from a TSN AF's JSON.
//
// What the standards mandate, and what these tests check:
//  - For an Ethernet PDU session the AF identifies the PDU session by "ueMac";
//    under "TimeSensitiveNetworking" it is the DS-TT port MAC address
//    [TS 29.514 §4.2.2.2, §5.6.2.3], a MacAddr48
//    '^([0-9a-fA-F]{2})((-[0-9a-fA-F]{2}){5})$' [TS 29.571 §5.2.2].
//  - Session binding associates the AF session with one and only one PDU
//    session [TS 29.513 §6.2]. If it fails, the PCF answers HTTP 500 with
//    cause PDU_SESSION_NOT_AVAILABLE [TS 29.514 §4.2.2.2].
//  - The tsn* attributes apply only when feature 18 "TimeSensitiveNetworking"
//    is supported [TS 29.514 §5.6.2.3, §5.8; TS 29.500 §6.6.2]. The PCF
//    returns the negotiated features in ascRespData.suppFeat, where feature
//    18 is the hex string "20000" [TS 29.571 §5.2.2].
//  - A container that is not base64 ("Bytes", TS 29.571 §5.2.2) or a port
//    number that is not a Uinteger is an optional IE with an incorrect value:
//    400 OPTIONAL_IE_INCORRECT. A missing ueMac, a conditional IE that is
//    required here, is 400 MANDATORY_IE_MISSING, and a malformed one
//    MANDATORY_IE_INCORRECT [TS 29.500 §5.2.7.2].
//  - The PCF provides the containers for the bound PDU session to the SMF
//    [TS 29.514 §4.2.2.25, TS 29.512 §4.2.3.23]. These tests check that the
//    UpdateNotify is sent; test_tsn_containers.cpp checks its TSN content.
//
// Binding by SUPI and DNN is a placeholder (bind_by_supi_and_dnn() in
// tsn_binding.cpp): the SMF does not report the DS-TT MAC address yet.

#include <gtest/gtest.h>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>
#include <yaml-cpp/yaml.h>

#include "AppSessionContext.h"
#include "AppSessionContextReqData.h"
#include "SmPolicyContextData.h"
#include "SmPolicyDecision.h"
#include "crud_store.hpp"
#include "http_definitions.hpp"
#include "pcf_config_types.hpp"
#include "pcf_event.hpp"
#include "pcf_policy_authorization.hpp"
#include "pcf_sm_policy_control.hpp"
#include "policy_auth/app_session_storage.hpp"
#include "policy_auth/policy_auth_context.hpp"
#include "sm_policy/association_index.hpp"
#include "sm_policy/policy_storage_yaml.hpp"
#include "sm_policy/tsn_binding.hpp"

using oai::_3gpp::model::AppSessionContext;
using oai::_3gpp::model::AppSessionContextReqData;
using oai::_3gpp::model::SmPolicyContextData;
using oai::_3gpp::model::SmPolicyDecision;
using oai::common::sbi::http_status_code;
using oai::common::sbi::method_e;
using oai::config::sbi_interface;
using oai::config::pcf::pcf_config_type;
using oai::config::pcf::policy_config;
using oai::http::request;
using oai::http::response;
using oai::pcf::app::http_send_fn;
using oai::pcf::app::pcf_event;
using oai::pcf::app::pcf_policy_authorization;
using oai::pcf::app::pcf_smpc;
using oai::pcf::app::policy_auth::app_session_storage;
using oai::pcf::app::policy_auth::policy_auth_context;
using oai::pcf::app::sm_policy::association_index;
using oai::pcf::app::sm_policy::bind_by_dstt_mac;
using oai::pcf::app::sm_policy::dstt_mac_binding;
using oai::pcf::app::sm_policy::is_mac_addr48;
using oai::pcf::app::sm_policy::policy_storage_yaml;

namespace pa = oai::pcf::app::policy_auth;
namespace sm = oai::pcf::app::sm_policy;

namespace {

const std::string kSupi  = "imsi-208950000000038";
const std::string kDnn   = "ethernet";
const std::string kUeMac = "02-00-00-00-00-38";

// The body of a TSN AF's N5 POST.
const char* kTsnAppSession = R"({
  "ascReqData": {
    "notifUri": "http://192.168.70.1:9999/tsn-af",
    "suppFeat": "20000",
    "ueMac": "02-00-00-00-00-38",
    "supi": "imsi-208950000000038",
    "dnn": "ethernet",
    "medComponents": {
      "1": {
        "medCompN": 1,
        "medSubComps": {
          "1": {
            "fNum": 1,
            "ethfDescs": [
              {"destMacAddr": "02-00-00-00-00-38", "ethType": "88B5",
               "vlanTags": ["A064"]}
            ]
          }
        },
        "tsnQos": {"maxTscBurstSize": 4096, "tscPackDelay": 10,
                   "tscPrioLevel": 1},
        "tscaiInputDl": {"periodicity": 1000},
        "marBwUl": "1 Mbps",
        "marBwDl": "1 Mbps"
      }
    },
    "tsnPortManContDstt": {
      "portManCont": "AQA3AwDpACkAJwABAAEBAQAGCAIAXv/+AAABAAwEAAAAAQANBAAAAQAADgEBACEBAQOAAAAETU9DSw==",
      "portNum": 1
    },
    "tsnPortManContNwtts": [
      {"portManCont": "AQAWAwDpAAgABgABACEBAQOAAAAETU9DSw==", "portNum": 2}
    ],
    "tsnBridgeManCont": {
      "bridgeManCont": "AQAzAwB8ACUAIwABAAEBAQAGCAIAXv/+AAABAAwEAAAAAQANBAAAAQAADgEBA4AAAARNT0NL"
    }
  }
})";

// The fixture request, decoded by the generated model as the N5 route does
// (pcf-http2-server.cpp), after `edit` changed its ascReqData.
AppSessionContext tsn_request(
    const std::function<void(nlohmann::json&)>& edit = {}) {
  nlohmann::json body = nlohmann::json::parse(kTsnAppSession);
  if (edit) edit(body["ascReqData"]);
  AppSessionContext context;
  body.get_to(context);
  context.validate();
  return context;
}

AppSessionContextReqData tsn_request_data(
    const std::function<void(nlohmann::json&)>& edit = {}) {
  return tsn_request(edit).getAscReqData();
}

struct post_result {
  pa::status_code status;
  std::string app_session_id;
  std::string problem_details;
};

struct fixture {
  pcf_event ev;
  std::shared_ptr<policy_storage_yaml> storage =
      std::make_shared<policy_storage_yaml>();
  std::vector<request> sent;
  std::shared_ptr<pcf_smpc> smpc;
  std::shared_ptr<policy_auth_context> pa_context;
  std::shared_ptr<pcf_policy_authorization> pa;

  explicit fixture(bool time_sensitive_networking) {
    // Set before pcf_smpc subscribes, so no policy-change push is triggered.
    storage->set_default_decision(SmPolicyDecision{});

    http_send_fn http_send = [this](method_e, const request& r) -> response {
      sent.push_back(r);
      return {http_status_code::OK, "{}", {}};
    };
    smpc = std::make_shared<pcf_smpc>(
        storage, ev, oai::pcf::app::operator_qos_policy{},
        oai::pcf::app::notify_failure_recovery_policy{}, http_send);

    auto app_sessions = std::make_shared<app_session_storage>(
        std::make_shared<oai::utils::crud_store_memory<
            oai::pcf::app::policy_auth::app_session>>());
    auto qos_refs = std::make_shared<
        oai::utils::crud_store_memory<const oai::_3gpp::model::QosData>>();
    pa_context = std::make_shared<policy_auth_context>(
        app_sessions, qos_refs, oai::pcf::app::operator_qos_policy{},
        oai::pcf::app::notify_failure_recovery_policy{},
        time_sensitive_networking);
    pa = std::make_shared<pcf_policy_authorization>(pa_context, ev);
  }

  // SM policy association of an Ethernet PDU session: no UE IPv4 address.
  std::string create_ethernet_session(
      const std::string& supi = kSupi, const std::string& dnn = kDnn) {
    SmPolicyContextData ctx;
    ctx.setSupi(supi);
    ctx.setDnn(dnn);
    ctx.setNotificationUri("http://smf.example.com/" + supi + "/" + dnn);

    SmPolicyDecision decision;
    std::string id;
    std::string problem_details;
    EXPECT_EQ(
        smpc->create_sm_policy_handler(ctx, decision, id, problem_details),
        sm::status_code::CREATED);
    return id;
  }

  post_result post(const AppSessionContext& context) {
    post_result r;
    r.status = pa->post_app_sessions_handler(
        context, r.app_session_id, r.problem_details);
    return r;
  }

  [[nodiscard]] bool stored_no_app_session() const {
    return pa_context->app_sessions().find_all().empty();
  }
};

}  // namespace

// --- The seam: bind_by_dstt_mac() and its index lookup ----------------------

// The request binds by SUPI and DNN when exactly one association matches.
TEST(TsnBinding, BindsWhenExactlyOneAssociationMatches) {
  association_index index;
  index.upsert("1", {"", kSupi, kDnn});
  index.upsert("2", {"", kSupi, "oai"});
  index.upsert("3", {"", "imsi-208950000000039", kDnn});

  const dstt_mac_binding binding = bind_by_dstt_mac(tsn_request_data(), index);

  EXPECT_EQ(binding.matches, 1u);
  EXPECT_EQ(binding.association_id, std::optional<std::string>("1"));
}

// Binding needs one and only one PDU session [TS 29.513 §6.2]: two PDU
// sessions of the UE on the DNN are ambiguous, so nothing is bound.
TEST(TsnBinding, BindsNothingWhenSeveralAssociationsMatch) {
  association_index index;
  index.upsert("1", {"", kSupi, kDnn});
  index.upsert("2", {"", kSupi, kDnn});

  const dstt_mac_binding binding = bind_by_dstt_mac(tsn_request_data(), index);

  EXPECT_EQ(binding.matches, 2u);
  EXPECT_FALSE(binding.association_id.has_value());
}

TEST(TsnBinding, BindsNothingWhenNoAssociationMatches) {
  association_index index;
  index.upsert("1", {"", kSupi, "oai"});

  const dstt_mac_binding binding = bind_by_dstt_mac(tsn_request_data(), index);

  EXPECT_EQ(binding.matches, 0u);
  EXPECT_FALSE(binding.association_id.has_value());
}

// Without the SUPI and the DNN the stub has nothing to bind by: a SUPI alone
// would select any PDU session of the UE.
TEST(TsnBinding, RequiresTheSupiAndTheDnn) {
  association_index index;
  index.upsert("1", {"", kSupi, kDnn});

  const dstt_mac_binding no_dnn = bind_by_dstt_mac(
      tsn_request_data([](nlohmann::json& r) { r.erase("dnn"); }), index);
  const dstt_mac_binding no_supi = bind_by_dstt_mac(
      tsn_request_data([](nlohmann::json& r) { r.erase("supi"); }), index);

  EXPECT_EQ(no_dnn.matches, 0u);
  EXPECT_FALSE(no_dnn.association_id.has_value());
  EXPECT_EQ(no_supi.matches, 0u);
  EXPECT_FALSE(no_supi.association_id.has_value());
}

// The MAC address is checked: binding by DS-TT MAC needs a MacAddr48.
TEST(TsnBinding, RequiresAMacAddr48UeMac) {
  association_index index;
  index.upsert("1", {"", kSupi, kDnn});

  const dstt_mac_binding binding = bind_by_dstt_mac(
      tsn_request_data(
          [](nlohmann::json& r) { r["ueMac"] = "02:00:00:00:00:38"; }),
      index);

  EXPECT_EQ(binding.matches, 0u);
  EXPECT_FALSE(binding.association_id.has_value());
}

// MacAddr48 [TS 29.571 §5.2.2]: six hex pairs separated by '-'.
TEST(TsnBinding, IsMacAddr48FollowsTheCommonDataPattern) {
  EXPECT_TRUE(is_mac_addr48(kUeMac));
  EXPECT_TRUE(is_mac_addr48("AA-bb-0C-dd-EE-ff"));
  EXPECT_FALSE(is_mac_addr48("02:00:00:00:00:38"));
  EXPECT_FALSE(is_mac_addr48("02-00-00-00-00"));
  EXPECT_FALSE(is_mac_addr48("02-00-00-00-00-380"));
  EXPECT_FALSE(is_mac_addr48("0g-00-00-00-00-38"));
  EXPECT_FALSE(is_mac_addr48(""));
}

// find_matching() returns every association that matches, oldest first;
// find() keeps returning the most recently indexed one.
TEST(TsnBinding, FindMatchingReturnsEveryMatchOldestFirst) {
  association_index index;
  index.upsert("a", {"", kSupi, kDnn});
  index.upsert("b", {"", kSupi, "oai"});
  index.upsert("c", {"", kSupi, kDnn});

  EXPECT_EQ(
      index.find_matching(std::nullopt, kSupi, kDnn),
      (std::vector<std::string>{"a", "c"}));
  EXPECT_EQ(
      index.find(std::nullopt, kSupi, kDnn), std::optional<std::string>("c"));
  EXPECT_TRUE(index.find_matching(std::nullopt, std::nullopt, kDnn).empty())
      << "a DNN alone does not identify a PDU session";
}

// --- The hop: N5 POST -> binding -> N7 UpdateNotify -------------------------

// Hops 3, 4, 5 and 13: the TSN AF request binds to the Ethernet PDU session
// and the PCF notifies that PDU session's SMF.
TEST(TsnAppSession, IsBoundToTheEthernetPduSessionAndNotifiesTheSmf) {
  fixture f{true};
  f.create_ethernet_session(kSupi, "oai");
  const std::string id   = f.create_ethernet_session();
  const auto sent_before = f.sent.size();

  const post_result r = f.post(tsn_request());

  ASSERT_EQ(r.status, pa::status_code::CREATED) << r.problem_details;
  EXPECT_FALSE(r.app_session_id.empty());
  ASSERT_EQ(f.sent.size(), sent_before + 1);
  EXPECT_EQ(
      f.sent.back().uri,
      "http://smf.example.com/" + kSupi + "/" + kDnn + "/update");
  EXPECT_NE(f.sent.back().body.find("\"smPolicyDecision\""), std::string::npos);

  const auto session = f.pa_context->app_sessions().find(r.app_session_id);
  ASSERT_TRUE(session);
  EXPECT_EQ(session->association_id(), std::optional<std::string>(id));
}

// Feature 18 is negotiated [TS 29.514 §5.8, TS 29.571 §5.2.2], whatever else
// the AF supports.
TEST(TsnAppSession, NegotiatesTimeSensitiveNetworking) {
  fixture f{true};
  EXPECT_EQ(
      f.pa->build_response_data(tsn_request_data()).getSuppFeat(), "20000");
  EXPECT_EQ(
      f.pa->build_response_data(tsn_request_data([](nlohmann::json& r) {
            r["suppFeat"] = "fffff";
          }))
          .getSuppFeat(),
      "20000");
}

// With the flag off the PCF supports no optional feature, and a request keyed
// by MAC address is not bound.
TEST(TsnAppSession, KeepsDevelopBehaviourWithTheFlagOff) {
  fixture f{false};
  f.create_ethernet_session();
  const auto sent_before = f.sent.size();

  const post_result r = f.post(tsn_request());

  EXPECT_EQ(r.status, pa::status_code::PDU_SESSION_NOT_AVAILABLE);
  EXPECT_EQ(r.problem_details, "PDU_SESSION_NOT_AVAILABLE");
  EXPECT_EQ(f.sent.size(), sent_before);
  EXPECT_TRUE(f.stored_no_app_session());
  EXPECT_EQ(f.pa->build_response_data(tsn_request_data()).getSuppFeat(), "0");
}

// A request whose container is not base64: refused before binding, nothing
// sent to the SMF, nothing stored.
TEST(TsnAppSession, RefusesAContainerThatIsNotBase64) {
  fixture f{true};
  f.create_ethernet_session();
  const auto sent_before = f.sent.size();

  const post_result r = f.post(tsn_request([](nlohmann::json& req) {
    req["tsnPortManContDstt"]["portManCont"] = "%%not-base64%%";
  }));

  EXPECT_EQ(r.status, pa::status_code::BAD_REQUEST);
  EXPECT_EQ(r.problem_details, "OPTIONAL_IE_INCORRECT");
  EXPECT_EQ(f.sent.size(), sent_before);
  EXPECT_TRUE(f.stored_no_app_session());
}

TEST(TsnAppSession, RefusesANwttOrBridgeContainerThatIsNotBase64) {
  fixture f{true};
  f.create_ethernet_session();

  const post_result nwtt = f.post(tsn_request([](nlohmann::json& req) {
    req["tsnPortManContNwtts"][0]["portManCont"] = "AQAW*";
  }));
  const post_result umic = f.post(tsn_request([](nlohmann::json& req) {
    req["tsnBridgeManCont"]["bridgeManCont"] = "AQAzAwB8ACUA=w==";
  }));

  EXPECT_EQ(nwtt.status, pa::status_code::BAD_REQUEST);
  EXPECT_EQ(nwtt.problem_details, "OPTIONAL_IE_INCORRECT");
  EXPECT_EQ(umic.status, pa::status_code::BAD_REQUEST);
  EXPECT_EQ(umic.problem_details, "OPTIONAL_IE_INCORRECT");
  EXPECT_TRUE(f.stored_no_app_session());
}

// A container with no octets carries no TS 24.539 message.
TEST(TsnAppSession, RefusesAnEmptyContainer) {
  fixture f{true};
  f.create_ethernet_session();

  const post_result r = f.post(tsn_request([](nlohmann::json& req) {
    req["tsnBridgeManCont"]["bridgeManCont"] = "";
  }));

  EXPECT_EQ(r.status, pa::status_code::BAD_REQUEST);
  EXPECT_EQ(r.problem_details, "OPTIONAL_IE_INCORRECT");
}

// portNum is a TsnPortNumber, a Uinteger [TS 29.512 §5.6.3.2].
TEST(TsnAppSession, RefusesAPortNumberThatIsNotAUinteger) {
  fixture f{true};
  f.create_ethernet_session();
  const auto sent_before = f.sent.size();

  const post_result r = f.post(tsn_request([](nlohmann::json& req) {
    req["tsnPortManContNwtts"][0]["portNum"] = -2;
  }));

  EXPECT_EQ(r.status, pa::status_code::BAD_REQUEST);
  EXPECT_EQ(r.problem_details, "OPTIONAL_IE_INCORRECT");
  EXPECT_EQ(f.sent.size(), sent_before);
}

// The TSN containers are for the DS-TT port's PDU session, identified by
// ueMac [TS 29.514 §4.2.2.2]: without it the request is refused, not bound by
// IPv4.
TEST(TsnAppSession, RefusesTsnContainersWithoutUeMac) {
  fixture f{true};
  f.create_ethernet_session();

  const post_result r = f.post(tsn_request([](nlohmann::json& req) {
    req.erase("ueMac");
    req["ueIpv4"] = "10.0.0.5";
  }));

  EXPECT_EQ(r.status, pa::status_code::BAD_REQUEST);
  EXPECT_EQ(r.problem_details, "MANDATORY_IE_MISSING");
  EXPECT_TRUE(f.stored_no_app_session());
}

TEST(TsnAppSession, RefusesAUeMacThatIsNotAMacAddr48) {
  fixture f{true};
  f.create_ethernet_session();

  const post_result r = f.post(tsn_request(
      [](nlohmann::json& req) { req["ueMac"] = "02:00:00:00:00:38"; }));

  EXPECT_EQ(r.status, pa::status_code::BAD_REQUEST);
  EXPECT_EQ(r.problem_details, "MANDATORY_IE_INCORRECT");
}

// The tsn* attributes need feature 18 [TS 29.514 §5.6.2.3]: an AF that does
// not support it is refused rather than half-served.
TEST(TsnAppSession, RefusesTsnAttributesWithoutFeature18) {
  fixture f{true};
  f.create_ethernet_session();
  const auto sent_before = f.sent.size();

  const post_result r =
      f.post(tsn_request([](nlohmann::json& req) { req["suppFeat"] = "0"; }));

  EXPECT_EQ(r.status, pa::status_code::BAD_REQUEST);
  EXPECT_EQ(r.problem_details, "OPTIONAL_IE_INCORRECT");
  EXPECT_EQ(f.sent.size(), sent_before);
}

// Two PDU sessions of the UE on the DNN: binding fails [TS 29.513 §6.2,
// TS 29.514 §4.2.2.2] and nothing reaches either SMF context.
TEST(TsnAppSession, IsNotBoundWhenTheUeHasTwoSessionsOnTheDnn) {
  fixture f{true};
  f.create_ethernet_session();
  f.create_ethernet_session();
  const auto sent_before = f.sent.size();

  const post_result r = f.post(tsn_request());

  EXPECT_EQ(r.status, pa::status_code::PDU_SESSION_NOT_AVAILABLE);
  EXPECT_EQ(r.problem_details, "PDU_SESSION_NOT_AVAILABLE");
  EXPECT_EQ(f.sent.size(), sent_before);
  EXPECT_TRUE(f.stored_no_app_session());
}

TEST(TsnAppSession, IsNotBoundWithoutAPduSession) {
  fixture f{true};
  f.create_ethernet_session(kSupi, "oai");

  const post_result r = f.post(tsn_request());

  EXPECT_EQ(r.status, pa::status_code::PDU_SESSION_NOT_AVAILABLE);
  EXPECT_TRUE(f.sent.empty());
}

// The PCF does not look inside the containers: one for port 3, or with a list
// length one too long, is a well-formed N5 request, refused downstream.
TEST(TsnAppSession, RelaysWellFormedContainersWithoutLookingInside) {
  fixture f{true};
  f.create_ethernet_session();

  const post_result port3   = f.post(tsn_request(
      [](nlohmann::json& req) { req["tsnPortManContDstt"]["portNum"] = 3; }));
  const post_result listlen = f.post(tsn_request([](nlohmann::json& req) {
    req["tsnPortManContNwtts"][0]["portManCont"] =
        "AQAXAwDpAAgABgABACEBAQOAAAAETU9DSw==";
  }));

  EXPECT_EQ(port3.status, pa::status_code::CREATED) << port3.problem_details;
  EXPECT_EQ(listlen.status, pa::status_code::CREATED)
      << listlen.problem_details;
}

// Binding by UE IPv4 address is unaffected by the feature: such a request
// binds and notifies the SMF as without it.
TEST(TsnAppSession, KeepsBindingByUeIpv4Address) {
  fixture f{true};
  SmPolicyContextData ctx;
  ctx.setIpv4Address("10.0.0.5");
  ctx.setSupi("imsi-1");
  ctx.setDnn("oai");
  ctx.setNotificationUri("http://smf.example.com/oai");
  SmPolicyDecision decision;
  std::string id;
  std::string problem_details;
  ASSERT_EQ(
      f.smpc->create_sm_policy_handler(ctx, decision, id, problem_details),
      sm::status_code::CREATED);

  AppSessionContextReqData req;
  req.setUeIpv4("10.0.0.5");
  req.setSupi("imsi-1");
  req.setDnn("oai");
  req.setNotifUri("http://af.example.com/notify");
  req.setSuppFeat("0");
  AppSessionContext context;
  context.setAscReqData(req);

  const post_result r = f.post(context);

  ASSERT_EQ(r.status, pa::status_code::CREATED) << r.problem_details;
  EXPECT_EQ(f.sent.size(), 1u);
}

// --- The flag ----------------------------------------------------------------

TEST(TimeSensitiveNetworkingConfig, IsOffByDefault) {
  pcf_config_type cfg(
      "pcf", "oai-pcf", sbi_interface("SBI", "oai-pcf", 80, "v1", "eth0"),
      false, policy_config("d", "p", "t", "q", "r"));
  EXPECT_FALSE(cfg.get_support_features().time_sensitive_networking());

  cfg.from_yaml(YAML::Load("enable_policy_provisioning_api: no"));
  EXPECT_FALSE(cfg.get_support_features().time_sensitive_networking());
}

TEST(TimeSensitiveNetworkingConfig, IsReadFromThePcfSection) {
  pcf_config_type cfg(
      "pcf", "oai-pcf", sbi_interface("SBI", "oai-pcf", 80, "v1", "eth0"),
      false, policy_config("d", "p", "t", "q", "r"));
  cfg.from_yaml(
      YAML::Load("support_features:\n  time_sensitive_networking: yes"));
  EXPECT_TRUE(cfg.get_support_features().time_sensitive_networking());
}
