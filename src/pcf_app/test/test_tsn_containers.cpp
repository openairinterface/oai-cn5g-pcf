/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

// Tests for the TSN containers of the AF request relayed to the SMF in
// Npcf_SMPolicyControl_UpdateNotify, with the PCC rule and QosData of
// derive_tsn_policy(), and the negotiation of TimeSensitiveNetworking on N7.
// They drive the real handlers (SM policy create, Policy Authorization's POST
// /app-sessions) over a real policy_storage_yaml, with the request decoded
// from a TSN AF's JSON.
//
// What the standards mandate, and what these tests check:
//  - If "TimeSensitiveNetworking" is supported, the PCF sends the UMIC and the
//    PMICs to the SMF in SmPolicyDecision "tsnBridgeManCont",
//    "tsnPortManContDstt" and "tsnPortManContNwtts" of an UpdateNotify
//    [TS 29.512 §4.2.3.23], transparently [TS 23.502 Annex F.2 step 7]. The
//    containers belong to that one request: a later notify must not repeat
//    them.
//  - On N7 TimeSensitiveNetworking is feature 32, hex "80000000"; the PCF
//    returns the negotiated features in SmPolicyDecision "suppFeat" of the
//    create response [TS 29.512 §5.6.2.4, §5.8; TS 29.571 §5.2.2], and sends
//    feature attributes only if the feature is supported [TS 29.500 §6.6.2].

#include <gtest/gtest.h>

#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "AppSessionContext.h"
#include "AppSessionContextReqData.h"
#include "BridgeManagementContainer.h"
#include "PortManagementContainer.h"
#include "SmPolicyContextData.h"
#include "SmPolicyControl.h"
#include "SmPolicyDecision.h"
#include "crud_store.hpp"
#include "http_definitions.hpp"
#include "pcf_event.hpp"
#include "pcf_policy_authorization.hpp"
#include "pcf_sm_policy_control.hpp"
#include "policy_auth/app_session_storage.hpp"
#include "policy_auth/policy_auth_context.hpp"
#include "policy_auth/tsn_containers.hpp"
#include "sm_policy/pending_tsn_containers.hpp"
#include "sm_policy/policy_storage_yaml.hpp"
#include "sm_policy/tsn_port_management.hpp"
#include "AppSessionContextUpdateDataPatch.h"
#include "InvalidParam.h"
#include "policy_auth/tsn_request.hpp"
#include "supported_features.hpp"
#include "sm_policy_delta.hpp"

using oai::_3gpp::model::AppSessionContext;
using oai::_3gpp::model::AppSessionContextReqData;
using oai::_3gpp::model::AppSessionContextUpdateDataPatch;
using oai::_3gpp::model::BridgeManagementContainer;
using oai::_3gpp::model::InvalidParam;
using oai::_3gpp::model::PortManagementContainer;
using oai::_3gpp::model::QosData;
using oai::_3gpp::model::SmPolicyContextData;
using oai::_3gpp::model::SmPolicyControl;
using oai::_3gpp::model::SmPolicyDecision;
using oai::common::sbi::http_status_code;
using oai::common::sbi::method_e;
using oai::http::request;
using oai::http::response;
using oai::pcf::app::add_tsn_containers;
using oai::pcf::app::apply_sm_policy_delta;
using oai::pcf::app::compute_sm_policy_delta;
using oai::pcf::app::http_send_fn;
using oai::pcf::app::pcf_event;
using oai::pcf::app::pcf_policy_authorization;
using oai::pcf::app::pcf_smpc;
using oai::pcf::app::sm_policy_delta;
using oai::pcf::app::tsn_containers;
using oai::pcf::app::policy_auth::app_session_storage;
using oai::pcf::app::policy_auth::policy_auth_context;
using oai::pcf::app::policy_auth::relay_tsn_containers;
using oai::pcf::app::policy_auth::validate_tsn_request;
using oai::pcf::app::sm_policy::kSmPolicyFeatureTimeSensitiveNetworking;
using oai::pcf::app::sm_policy::pending_tsn_containers;
using oai::pcf::app::sm_policy::policy_storage_yaml;

namespace pa = oai::pcf::app::policy_auth;
namespace sm = oai::pcf::app::sm_policy;

namespace {

const std::string kSupi = "imsi-208950000000038";
const std::string kDnn  = "ethernet";
const std::string kDsttPmic =
    "AQA3AwDpACkAJwABAAEBAQAGCAIAXv/"
    "+AAABAAwEAAAAAQANBAAAAQAADgEBACEBAQOAAAAETU9"
    "DSw==";
const std::string kNwttPmic = "AQAWAwDpAAgABgABACEBAQOAAAAETU9DSw==";
const std::string kUmic =
    "AQAzAwB8ACUAIwABAAEBAQAGCAIAXv/+AAABAAwEAAAAAQANBAAAAQAADgEBA4AAAARNT0NL";

// The body of a TSN AF's N5 POST.
nlohmann::json tsn_app_session_body() {
  return nlohmann::json::parse(R"({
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
})");
}

AppSessionContext tsn_request(
    const std::function<void(nlohmann::json&)>& edit = {}) {
  nlohmann::json body = tsn_app_session_body();
  if (edit) edit(body["ascReqData"]);
  AppSessionContext context;
  body.get_to(context);
  context.validate();
  return context;
}

// The same request without the three containers.
AppSessionContext tsn_request_without_containers() {
  return tsn_request([](nlohmann::json& req) {
    req.erase("tsnPortManContDstt");
    req.erase("tsnPortManContNwtts");
    req.erase("tsnBridgeManCont");
  });
}

std::shared_ptr<const QosData> tsn_qos_reference() {
  QosData qos_data;
  nlohmann::json::parse(R"({
    "qosId": "OAI_QOS_GBR_TSN_1", "5qi": 82,
    "maxbrUl": "1 Mbps", "maxbrDl": "1 Mbps", "gbrUl": "1 Mbps", "gbrDl": "1 Mbps",
    "arp": {"priorityLevel": 1, "preemptCap": "MAY_PREEMPT",
            "preemptVuln": "NOT_PREEMPTABLE"},
    "priorityLevel": 19})")
      .get_to(qos_data);
  return std::make_shared<const QosData>(qos_data);
}

struct post_result {
  pa::status_code status;
  std::string app_session_id;
  std::string problem_details;
  std::vector<InvalidParam> invalid_params;
};

struct fixture {
  pcf_event ev;
  std::shared_ptr<policy_storage_yaml> storage =
      std::make_shared<policy_storage_yaml>();
  std::vector<request> sent;
  std::deque<response> canned_responses;  // empty: the SMF answers 200
  std::shared_ptr<pcf_smpc> smpc;
  std::shared_ptr<policy_auth_context> pa_context;
  std::shared_ptr<pcf_policy_authorization> pa;
  oai::pcf::app::operator_qos_policy op_policy;

  explicit fixture(
      bool time_sensitive_networking               = true,
      oai::pcf::app::operator_qos_policy op_policy = {})
      : op_policy(std::move(op_policy)) {
    storage->set_default_decision(SmPolicyDecision{});

    http_send_fn http_send = [this](method_e, const request& r) -> response {
      sent.push_back(r);
      if (canned_responses.empty()) return {http_status_code::OK, "{}", {}};
      response resp = canned_responses.front();
      canned_responses.pop_front();
      return resp;
    };
    smpc = std::make_shared<pcf_smpc>(
        storage, ev, oai::pcf::app::operator_qos_policy{},
        oai::pcf::app::notify_failure_recovery_policy{}, http_send,
        time_sensitive_networking);

    auto app_sessions = std::make_shared<app_session_storage>(
        std::make_shared<oai::utils::crud_store_memory<
            oai::pcf::app::policy_auth::app_session>>());
    auto qos_refs = std::make_shared<
        oai::utils::crud_store_memory<const oai::_3gpp::model::QosData>>();
    qos_refs->insert("OAI_QOS_GBR_TSN_1", tsn_qos_reference());
    pa_context = std::make_shared<policy_auth_context>(
        app_sessions, qos_refs, this->op_policy,
        oai::pcf::app::notify_failure_recovery_policy{},
        time_sensitive_networking);
    pa = std::make_shared<pcf_policy_authorization>(pa_context, ev);
  }

  // SM policy association of the Ethernet PDU session; `supp_feat` is what
  // the SMF advertises on N7 ("80000000": TimeSensitiveNetworking).
  std::string create_ethernet_session(
      const std::optional<std::string>& supp_feat,
      SmPolicyDecision* created = nullptr) {
    SmPolicyContextData ctx;
    ctx.setSupi(kSupi);
    ctx.setDnn(kDnn);
    ctx.setNotificationUri("http://smf.example.com/" + kSupi);
    if (supp_feat) ctx.setSuppFeat(*supp_feat);

    SmPolicyDecision decision;
    std::string id;
    std::string problem_details;
    EXPECT_EQ(
        smpc->create_sm_policy_handler(ctx, decision, id, problem_details),
        sm::status_code::CREATED);
    if (created) *created = decision;
    return id;
  }

  post_result post(const AppSessionContext& context) {
    post_result r;
    r.status = pa->post_app_sessions_handler(
        context, r.app_session_id, r.problem_details, r.invalid_params);
    return r;
  }

  // PATCH /app-sessions/{id} with `asc_req_data` as the ascReqData.
  post_result patch(
      const std::string& app_session_id, const nlohmann::json& asc_req_data) {
    AppSessionContextUpdateDataPatch body;
    nlohmann::json{{"ascReqData", asc_req_data}}.get_to(body);
    AppSessionContext out;
    post_result r;
    r.app_session_id = app_session_id;
    r.status         = pa->mod_app_session_handler(
        app_session_id, body, out, r.problem_details, r.invalid_params);
    return r;
  }

  // smPolicyDecision of the last UpdateNotify sent to the SMF.
  nlohmann::json last_notified_decision() const {
    return nlohmann::json::parse(sent.back().body).at("smPolicyDecision");
  }

  SmPolicyDecision stored_decision(const std::string& association_id) {
    SmPolicyControl control;
    std::string problem_details;
    EXPECT_EQ(
        smpc->get_sm_policy_handler(association_id, control, problem_details),
        sm::status_code::OK);
    return control.getPolicy();
  }
};

bool carries_tsn_containers(const nlohmann::json& decision) {
  return decision.contains("tsnPortManContDstt") ||
         decision.contains("tsnPortManContNwtts") ||
         decision.contains("tsnBridgeManCont");
}

}  // namespace

// --- The one-shot containers of the delta -----------------------------------

// The containers ride in the delta, so a commit that only relays containers
// is not empty, but applying the delta never stores them in the decision: the
// PCF notifies the full decision, which would otherwise resend them.
TEST(TsnContainers, DeltaCarriesThemWithoutStoringThem) {
  SmPolicyDecision base;
  SmPolicyDecision updated;
  const AppSessionContextReqData req = tsn_request().getAscReqData();
  updated.setTsnPortManContDstt(req.getTsnPortManContDstt());
  updated.setTsnPortManContNwtts(req.getTsnPortManContNwtts());
  updated.setTsnBridgeManCont(req.getTsnBridgeManCont());

  const sm_policy_delta delta = compute_sm_policy_delta(base, updated);

  EXPECT_FALSE(delta.empty());
  EXPECT_FALSE(delta.tsn_relay.empty());
  ASSERT_TRUE(delta.tsn_relay.port_man_cont_dstt.has_value());
  EXPECT_EQ(delta.tsn_relay.port_man_cont_dstt->getPortManCont(), kDsttPmic);
  ASSERT_EQ(delta.tsn_relay.port_man_cont_nwtts.size(), 1u);
  EXPECT_EQ(delta.tsn_relay.port_man_cont_nwtts.front().getPortNum(), 2);
  ASSERT_TRUE(delta.tsn_relay.bridge_man_cont.has_value());

  SmPolicyDecision stored = base;
  apply_sm_policy_delta(stored, delta);
  EXPECT_FALSE(stored.tsnPortManContDsttIsSet());
  EXPECT_FALSE(stored.tsnPortManContNwttsIsSet());
  EXPECT_FALSE(stored.tsnBridgeManContIsSet());

  SmPolicyDecision outgoing = stored;
  add_tsn_containers(outgoing, delta.tsn_relay);
  EXPECT_EQ(outgoing.getTsnPortManContDstt(), req.getTsnPortManContDstt());
  EXPECT_EQ(outgoing.getTsnPortManContNwtts(), req.getTsnPortManContNwtts());
  EXPECT_EQ(outgoing.getTsnBridgeManCont(), req.getTsnBridgeManCont());
}

// relay_tsn_containers() copies the three attributes unchanged when the SMF
// negotiated TimeSensitiveNetworking [TS 29.512 §4.2.3.23].
TEST(TsnContainers, RelayCopiesThemByteForByte) {
  const AppSessionContextReqData req = tsn_request().getAscReqData();
  SmPolicyDecision decision;
  decision.setSuppFeat("80000000");

  relay_tsn_containers(req, "app", decision);

  ASSERT_TRUE(decision.tsnPortManContDsttIsSet());
  EXPECT_EQ(decision.getTsnPortManContDstt().getPortManCont(), kDsttPmic);
  EXPECT_EQ(decision.getTsnPortManContDstt().getPortNum(), 1);
  ASSERT_EQ(decision.getTsnPortManContNwtts().size(), 1u);
  EXPECT_EQ(
      decision.getTsnPortManContNwtts().front().getPortManCont(), kNwttPmic);
  EXPECT_EQ(decision.getTsnPortManContNwtts().front().getPortNum(), 2);
  EXPECT_EQ(decision.getTsnBridgeManCont().getBridgeManCont(), kUmic);
}

TEST(TsnContainers, RelayNeedsTheSmfToNegotiateTsn) {
  const AppSessionContextReqData req = tsn_request().getAscReqData();
  SmPolicyDecision without_supp_feat;
  SmPolicyDecision other_features;
  other_features.setSuppFeat("1");

  relay_tsn_containers(req, "app", without_supp_feat);
  relay_tsn_containers(req, "app", other_features);

  EXPECT_FALSE(without_supp_feat.tsnPortManContDsttIsSet());
  EXPECT_FALSE(without_supp_feat.tsnBridgeManContIsSet());
  EXPECT_FALSE(other_features.tsnPortManContDsttIsSet());
  EXPECT_FALSE(other_features.tsnPortManContNwttsIsSet());
}

TEST(TsnContainers, FeatureTimeSensitiveNetworkingIsFeature32OnN7) {
  EXPECT_EQ(kSmPolicyFeatureTimeSensitiveNetworking, 32u);
  EXPECT_EQ(
      oai::utils::supported_features::from_feature(
          kSmPolicyFeatureTimeSensitiveNetworking),
      "80000000");
}

// --- N7 feature negotiation --------------------------------------------------

// The create response carries the negotiated features [TS 29.512 §5.6.2.4]:
// TimeSensitiveNetworking when the SMF supports it, nothing else.
TEST(TsnN7, CreateNegotiatesTimeSensitiveNetworking) {
  fixture f;
  SmPolicyDecision tsn;
  SmPolicyDecision all;
  SmPolicyDecision none;
  f.create_ethernet_session("80000000", &tsn);
  f.create_ethernet_session("ffffffff", &all);
  f.create_ethernet_session(std::nullopt, &none);

  EXPECT_EQ(tsn.getSuppFeat(), "80000000");
  EXPECT_EQ(all.getSuppFeat(), "80000000");
  EXPECT_TRUE(none.suppFeatIsSet());
  EXPECT_EQ(none.getSuppFeat(), "0");
}

// With the flag off the PCF supports no optional feature: the create response
// still carries the negotiated set, "0", whatever the SMF supports
// [TS 29.512 §5.6.2.4, TS 29.500 §6.6.2].
TEST(TsnN7, CreateNegotiatesNoFeatureWithTheFlagOff) {
  fixture f{false};
  SmPolicyDecision created;
  f.create_ethernet_session("80000000", &created);

  EXPECT_TRUE(created.suppFeatIsSet());
  EXPECT_EQ(created.getSuppFeat(), "0");
}

// --- AF request to SMF notify, end to end
// ----------------------------------------------------------

// The UpdateNotify carries the TSN PCC rule and QosData and, once, the three
// containers byte for byte.
TEST(TsnN7, UpdateNotifyCarriesThePolicyAndTheContainers) {
  fixture f;
  f.create_ethernet_session("80000000");

  const post_result r = f.post(tsn_request());

  ASSERT_EQ(r.status, pa::status_code::CREATED) << r.problem_details;
  ASSERT_EQ(f.sent.size(), 1u);
  const nlohmann::json d = f.last_notified_decision();

  EXPECT_EQ(d.at("tsnPortManContDstt").at("portManCont"), kDsttPmic);
  EXPECT_EQ(d.at("tsnPortManContDstt").at("portNum"), 1);
  ASSERT_EQ(d.at("tsnPortManContNwtts").size(), 1u);
  EXPECT_EQ(d.at("tsnPortManContNwtts").at(0).at("portManCont"), kNwttPmic);
  EXPECT_EQ(d.at("tsnPortManContNwtts").at(0).at("portNum"), 2);
  EXPECT_EQ(d.at("tsnBridgeManCont").at("bridgeManCont"), kUmic);

  const std::string rule_id  = "PA-QOS-" + r.app_session_id + "-tsn-1";
  const std::string qos_id   = "PA-QOS-" + r.app_session_id + "-tsn-qos-1";
  const nlohmann::json& rule = d.at("pccRules").at(rule_id);
  const nlohmann::json& eth =
      rule.at("flowInfos").at(0).at("ethFlowDescription");
  EXPECT_EQ(eth.at("destMacAddr"), "02-00-00-00-00-38");
  EXPECT_EQ(eth.at("ethType"), "88B5");
  EXPECT_EQ(eth.at("vlanTags"), nlohmann::json::array({"A064"}));
  EXPECT_EQ(rule.at("refQosData"), nlohmann::json::array({qos_id}));
  EXPECT_EQ(rule.at("tscaiInputDl").at("periodicity"), 1000);
  EXPECT_EQ(d.at("qosDecs").at(qos_id).at("5qi"), 82);
  EXPECT_FALSE(d.at("pccRules").contains("PA-QOS-" + r.app_session_id + "-1"))
      << "no generic IP rule for the TSN media component";
  const int precedence = rule.at("precedence");
  EXPECT_GE(precedence, 100);
  EXPECT_LE(precedence, 255);
}

// The containers are never stored in the association's decision, and the
// next notify (another TSN request, without containers) does not repeat them.
TEST(TsnN7, ContainersAreNeitherStoredNorResent) {
  fixture f;
  const std::string id = f.create_ethernet_session("80000000");
  ASSERT_EQ(f.post(tsn_request()).status, pa::status_code::CREATED);
  ASSERT_TRUE(carries_tsn_containers(f.last_notified_decision()));

  const SmPolicyDecision stored = f.stored_decision(id);
  EXPECT_FALSE(stored.tsnPortManContDsttIsSet());
  EXPECT_FALSE(stored.tsnPortManContNwttsIsSet());
  EXPECT_FALSE(stored.tsnBridgeManContIsSet());

  ASSERT_EQ(
      f.post(tsn_request_without_containers()).status,
      pa::status_code::CREATED);
  ASSERT_EQ(f.sent.size(), 2u);
  EXPECT_FALSE(carries_tsn_containers(f.last_notified_decision()));
}

// An SMF that did not negotiate TimeSensitiveNetworking gets neither the
// containers nor the TSCAI input, but still the Ethernet PCC rule
// [TS 29.512 §4.2.3.23, TS 29.500 §6.6.2].
TEST(TsnN7, NothingTsnSpecificReachesAnSmfWithoutTheFeature) {
  fixture f;
  f.create_ethernet_session(std::nullopt);

  const post_result r = f.post(tsn_request());

  ASSERT_EQ(r.status, pa::status_code::CREATED) << r.problem_details;
  const nlohmann::json d = f.last_notified_decision();
  EXPECT_FALSE(carries_tsn_containers(d));
  const nlohmann::json& rule =
      d.at("pccRules").at("PA-QOS-" + r.app_session_id + "-tsn-1");
  EXPECT_FALSE(rule.contains("tscaiInputDl"));
  EXPECT_TRUE(rule.at("flowInfos").at(0).contains("ethFlowDescription"));
}

// The containers belong to the commit that carried them. A notify the SMF did
// not apply (a temporary rejection) leaves them pending for its own retry;
// the next, unrelated notify does not carry them.
TEST(TsnN7, ContainersStayWithTheirCommit) {
  fixture f;
  f.create_ethernet_session("80000000");
  f.canned_responses.push_back({http_status_code::FORBIDDEN, "{}", {}});

  ASSERT_EQ(f.post(tsn_request()).status, pa::status_code::CREATED);
  ASSERT_TRUE(carries_tsn_containers(f.last_notified_decision()));

  ASSERT_EQ(
      f.post(tsn_request_without_containers()).status,
      pa::status_code::CREATED);
  EXPECT_FALSE(carries_tsn_containers(f.last_notified_decision()));
}

// Two requests with containers: each notify carries its own.
TEST(TsnN7, EachNotifyCarriesItsOwnContainers) {
  fixture f;
  f.create_ethernet_session("80000000");
  const std::string other_umic = "AQAAAA==";  // MANAGE ... COMMAND, no list

  ASSERT_EQ(f.post(tsn_request()).status, pa::status_code::CREATED);
  EXPECT_EQ(
      f.last_notified_decision().at("tsnBridgeManCont").at("bridgeManCont"),
      kUmic);
  ASSERT_EQ(
      f.post(tsn_request([&](nlohmann::json& req) {
         req.erase("tsnPortManContDstt");
         req.erase("tsnPortManContNwtts");
         req["tsnBridgeManCont"]["bridgeManCont"] = other_umic;
       })).status,
      pa::status_code::CREATED);
  const nlohmann::json second = f.last_notified_decision();
  EXPECT_EQ(second.at("tsnBridgeManCont").at("bridgeManCont"), other_umic);
  EXPECT_FALSE(second.contains("tsnPortManContDstt"));
}

// A request refused after binding (here by operator QoS policy) commits
// nothing, so no UpdateNotify reaches the SMF.
TEST(TsnN7, RefusedRequestNotifiesNothing) {
  oai::pcf::app::operator_qos_policy cap;
  cap.max_flow_mbr_dl_bps = 1000;  // below the 1 Mbps of OAI_QOS_GBR_TSN_1
  fixture f{true, cap};
  f.create_ethernet_session("80000000");

  const post_result r = f.post(tsn_request());

  ASSERT_NE(r.status, pa::status_code::CREATED);
  EXPECT_TRUE(f.sent.empty());
}

// --- Refusals carry invalidParams [TS 29.500 §5.2.7.2 NOTE 1] -------------

TEST(TsnN7, RefusalNamesTheAttribute) {
  fixture f;
  f.create_ethernet_session("80000000");

  const post_result r = f.post(tsn_request([](nlohmann::json& req) {
    req["tsnPortManContDstt"]["portManCont"] = "%%not-base64%%";
  }));

  EXPECT_EQ(r.status, pa::status_code::BAD_REQUEST);
  EXPECT_EQ(r.problem_details, "OPTIONAL_IE_INCORRECT");
  ASSERT_EQ(r.invalid_params.size(), 1u);
  EXPECT_EQ(
      r.invalid_params.front().getParam(),
      "/ascReqData/tsnPortManContDstt/portManCont");
  EXPECT_FALSE(r.invalid_params.front().getReason().empty());
}

// "tsnPortManContNwtts" is an array of 1..N [TS 29.514 §5.6.2.3].
TEST(TsnRequest, RefusesAnEmptyNwttList) {
  nlohmann::json body                       = tsn_app_session_body();
  body["ascReqData"]["tsnPortManContNwtts"] = nlohmann::json::array();
  AppSessionContext context;
  body.get_to(context);  // not validate()d: the check must not rely on it
  InvalidParam invalid;

  const auto r = validate_tsn_request(context.getAscReqData(), true, invalid);

  ASSERT_TRUE(r.problem_details.has_value());
  EXPECT_EQ(r.problem_details.value(), "OPTIONAL_IE_INCORRECT");
  EXPECT_EQ(invalid.getParam(), "/ascReqData/tsnPortManContNwtts");
}

// --- PATCH [TS 29.514 §4.2.3.25] ---------------------------------------------

// Containers in an Update go to the SMF once, like those of the Create.
TEST(TsnN7, PatchContainersAreRelayed) {
  fixture f;
  f.create_ethernet_session("80000000");
  const post_result created = f.post(tsn_request_without_containers());
  ASSERT_EQ(created.status, pa::status_code::CREATED);
  ASSERT_FALSE(carries_tsn_containers(f.last_notified_decision()));

  const post_result r = f.patch(
      created.app_session_id,
      {{"tsnBridgeManCont", {{"bridgeManCont", kUmic}}}});

  ASSERT_EQ(r.status, pa::status_code::OK) << r.problem_details;
  const nlohmann::json d = f.last_notified_decision();
  EXPECT_EQ(d.at("tsnBridgeManCont").at("bridgeManCont"), kUmic);
  EXPECT_FALSE(d.contains("tsnPortManContDstt"));
}

TEST(TsnN7, PatchWithAMalformedContainerIsRefused) {
  fixture f;
  f.create_ethernet_session("80000000");
  const post_result created = f.post(tsn_request());
  ASSERT_EQ(created.status, pa::status_code::CREATED);
  const auto sent_before = f.sent.size();

  const post_result r = f.patch(
      created.app_session_id,
      {{"tsnBridgeManCont", {{"bridgeManCont", "AQAzAwB8ACUA=w=="}}}});

  EXPECT_EQ(r.status, pa::status_code::BAD_REQUEST);
  EXPECT_EQ(r.problem_details, "OPTIONAL_IE_INCORRECT");
  ASSERT_EQ(r.invalid_params.size(), 1u);
  EXPECT_EQ(
      r.invalid_params.front().getParam(),
      "/ascReqData/tsnBridgeManCont/bridgeManCont");
  EXPECT_EQ(f.sent.size(), sent_before);
}

// A PATCH that removes the media component removes its TSN rule.
TEST(TsnN7, PatchRemovingTheComponentRemovesTheTsnRule) {
  fixture f;
  const std::string id      = f.create_ethernet_session("80000000");
  const post_result created = f.post(tsn_request());
  ASSERT_EQ(created.status, pa::status_code::CREATED);
  const std::string rule_id = "PA-QOS-" + created.app_session_id + "-tsn-1";
  ASSERT_EQ(f.stored_decision(id).getPccRules().count(rule_id), 1u);

  const post_result r = f.patch(
      created.app_session_id,
      {{"medComponents", {{"1", {{"medCompN", 1}, {"fStatus", "REMOVED"}}}}}});

  ASSERT_EQ(r.status, pa::status_code::OK) << r.problem_details;
  EXPECT_EQ(f.stored_decision(id).getPccRules().count(rule_id), 0u);
  EXPECT_FALSE(f.last_notified_decision()
                   .value("pccRules", nlohmann::json::object())
                   .contains(rule_id));
}

// --- The pending containers per commit ---------------------------------------

TEST(PendingTsnContainers, KeepsTheContainersOfEachVersion) {
  pending_tsn_containers pending;
  tsn_containers first;
  first.bridge_man_cont = BridgeManagementContainer{};
  first.bridge_man_cont->setBridgeManCont("AQ==");
  tsn_containers second;
  second.bridge_man_cont = BridgeManagementContainer{};
  second.bridge_man_cont->setBridgeManCont("Ag==");

  pending.add("1", 3, first);
  pending.add("1", 4, second);
  pending.add("1", 5, tsn_containers{});  // nothing to keep

  EXPECT_EQ(pending.size(), 2u);
  EXPECT_EQ(pending.find("1", 3).bridge_man_cont->getBridgeManCont(), "AQ==");
  EXPECT_EQ(pending.find("1", 4).bridge_man_cont->getBridgeManCont(), "Ag==");
  EXPECT_TRUE(pending.find("1", 5).empty());
  EXPECT_TRUE(pending.find("2", 3).empty());

  pending.remove("1", 3);
  EXPECT_TRUE(pending.find("1", 3).empty());
  EXPECT_FALSE(pending.find("1", 4).empty());
}

TEST(PendingTsnContainers, AreDroppedWithTheirAssociation) {
  pending_tsn_containers pending;
  tsn_containers containers;
  containers.bridge_man_cont = BridgeManagementContainer{};
  pending.add("1", 3, containers);
  pending.add("2", 3, containers);

  pending.remove_association("1");

  EXPECT_TRUE(pending.find("1", 3).empty());
  EXPECT_FALSE(pending.find("2", 3).empty());
}
