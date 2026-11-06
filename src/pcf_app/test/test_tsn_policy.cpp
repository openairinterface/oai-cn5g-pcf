/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

// Tests for the PCC rule and QosData of a TSN AF request:
// qos_deriver::derive_tsn_policy() and its call in handle_qos_requirements().
//
// What the standards mandate, and what these tests check:
//  - The PCF maps the TSN QoS of the AF request to a PCC rule and its QosData
//    for the bound PDU session [TS 23.502 Annex F.2 step 7,
//    TS 29.514 §4.2.2.24].
//  - An Ethernet flow is carried in FlowInformation.ethFlowDescription
//    [TS 29.512 §5.6.2.14]: "ethType" is 4 hex characters, and each
//    "vlanTags" entry is 4 hex characters, PCP/DEI first, then the 12-bit VID
//    [TS 29.514 §5.6.2.17]. "A064" is PCP 5, DEI 0, VID 100.
//  - The PCC rule's "tscaiInputDl" applies only under feature
//    TimeSensitiveNetworking of Npcf_SMPolicyControl (feature 32, "80000000")
//    [TS 29.512 §5.6.2.6, §5.8; TS 29.500 §6.6.2].
//  - 5QI 82 is a standardized delay-critical GBR 5QI [TS 23.501 §5.7.4].
//
// The derivation is a placeholder (tsn_policy_from_qos_reference() in
// qos_deriver.cpp): the QosData comes from the operator QoS reference
// OAI_QOS_GBR_TSN_1 (constants if absent), and the ethFlowDescription is a
// constant. The ids, the TSCAI copy, the ledger and the feature gate are real.

#include <gtest/gtest.h>

#include <algorithm>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "AppSessionContextReqData.h"
#include "AppSessionContextUpdateData.h"
#include "EthFlowDescription.h"
#include "FlowInformation.h"
#include "MediaComponent.h"
#include "MediaComponentRm.h"
#include "PccRule.h"
#include "QosData.h"
#include "SmPolicyDecision.h"
#include "crud_store.hpp"
#include "pcf_runtime_policy.hpp"
#include "policy_auth/qos_context.hpp"
#include "policy_auth/qos_deriver.hpp"
#include "policy_auth/tsn_policy.hpp"

using namespace oai::pcf::app::policy_auth;
using namespace oai::_3gpp::model;
using oai::pcf::app::operator_qos_policy;

namespace {

using fake_qos_reference_store = oai::utils::crud_store_memory<const QosData>;

// The media component of a TSN AF request.
const char* kTsnMediaComponent = R"({
  "medCompN": 1,
  "medSubComps": {
    "1": {"fNum": 1, "ethfDescs": [{"destMacAddr": "02-00-00-00-00-38",
                                     "ethType": "88B5", "vlanTags": ["A064"]}]}
  },
  "tsnQos": {"maxTscBurstSize": 4096, "tscPackDelay": 10, "tscPrioLevel": 1},
  "tscaiInputDl": {"periodicity": 1000},
  "marBwUl": "1 Mbps",
  "marBwDl": "1 Mbps"
})";

template<typename MediaComponentT>
MediaComponentT tsn_media_component() {
  MediaComponentT media_component;
  nlohmann::json::parse(kTsnMediaComponent).get_to(media_component);
  return media_component;
}

// OAI_QOS_GBR_TSN_1 as an operator could configure it: 2 Mbps, so a value
// that reaches the decision can only have come from the reference.
std::shared_ptr<const QosData> tsn_qos_reference() {
  QosData qos_data;
  nlohmann::json::parse(R"({
    "qosId": "OAI_QOS_GBR_TSN_1", "5qi": 82,
    "maxbrUl": "2 Mbps", "maxbrDl": "2 Mbps", "gbrUl": "2 Mbps", "gbrDl": "2 Mbps",
    "arp": {"priorityLevel": 1, "preemptCap": "MAY_PREEMPT",
            "preemptVuln": "NOT_PREEMPTABLE"},
    "priorityLevel": 19})")
      .get_to(qos_data);
  return std::make_shared<const QosData>(qos_data);
}

std::set<std::string> pcc_rule_ids(const SmPolicyDecision& decision) {
  std::set<std::string> ids;
  for (const auto& [id, rule] : decision.getPccRules()) ids.insert(id);
  return ids;
}

std::set<std::string> qos_data_ids(const SmPolicyDecision& decision) {
  std::set<std::string> ids;
  for (const auto& [id, qos_data] : decision.getQosDecs()) ids.insert(id);
  return ids;
}

bool contains(const std::vector<std::string>& ids, const std::string& id) {
  return std::find(ids.begin(), ids.end(), id) != ids.end();
}

}  // namespace

// --- The seam ----------------------------------------------------------------

TEST(TsnPolicy, DerivesThePccRuleOfTheEthernetFlow) {
  fake_qos_reference_store store;
  store.insert("OAI_QOS_GBR_TSN_1", tsn_qos_reference());
  operator_qos_policy op_policy;
  const qos_deriver deriver(store, op_policy, true);

  tsn_policy derived;
  const handler_result r = deriver.derive_tsn_policy(
      tsn_media_component<MediaComponent>(), "app", derived);

  ASSERT_FALSE(r.problem_details.has_value()) << r.problem_details.value();
  const PccRule& rule = derived.pcc_rule;
  EXPECT_EQ(rule.getPccRuleId(), "PA-QOS-app-tsn-1");
  EXPECT_EQ(
      rule.getRefQosData(), std::vector<std::string>{"PA-QOS-app-tsn-qos-1"});
  // The generated getters return copies: keep the vector alive.
  const std::vector<FlowInformation> flows = rule.getFlowInfos();
  ASSERT_EQ(flows.size(), 1u);
  const FlowInformation& flow = flows.front();
  ASSERT_TRUE(flow.ethFlowDescriptionIsSet());
  EXPECT_FALSE(flow.flowDescriptionIsSet())
      << "an Ethernet flow, not an IP one";
  const EthFlowDescription eth = flow.getEthFlowDescription();
  EXPECT_EQ(eth.getDestMacAddr(), "02-00-00-00-00-38");
  EXPECT_EQ(eth.getEthType(), "88B5");
  EXPECT_EQ(eth.getVlanTags(), std::vector<std::string>{"A064"});
  ASSERT_TRUE(rule.tscaiInputDlIsSet()) << "copied from the request";
  EXPECT_EQ(rule.getTscaiInputDl().getPeriodicity(), 1000);
}

// "A064": PCP/DEI character first, then the 12-bit VID [TS 29.514 §5.6.2.17].
TEST(TsnPolicy, CarriesVlan100WithPcp5) {
  fake_qos_reference_store store;
  operator_qos_policy op_policy;
  const qos_deriver deriver(store, op_policy, true);

  tsn_policy derived;
  ASSERT_FALSE(deriver
                   .derive_tsn_policy(
                       tsn_media_component<MediaComponent>(), "app", derived)
                   .problem_details.has_value());

  const std::string tag = derived.pcc_rule.getFlowInfos()
                              .front()
                              .getEthFlowDescription()
                              .getVlanTags()
                              .front();
  ASSERT_EQ(tag.size(), 4u);
  const unsigned value = std::stoul(tag, nullptr, 16);
  EXPECT_EQ((value >> 13) & 0x7u, 5u) << "PCP";
  EXPECT_EQ((value >> 12) & 0x1u, 0u) << "DEI";
  EXPECT_EQ(value & 0xFFFu, 100u) << "VID";
}

// The QosData comes from the operator's QoS reference, so changing the policy
// file changes the wire without a rebuild.
TEST(TsnPolicy, TakesTheQosDataFromTheQosReference) {
  fake_qos_reference_store store;
  store.insert("OAI_QOS_GBR_TSN_1", tsn_qos_reference());
  operator_qos_policy op_policy;
  const qos_deriver deriver(store, op_policy, true);

  tsn_policy derived;
  ASSERT_FALSE(deriver
                   .derive_tsn_policy(
                       tsn_media_component<MediaComponent>(), "app", derived)
                   .problem_details.has_value());

  EXPECT_EQ(derived.qos_data.getQosId(), "PA-QOS-app-tsn-qos-1");
  EXPECT_EQ(derived.qos_data.getR5qi(), 82);
  EXPECT_EQ(derived.qos_data.getGbrDl(), "2 Mbps");
  EXPECT_EQ(derived.qos_data.getMaxbrUl(), "2 Mbps");
  EXPECT_EQ(derived.qos_data.getArp().getPriorityLevel(), 1);
}

TEST(TsnPolicy, FallsBackToConstantsWithoutTheQosReference) {
  fake_qos_reference_store store;
  operator_qos_policy op_policy;
  const qos_deriver deriver(store, op_policy, true);

  tsn_policy derived;
  ASSERT_FALSE(deriver
                   .derive_tsn_policy(
                       tsn_media_component<MediaComponent>(), "app", derived)
                   .problem_details.has_value());

  EXPECT_EQ(derived.qos_data.getQosId(), "PA-QOS-app-tsn-qos-1");
  EXPECT_EQ(derived.qos_data.getR5qi(), 82);
  EXPECT_EQ(derived.qos_data.getGbrUl(), "1 Mbps");
  EXPECT_EQ(derived.qos_data.getGbrDl(), "1 Mbps");
  EXPECT_EQ(derived.qos_data.getMaxbrUl(), "1 Mbps");
  EXPECT_EQ(derived.qos_data.getMaxbrDl(), "1 Mbps");
  ASSERT_TRUE(derived.qos_data.arpIsSet());
  EXPECT_GE(derived.qos_data.getArp().getPriorityLevel(), 1);
  EXPECT_LE(derived.qos_data.getArp().getPriorityLevel(), 15);
}

// The PATCH path re-derives from a MediaComponentRm.
TEST(TsnPolicy, ServesThePatchPathToo) {
  fake_qos_reference_store store;
  operator_qos_policy op_policy;
  const qos_deriver deriver(store, op_policy, true);

  tsn_policy derived;
  ASSERT_FALSE(deriver
                   .derive_tsn_policy(
                       tsn_media_component<MediaComponentRm>(), "app", derived)
                   .problem_details.has_value());

  EXPECT_EQ(derived.pcc_rule.getPccRuleId(), "PA-QOS-app-tsn-1");
  EXPECT_EQ(derived.qos_data.getQosId(), "PA-QOS-app-tsn-qos-1");
}

// --- The call in handle_qos_requirements -------------------------------------

// The TSN rule replaces the media component's own derivation: no second PCC
// rule with the IP permit-all fallback on the Ethernet PDU session
// [TS 29.512 §5.6.2.14]. It is recorded in the app-session's ledger and its
// precedence is in 0..255, outside the Reflective QoS range 70..99
// [TS 29.512 §5.6.2.6 NOTE 4].
TEST(TsnPolicy, ReplacesTheMediaComponentRule) {
  fake_qos_reference_store store;
  store.insert("OAI_QOS_GBR_TSN_1", tsn_qos_reference());
  operator_qos_policy op_policy;
  qos_deriver deriver(store, op_policy, true);
  SmPolicyDecision decision;
  decision.setSuppFeat("80000000");
  qos_context qos_ctx;

  const handler_result r = deriver.handle_qos_requirements(
      tsn_media_component<MediaComponent>(), "app", decision, qos_ctx);

  ASSERT_FALSE(r.problem_details.has_value()) << r.problem_details.value();
  EXPECT_EQ(pcc_rule_ids(decision), std::set<std::string>{"PA-QOS-app-tsn-1"});
  EXPECT_EQ(
      qos_data_ids(decision), std::set<std::string>{"PA-QOS-app-tsn-qos-1"});
  EXPECT_TRUE(contains(qos_ctx.owned_qos_ids(), "PA-QOS-app-tsn-qos-1"));
  EXPECT_TRUE(contains(qos_ctx.owned_rule_ids(), "PA-QOS-app-tsn-1"));

  const PccRule rule = decision.getPccRules().at("PA-QOS-app-tsn-1");
  EXPECT_GE(rule.getPrecedence(), 100);
  EXPECT_LE(rule.getPrecedence(), 255);
  EXPECT_TRUE(rule.tscaiInputDlIsSet());
  EXPECT_EQ(
      decision.getQosDecs().at("PA-QOS-app-tsn-qos-1").getGbrDl(), "2 Mbps");
}

// The precedence is the lowest value from 100 that no PCC rule of the PDU
// session uses.
TEST(TsnPolicy, TakesTheLowestFreePrecedenceFrom100) {
  fake_qos_reference_store store;
  operator_qos_policy op_policy;
  qos_deriver deriver(store, op_policy, true);
  SmPolicyDecision decision;
  std::map<std::string, PccRule> rules;
  for (int32_t precedence : {100, 101, 254}) {
    PccRule rule;
    rule.setPccRuleId("provisioned-" + std::to_string(precedence));
    rule.setPrecedence(precedence);
    rules["provisioned-" + std::to_string(precedence)] = rule;
  }
  decision.setPccRules(rules);
  qos_context qos_ctx;

  ASSERT_FALSE(
      deriver
          .handle_qos_requirements(
              tsn_media_component<MediaComponent>(), "app", decision, qos_ctx)
          .problem_details.has_value());

  EXPECT_EQ(decision.getPccRules().at("PA-QOS-app-tsn-1").getPrecedence(), 102);
}

// No precedence left in 100..255: the TSN QoS cannot be authorized.
TEST(TsnPolicy, IsRefusedWhenNoPrecedenceIsLeft) {
  fake_qos_reference_store store;
  operator_qos_policy op_policy;
  qos_deriver deriver(store, op_policy, true);
  SmPolicyDecision decision;
  std::map<std::string, PccRule> rules;
  for (int32_t precedence = 100; precedence <= 255; ++precedence) {
    PccRule rule;
    rule.setPccRuleId("r" + std::to_string(precedence));
    rule.setPrecedence(precedence);
    rules["r" + std::to_string(precedence)] = rule;
  }
  decision.setPccRules(rules);
  qos_context qos_ctx;

  const handler_result r = deriver.handle_qos_requirements(
      tsn_media_component<MediaComponent>(), "app", decision, qos_ctx);

  ASSERT_TRUE(r.problem_details.has_value());
  EXPECT_EQ(r.status, status_code::FORBIDDEN);
  EXPECT_EQ(r.problem_details.value(), "REQUESTED_SERVICE_NOT_AUTHORIZED");
  EXPECT_EQ(decision.getPccRules().count("PA-QOS-app-tsn-1"), 0u);
}

// A component that loses its TSN QoS loses its TSN rule and gets the generic
// one; one that gains TSN QoS loses the generic rule.
TEST(TsnPolicy, FollowsTheTsnQosOfTheComponent) {
  fake_qos_reference_store store;
  operator_qos_policy op_policy;
  qos_deriver deriver(store, op_policy, true);
  SmPolicyDecision decision;
  qos_context qos_ctx;
  nlohmann::json body = nlohmann::json::parse(kTsnMediaComponent);
  body.erase("tsnQos");
  body.erase("tscaiInputDl");
  MediaComponent without_tsn;
  body.get_to(without_tsn);

  ASSERT_FALSE(
      deriver
          .handle_qos_requirements(
              tsn_media_component<MediaComponent>(), "app", decision, qos_ctx)
          .problem_details.has_value());
  ASSERT_FALSE(
      deriver.handle_qos_requirements(without_tsn, "app", decision, qos_ctx)
          .problem_details.has_value());
  EXPECT_EQ(pcc_rule_ids(decision), std::set<std::string>{"PA-QOS-app-1"});
  EXPECT_EQ(qos_data_ids(decision), std::set<std::string>{"PA-QOS-app-qos-1"});

  ASSERT_FALSE(
      deriver
          .handle_qos_requirements(
              tsn_media_component<MediaComponent>(), "app", decision, qos_ctx)
          .problem_details.has_value());
  EXPECT_EQ(pcc_rule_ids(decision), std::set<std::string>{"PA-QOS-app-tsn-1"});
  EXPECT_EQ(
      qos_data_ids(decision), std::set<std::string>{"PA-QOS-app-tsn-qos-1"});
}

// A PATCH that removes the media component removes its TSN rule and its 5QI
// 82 GBR QosData too [TS 29.514 §4.2.3.2].
TEST(TsnPolicy, PatchRemovingTheComponentRemovesTheTsnRule) {
  fake_qos_reference_store store;
  operator_qos_policy op_policy;
  qos_deriver deriver(store, op_policy, true);
  SmPolicyDecision decision;
  qos_context qos_ctx;
  ASSERT_FALSE(
      deriver
          .handle_qos_requirements(
              tsn_media_component<MediaComponent>(), "app", decision, qos_ctx)
          .problem_details.has_value());
  ASSERT_EQ(pcc_rule_ids(decision), std::set<std::string>{"PA-QOS-app-tsn-1"});

  AppSessionContextUpdateData patch;
  nlohmann::json::parse(
      R"({"medComponents": {"1": {"medCompN": 1, "fStatus": "REMOVED"}}})")
      .get_to(patch);
  AppSessionContextReqData merged;  // the component is gone
  bool qos_flow_processed = false;

  ASSERT_FALSE(
      deriver
          .apply_media_component_patch(
              patch, merged, "app", decision, qos_ctx, qos_flow_processed)
          .problem_details.has_value());

  EXPECT_TRUE(qos_flow_processed);
  EXPECT_TRUE(decision.getPccRules().empty());
  EXPECT_TRUE(decision.getQosDecs().empty());
}

// Re-deriving the same medCompN (a PATCH, or a retry after a version
// conflict) modifies the TSN rule in place and keeps its precedence.
TEST(TsnPolicy, ReDerivingKeepsTheTsnRuleAndItsPrecedence) {
  fake_qos_reference_store store;
  operator_qos_policy op_policy;
  qos_deriver deriver(store, op_policy, true);
  SmPolicyDecision decision;
  qos_context qos_ctx;

  ASSERT_FALSE(
      deriver
          .handle_qos_requirements(
              tsn_media_component<MediaComponent>(), "app", decision, qos_ctx)
          .problem_details.has_value());
  const int32_t first =
      decision.getPccRules().at("PA-QOS-app-tsn-1").getPrecedence();
  ASSERT_FALSE(
      deriver
          .handle_qos_requirements(
              tsn_media_component<MediaComponent>(), "app", decision, qos_ctx)
          .problem_details.has_value());

  EXPECT_EQ(decision.getPccRules().size(), 1u);
  EXPECT_EQ(
      decision.getPccRules().at("PA-QOS-app-tsn-1").getPrecedence(), first);
}

// "tscaiInputDl" is a TimeSensitiveNetworking attribute of the PCC rule: an
// SMF that did not negotiate the feature on N7 does not get it
// [TS 29.512 §5.6.2.6, TS 29.500 §6.6.2]. The Ethernet filter stays.
TEST(TsnPolicy, LeavesTscaiOutWhenTheSmfDidNotNegotiateTsn) {
  fake_qos_reference_store store;
  operator_qos_policy op_policy;
  qos_deriver deriver(store, op_policy, true);
  SmPolicyDecision decision;  // no suppFeat: the SMF supports no feature
  qos_context qos_ctx;

  ASSERT_FALSE(
      deriver
          .handle_qos_requirements(
              tsn_media_component<MediaComponent>(), "app", decision, qos_ctx)
          .problem_details.has_value());

  const PccRule rule = decision.getPccRules().at("PA-QOS-app-tsn-1");
  EXPECT_FALSE(rule.tscaiInputDlIsSet());
  EXPECT_TRUE(rule.getFlowInfos().front().ethFlowDescriptionIsSet());
}

// With pcf.support_features.time_sensitive_networking off the media component
// goes through the generic derivation: no TSN rule.
TEST(TsnPolicy, IsNotDerivedWithTheFlagOff) {
  fake_qos_reference_store store;
  operator_qos_policy op_policy;
  qos_deriver deriver(store, op_policy);
  SmPolicyDecision decision;
  qos_context qos_ctx;

  ASSERT_FALSE(
      deriver
          .handle_qos_requirements(
              tsn_media_component<MediaComponent>(), "app", decision, qos_ctx)
          .problem_details.has_value());

  EXPECT_EQ(pcc_rule_ids(decision), std::set<std::string>{"PA-QOS-app-1"});
}

// A media component without TSN QoS or TSCAI input gets no TSN rule.
TEST(TsnPolicy, IsNotDerivedForAMediaComponentWithoutTsnQos) {
  fake_qos_reference_store store;
  operator_qos_policy op_policy;
  qos_deriver deriver(store, op_policy, true);
  SmPolicyDecision decision;
  qos_context qos_ctx;
  nlohmann::json body = nlohmann::json::parse(kTsnMediaComponent);
  body.erase("tsnQos");
  body.erase("tscaiInputDl");
  MediaComponent media_component;
  body.get_to(media_component);

  ASSERT_FALSE(
      deriver.handle_qos_requirements(media_component, "app", decision, qos_ctx)
          .problem_details.has_value());

  EXPECT_EQ(pcc_rule_ids(decision), std::set<std::string>{"PA-QOS-app-1"});
}
