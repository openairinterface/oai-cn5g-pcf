/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_QOS_DERIVER_HPP_SEEN
#define FILE_QOS_DERIVER_HPP_SEEN

#include <cstdint>
#include <string>
#include <vector>

#include "AppSessionContextReqData.h"
#include "AppSessionContextUpdateData.h"
#include "FlowStatus.h"
#include "FlowStatus_anyOf.h"
#include "QosData.h"
#include "SmPolicyDecision.h"
#include "pcf_policy_authorization_status_code.hpp"
#include "pcf_runtime_policy.hpp"
#include "qos_context.hpp"
#include "qos_reference_store.hpp"
#include "tsn_policy.hpp"

namespace oai::pcf::app::policy_auth {

// Default ARP priority level for PA-derived flows. TS 29.513 Table 7.3.3-2
// leaves ARP "as defined by application specific algorithm" (from resPrio) /
// "as configured by operator" (from qosReference); resPrio is currently
// unreadable (empty model), so a fixed operator default is used. ARP
// priorityLevel range is 1-15 (TS 29.571); 1-8 denote prioritized services
// (TS 29.513 Table 7.3.3-2 NOTE 1).
constexpr int32_t DEFAULT_ARP_PRIORITY_LEVEL = 8;

// True when the SDF (MediaSubComponent) is flagged REMOVED. TS 29.513
// Table 7.3.3-1: for a removed flow the authorized data rate is 0, i.e. the
// flow contributes nothing to the aggregate and installs no filter.
template<typename MediaSubComponentT>
bool sub_component_removed(const MediaSubComponentT& sub) {
  return sub.fStatusIsSet() &&
         sub.getFStatus().getEnumValue() ==
             oai::_3gpp::model::FlowStatus_anyOf::eFlowStatus_anyOf::REMOVED;
}

/**
 * @brief Holds the two never-varying dependencies the QoS-derivation
 * functions in app_session.cpp used to thread through every call --
 * `qos_ref_store` (operator-preconfigured QoS reference sets) and
 * `op_policy` (operator QoS authorization limits), both constant per
 * pcf_policy_authorization instance and re-supplied on every per-attempt
 * `derive` re-run. Constructor-injected here instead.
 */
class qos_deriver {
 public:
  // `time_sensitive_networking` (pcf.support_features) adds the PCC rule and
  // QosData of derive_tsn_policy() for a media component with TSN QoS; off,
  // media components are derived as without TSN.
  qos_deriver(
      const qos_reference_store& qos_ref_store,
      const operator_qos_policy& op_policy,
      bool time_sensitive_networking = false);

  // Extract and process the QoS requirements of one MediaComponent,
  // orchestrating create_qos_data_from_media_component, QoS characteristics
  // and monitoring in sequence [TS 29.514 §4.2.2.2, TS 29.513 §7.3.3].
  // Templated on the media-component type so the SAME §7.3.3 mapping serves
  // both create (MediaComponent) and update (MediaComponentRm). Explicitly
  // instantiated for both in qos_deriver.cpp. With time_sensitive_networking a
  // component with TSN QoS gets the TSN PCC rule instead of the generic one,
  // and a component without it loses its TSN rule.
  template<typename MediaComponentT>
  [[nodiscard]] handler_result handle_qos_requirements(
      const MediaComponentT& media_component, const std::string& app_session_id,
      oai::_3gpp::model::SmPolicyDecision& decision, qos_context& qos_ctx);

  // Derive the PCC rule (Ethernet flow, TSCAI input) and its QosData for the
  // TSN QoS of one media component of a TSN AF request [TS 23.502 Annex F.2
  // step 7, TS 29.514 §4.2.2.24]. Ids are PA-QOS-{app_session_id}-tsn-{n}
  // and PA-QOS-{app_session_id}-tsn-qos-{n}, n the medCompN. The precedence
  // is left to the caller. Explicitly instantiated for MediaComponent and
  // MediaComponentRm in qos_deriver.cpp.
  template<typename MediaComponentT>
  [[nodiscard]] handler_result derive_tsn_policy(
      const MediaComponentT& media_component, const std::string& app_session_id,
      tsn_policy& out_tsn_policy) const;

  // Create the QosData + PccRule (with SDF filters) for one media component
  // [TS 29.512 §5.6.2.8, §4.1.4.2.1, TS 29.513 §7.3.3]. Returns the derived
  // QosData in `out_qos_data` so the caller can decide whether QoS
  // characteristics are required (non-standardized 5QI). Public
  // so the derivation logic stays directly unit-testable in isolation from
  // create_qos_characteristics/setup_qos_monitoring's side effects, matching
  // test_qos_processing.cpp's existing granular coverage.
  template<typename MediaComponentT>
  [[nodiscard]] handler_result create_qos_data_from_media_component(
      const MediaComponentT& media_component, const std::string& app_session_id,
      oai::_3gpp::model::SmPolicyDecision& decision, qos_context& qos_ctx,
      oai::_3gpp::model::QosData& out_qos_data);

  // Apply a PATCH's media-component changes to `decision` [TS 29.514
  // §4.2.3.2]. Each component the PATCH touches is re-derived from `merged`
  // (the stored context with the RFC 7396 patch already applied, see
  // merge_patch_context), never from the patch fragment, which carries only
  // what changed. A component flagged REMOVED, or left with no sub-components
  // because the PATCH removed the last one, has its QosData and PccRule
  // removed. Sets `qos_flow_processed` if any flow was added, modified or
  // removed. Returns BAD_REQUEST / INVALID_SERVICE_INFORMATION if the PATCH
  // carries marBw*/mirBw* for a component that uses a qosReference.
  [[nodiscard]] handler_result apply_media_component_patch(
      const oai::_3gpp::model::AppSessionContextUpdateData& patch,
      const oai::_3gpp::model::AppSessionContextReqData& merged,
      const std::string& app_session_id,
      oai::_3gpp::model::SmPolicyDecision& decision, qos_context& qos_ctx,
      bool& qos_flow_processed);

  // Validate the QoS this app-session authorized against operator policy and
  // the subscribed envelope [TS 29.514 §4.1.3.1, TS 23.503 §6.1.3.2.3]. See
  // app_session.hpp's prior free-function declaration for the full contract
  // (allowed 5QI, ARP priority range, per-flow MBR ceiling, GBR<=MBR
  // structural sanity, cumulative Session-AMBR check).
  [[nodiscard]] handler_result validate_qos_authorization(
      const oai::_3gpp::model::SmPolicyDecision& decision,
      const std::vector<std::string>& owned_qos_ids);

 private:
  // Add the PCC rule and QosData of derive_tsn_policy() to `decision` and
  // the app-session's ledger: precedence in 0..255 outside 70..99
  // [TS 29.512 §5.6.2.6 NOTE 4], TSCAI input only if the SMF negotiated
  // TimeSensitiveNetworking. FORBIDDEN when no precedence is left.
  template<typename MediaComponentT>
  [[nodiscard]] handler_result add_tsn_policy(
      const MediaComponentT& media_component, const std::string& app_session_id,
      oai::_3gpp::model::SmPolicyDecision& decision,
      qos_context& qos_ctx) const;

  const qos_reference_store& m_qos_ref_store;
  const operator_qos_policy& m_op_policy;
  const bool m_time_sensitive_networking;
};

}  // namespace oai::pcf::app::policy_auth

#endif  // FILE_QOS_DERIVER_HPP_SEEN
