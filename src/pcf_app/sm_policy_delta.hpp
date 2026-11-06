/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_SM_POLICY_DELTA_HPP_SEEN
#define FILE_SM_POLICY_DELTA_HPP_SEEN

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "BridgeManagementContainer.h"
#include "PccRule.h"
#include "PortManagementContainer.h"
#include "QosCharacteristics.h"
#include "QosData.h"
#include "SmPolicyDecision.h"
#include "TrafficControlData.h"

namespace oai::pcf::app {

/**
 * @brief The UMIC and PMICs of one TSN AF request, relayed to the SMF in
 * SmPolicyDecision "tsnPortManContDstt", "tsnPortManContNwtts" and
 * "tsnBridgeManCont" [TS 29.512 §4.2.3.23]. One-shot: they go out with the
 * UpdateNotify of the commit that carries them and are never part of the
 * association's decision.
 */
struct tsn_containers {
  std::optional<oai::_3gpp::model::PortManagementContainer> port_man_cont_dstt;
  std::vector<oai::_3gpp::model::PortManagementContainer> port_man_cont_nwtts;
  std::optional<oai::_3gpp::model::BridgeManagementContainer> bridge_man_cont;

  [[nodiscard]] bool empty() const;
};

/**
 * @brief Incremental change set for an SmPolicyDecision
 * [TS 29.512 §4.2.3.2, §5.6.2.5].
 *
 * Carries only what Policy Authorization changed, so the SM Policy association
 * can apply it to the authoritative decision under a single lock -- turning the
 * previous read-modify-write (read a full copy, mutate locally, write the whole
 * object back) into an atomic apply. That removes the lost-update race on
 * concurrent PATCH: because unchanged entries are omitted, applying a delta to
 * a decision another writer has concurrently changed only touches the keys this
 * writer actually changed.
 *
 * This is a PCF-internal representation only; the notification sent to the SMF
 * remains the full SmPolicyDecision (the partner SMF diffs the full object
 * itself, so sending it a partial decision would be an interop hazard).
 *
 * `upsert_*` entries are added or replaced, keyed exactly as in
 * SmPolicyDecision; `removed_*` are keys to delete. Covers the four maps Policy
 * Authorization contributes to; sessRules (SM-owned) and qosMonDecs (Phase 4)
 * are intentionally out of scope.
 *
 * `tsn_relay` is one-shot (see tsn_containers): relayed in the UpdateNotify of
 * the commit that carries it and never applied to the decision. The PCF
 * notifies the full decision, so storing it would resend it on every later
 * notify.
 */
struct sm_policy_delta {
  std::map<std::string, oai::_3gpp::model::QosData> upsert_qos_decs;
  std::map<std::string, oai::_3gpp::model::PccRule> upsert_pcc_rules;
  std::map<std::string, oai::_3gpp::model::QosCharacteristics> upsert_qos_chars;
  std::map<std::string, oai::_3gpp::model::TrafficControlData>
      upsert_traff_cont_decs;

  std::vector<std::string> removed_qos_decs;
  std::vector<std::string> removed_pcc_rules;
  std::vector<std::string> removed_qos_chars;
  std::vector<std::string> removed_traff_cont_decs;

  tsn_containers tsn_relay;

  [[nodiscard]] bool empty() const;
};

/**
 * @brief Compute the delta that turns `base` into `updated` across qosDecs,
 * pccRules, qosChars and traffContDecs.
 *
 * A key is an upsert when it is new in `updated` or its value differs from
 * `base` (by the model's operator==); a key present in `base` but absent from
 * `updated` is a removal. Unchanged keys are omitted -- this is what makes the
 * result safe to apply to a base other than the one it was computed against
 * (see sm_policy_delta). The TSN containers set in `updated` go to
 * `tsn_relay` as they are: a stored decision never holds them.
 */
sm_policy_delta compute_sm_policy_delta(
    const oai::_3gpp::model::SmPolicyDecision& base,
    const oai::_3gpp::model::SmPolicyDecision& updated);

/**
 * @brief Apply `delta` to `decision` in place: upserts first, then removals.
 * The one-shot TSN containers are not applied (see add_tsn_containers()).
 */
void apply_sm_policy_delta(
    oai::_3gpp::model::SmPolicyDecision& decision,
    const sm_policy_delta& delta);

/**
 * @brief Set one-shot TSN containers on an outgoing decision, the copy an
 * UpdateNotify sends [TS 29.512 §4.2.3.23].
 */
void add_tsn_containers(
    oai::_3gpp::model::SmPolicyDecision& decision,
    const tsn_containers& containers);

/**
 * @brief Outcome of an optimistic (version-checked) delta apply on an
 * association.
 *
 * `committed` is true iff the association was still at the version the caller
 * read (`expected_version`) and the delta was applied. On a conflict it is
 * false and `version`/`decision` carry the association's *current* state so the
 * caller can re-derive against it without a second round-trip. When committed,
 * `version`/`decision` are the post-apply state.
 */
struct decision_apply_result {
  bool committed        = false;
  std::uint64_t version = 0;
  std::shared_ptr<const oai::_3gpp::model::SmPolicyDecision> decision;
};

}  // namespace oai::pcf::app

#endif  // FILE_SM_POLICY_DELTA_HPP_SEEN
