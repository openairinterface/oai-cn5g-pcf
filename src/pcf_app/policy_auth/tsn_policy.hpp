/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_TSN_POLICY_HPP_SEEN
#define FILE_TSN_POLICY_HPP_SEEN

#include "PccRule.h"
#include "QosData.h"

namespace oai::pcf::app::policy_auth {

/**
 * QoS reference holding the QosData of a TSN AF request's Ethernet flow,
 * loaded from local_policy.qos_reference_path (the OAI_QOS_<CLASS>_<DESC>_<N>
 * keys of etc/policies/qos_references).
 */
inline constexpr const char* kTsnQosReference = "OAI_QOS_GBR_TSN_1";

/**
 * @brief The PCC rule and QosData derived from the TSN QoS of one media
 * component [TS 23.502 Annex F.2 step 7, TS 29.514 §4.2.2.24]. The PCC rule
 * refers to the QosData by its qosId.
 */
struct tsn_policy {
  oai::_3gpp::model::PccRule pcc_rule;
  oai::_3gpp::model::QosData qos_data;
};

}  // namespace oai::pcf::app::policy_auth

#endif  // FILE_TSN_POLICY_HPP_SEEN
