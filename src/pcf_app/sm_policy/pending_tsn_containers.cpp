/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "pending_tsn_containers.hpp"

namespace oai::pcf::app::sm_policy {

void pending_tsn_containers::add(
    const std::string& association_id, std::uint64_t version,
    const oai::pcf::app::tsn_containers& containers) {
  if (containers.empty()) return;
  auto pending                          = m_pending.write();
  (*pending)[{association_id, version}] = containers;
}

oai::pcf::app::tsn_containers pending_tsn_containers::find(
    const std::string& association_id, std::uint64_t version) const {
  auto pending  = m_pending.read();
  const auto it = pending->find({association_id, version});
  return it == pending->end() ? oai::pcf::app::tsn_containers{} : it->second;
}

void pending_tsn_containers::remove(
    const std::string& association_id, std::uint64_t version) {
  auto pending = m_pending.write();
  pending->erase({association_id, version});
}

void pending_tsn_containers::remove_association(
    const std::string& association_id) {
  auto pending = m_pending.write();
  for (auto it = pending->begin(); it != pending->end();) {
    it = it->first.first == association_id ? pending->erase(it) : ++it;
  }
}

std::size_t pending_tsn_containers::size() const {
  return m_pending.read()->size();
}

}  // namespace oai::pcf::app::sm_policy
