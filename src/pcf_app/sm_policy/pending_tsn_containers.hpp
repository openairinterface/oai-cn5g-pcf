/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_PENDING_TSN_CONTAINERS_HPP_SEEN
#define FILE_PENDING_TSN_CONTAINERS_HPP_SEEN

#include <cstdint>
#include <map>
#include <string>
#include <utility>

#include "guarded.hpp"
#include "sm_policy_delta.hpp"

namespace oai::pcf::app::sm_policy {

/**
 * @brief The one-shot TSN containers of each commit, until the SMF answered
 * the notify of that commit for good [TS 29.512 §4.2.3.23].
 *
 * Keyed by (association id, committed version), like the retry-drain queue:
 * every notify, inline or retried, attaches only the containers of its own
 * version, so concurrent commits neither lose nor duplicate each other's
 * containers and a later, unrelated notify never carries them. The caller
 * removes an entry once its notify is applied or permanently rejected, or once
 * the retry-drain queue gives it up (exhausted, expired, or dropped at
 * capacity), and all of an association's entries when it is deleted.
 */
class pending_tsn_containers {
 public:
  void add(
      const std::string& association_id, std::uint64_t version,
      const oai::pcf::app::tsn_containers& containers);

  /** The containers of that commit; empty when there are none. */
  [[nodiscard]] oai::pcf::app::tsn_containers find(
      const std::string& association_id, std::uint64_t version) const;

  void remove(const std::string& association_id, std::uint64_t version);

  void remove_association(const std::string& association_id);

  [[nodiscard]] std::size_t size() const;

 private:
  using key_t = std::pair<std::string, std::uint64_t>;

  oai::utils::guarded<std::map<key_t, oai::pcf::app::tsn_containers>> m_pending;
};

}  // namespace oai::pcf::app::sm_policy

#endif  // FILE_PENDING_TSN_CONTAINERS_HPP_SEEN
