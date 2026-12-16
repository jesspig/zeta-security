#pragma once

// Persistent outbox primitive: durable per-record files in a
// directory (written with the atomic-file primitive),
// in-order pending dispatch with acknowledge-on-success,
// withhold (exclude without deleting) and compensate
// (remove a record undelivered). Delivery policy, retry
// timing and payload semantics belong to the application.
//
// Durable vocabulary: a commit whose outcome cannot be known
// (failure after the commit point) is reported as the
// unknown_outcome state rather than success or failure, so
// callers reconcile instead of blindly retrying.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "zeta_security/error.hpp"

namespace zeta::security {

inline constexpr std::string_view kDurableReadyState = "ready";
inline constexpr std::string_view kDurableUnknownOutcomeState =
    "unknown-outcome";

enum class CommitOutcome : int { kCommitted = 0, kNotCommitted, kUnknown };

const char* commit_outcome_name(CommitOutcome outcome) noexcept;

// Fixed description for the unknown outcome; contains no
// operation payload.
std::string describe_unknown_outcome(CommitOutcome outcome);

struct OutboxRecord {
  std::string id;
  std::string payload;
  std::uint64_t sequence = 0;
  bool withheld = false;
};

using OutboxHandler = std::function<bool(const OutboxRecord&)>;

class PersistentOutbox {
 public:
  // Create the directory when missing and validate any
  // existing records; a malformed record file is kCorrupt.
  static Result<PersistentOutbox> open(const std::filesystem::path& directory);

  // Durable append; sequences are monotonic while records
  // exist. Payloads are opaque bytes held in a std::string.
  Result<OutboxRecord> append(std::string_view payload);

  Result<std::vector<OutboxRecord>> pending() const;
  Result<std::vector<OutboxRecord>> withheld() const;

  // Move a pending record out of dispatch reach (kept on disk).
  // Only pending records can be withheld.
  Result<void> withhold(const std::string& id);

  // Remove a pending or withheld record without delivery.
  Result<void> compensate(const std::string& id);

  // Deliver pending records in sequence order. Handler true
  // acknowledges (record removed); false stops dispatch and
  // preserves the remainder (success with the delivered
  // count); a throwing handler is kHookFailed.
  Result<std::size_t> dispatch(const OutboxHandler& handler);

  [[nodiscard]] const std::filesystem::path& directory() const noexcept {
    return directory_;
  }

 private:
  explicit PersistentOutbox(std::filesystem::path directory);
  std::filesystem::path directory_;
};

}  // namespace zeta::security
