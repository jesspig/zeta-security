#pragma once

// Policy hook interfaces (IF-03): egress judgement and quota
// charging. The callbacks are injected by the consuming
// application; this library holds no whitelist, quota value or
// other product policy (DR-01).
//
// Every path fails closed: a missing hook, a throwing hook, a
// denial or a refused charge never results in an allow. Denials
// are recorded through the runtime audit log with fixed messages
// and error codes only - destinations, resources and callback
// exception text are never logged or returned.
//
// authorize() consults the egress judge first and touches the
// quota charger only after an allow.

#include <cstdint>
#include <functional>
#include <string>

#include "zeta_security/error.hpp"

namespace zeta::security {

struct EgressRequest {
  std::string destination;
  std::string operation;
  std::uint64_t payload_bytes = 0;
};

struct QuotaRequest {
  std::string resource;
  std::uint64_t units = 1;
};

enum class HookDecision : int { kAllow = 0, kDeny };

using EgressJudge = std::function<HookDecision(const EgressRequest&)>;
using QuotaCharger = std::function<bool(const QuotaRequest&)>;

struct PolicyHooks {
  EgressJudge egress_judge;
  QuotaCharger quota_charger;
};

class SecurityHooks {
 public:
  SecurityHooks() = default;
  explicit SecurityHooks(PolicyHooks hooks);

  [[nodiscard]] bool has_egress_hook() const noexcept {
    return static_cast<bool>(hooks_.egress_judge);
  }
  [[nodiscard]] bool has_quota_hook() const noexcept {
    return static_cast<bool>(hooks_.quota_charger);
  }

  // kHookMissing when no judge is installed, kHookFailed when
  // the judge throws, kInvalidArgument for an empty destination
  // (the judge is not consulted). A judge denial is a successful
  // kDeny decision here; authorize() turns it into kDenied.
  Result<HookDecision> check_egress(const EgressRequest& request) const;

  // kHookMissing / kHookFailed symmetrically; a charger returning
  // false is kQuotaExceeded. Empty resource or zero units is
  // kInvalidArgument and never reaches the charger.
  Result<void> charge_quota(const QuotaRequest& request) const;

  // Egress first, quota second; quota is not charged unless the
  // egress decision is allow.
  Result<void> authorize(const EgressRequest& egress,
                         const QuotaRequest& quota) const;

 private:
  PolicyHooks hooks_;
};

}  // namespace zeta::security
