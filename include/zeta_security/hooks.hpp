#pragma once

// Policy hook interfaces (IF-03): egress judgement and quota
// accounting. Callbacks are injected by the consuming
// application; this library holds no whitelist, address-range,
// scheme or quota policy (DR-01) - those decisions belong to
// the injected judge/charger implementations.
//
// Every path fails closed: a missing hook, a throwing hook, a
// denial or a refused reservation never results in an allow.
// Denial records carry fixed event/code/reason strings only -
// hosts, destinations, resources and callback exception text
// are never recorded or returned. Records go to the injected
// denial sink when installed, otherwise to the runtime audit
// log; a throwing sink never changes the outcome.
//
// authorize() consults the egress judge first and touches
// quota only after an allow.
//
// Quota surface: check (assess), reserve/charge (book units;
// the checker is the documented fallback when no reserver is
// installed), release (return reserved units) and remaining.
// Rate-window dimensions (QPS-style) are application policy
// and are not modelled by this mechanism surface.

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "zeta_security/error.hpp"

namespace zeta::security {

// Target parsed from a URL by parse_egress_target (mechanism
// only): scheme restricted to http/https, host lowercased,
// port defaulted (80/443) or validated 1..65535, credential
// carriage recorded when userinfo is present.
struct EgressTarget {
  std::string host;
  std::uint16_t port = 0;
  std::string scheme;
  bool carries_credential = false;
  std::string destination;
};

Result<EgressTarget> parse_egress_target(std::string_view url);

struct EgressRequest {
  std::string host;
  std::uint16_t port = 0;
  std::vector<std::string> resolved_addresses;
  std::string scheme;
  bool carries_credential = false;
  std::string destination;
  std::string operation;
  std::uint64_t payload_bytes = 0;

  static EgressRequest from_target(const EgressTarget& target,
                                   std::vector<std::string> resolved_addresses,
                                   std::string operation = {},
                                   std::uint64_t payload_bytes = 0);
};

enum class EgressReason : int {
  kAllowed = 0,
  kEgressDenied,
  kPrivateAddress,
  kInsecureScheme,
};

// Stable spec names: ALLOWED / EGRESS_DENIED / PRIVATE_ADDRESS /
// INSECURE_SCHEME.
const char* egress_reason_name(EgressReason reason) noexcept;

struct EgressVerdict {
  bool allowed = false;
  EgressReason reason = EgressReason::kEgressDenied;
};

struct QuotaRequest {
  std::string resource;
  std::uint64_t units = 1;
};

struct QuotaAssessment {
  bool allowed = false;
  std::uint64_t remaining = 0;
};

// Fixed-field denial record handed to the injected sink.
struct HookDenialRecord {
  std::string event;
  std::string code;
  std::string reason;
};

using EgressJudge = std::function<EgressVerdict(const EgressRequest&)>;
using QuotaChecker = std::function<QuotaAssessment(const QuotaRequest&)>;
using QuotaReserver = std::function<bool(const QuotaRequest&)>;
using QuotaReleaser = std::function<void(const QuotaRequest&)>;
using QuotaRemainingProvider = std::function<std::uint64_t(const QuotaRequest&)>;
using HookDenialSink = std::function<void(const HookDenialRecord&)>;

struct PolicyHooks {
  EgressJudge egress_judge;
  QuotaChecker quota_checker;
  QuotaReserver quota_reserver;
  QuotaReleaser quota_releaser;
  QuotaRemainingProvider quota_remaining;
  HookDenialSink denial_sink;
};

class SecurityHooks {
 public:
  SecurityHooks() = default;
  explicit SecurityHooks(PolicyHooks hooks);

  [[nodiscard]] bool has_egress_hook() const noexcept {
    return static_cast<bool>(hooks_.egress_judge);
  }
  [[nodiscard]] bool has_quota_hook() const noexcept {
    return static_cast<bool>(hooks_.quota_checker) ||
           static_cast<bool>(hooks_.quota_reserver);
  }

  // kHookMissing when no judge is installed, kHookFailed when
  // the judge throws, kInvalidArgument for an empty host or a
  // zero port (the judge is not consulted). A judge denial is a
  // successful verdict with allowed=false and its reason; an
  // allow verdict is normalized to reason kAllowed.
  Result<EgressVerdict> check_egress(const EgressRequest& request) const;

  // Assessment query: kHookMissing / kHookFailed as above; a
  // not-allowed assessment is a successful result, not an error.
  Result<QuotaAssessment> check_quota(const QuotaRequest& request) const;

  // Book units: reserver when installed, otherwise the checker
  // as admission fallback. Refusal is kQuotaExceeded, a throw
  // is kHookFailed, no callback installed is kHookMissing.
  Result<void> reserve_quota(const QuotaRequest& request) const;
  Result<void> charge_quota(const QuotaRequest& request) const;

  // Return previously reserved units via the releaser.
  Result<void> release_quota(const QuotaRequest& request) const;

  // Remaining units for a resource (units field ignored).
  Result<std::uint64_t> remaining_quota(const QuotaRequest& request) const;

  // Egress first, quota second; quota is not touched unless the
  // egress verdict allows. A denial returns kDenied with the
  // verdict reason carried in Error::native_code (EgressReason).
  Result<void> authorize(const EgressRequest& egress,
                         const QuotaRequest& quota) const;

 private:
  PolicyHooks hooks_;
};

}  // namespace zeta::security
