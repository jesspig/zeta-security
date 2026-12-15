#include <stdexcept>
#include <string>

#include "test_harness.hpp"
#include "zeta_security/hooks.hpp"

namespace {
using zeta::security::EgressRequest;
using zeta::security::ErrorCode;
using zeta::security::HookDecision;
using zeta::security::PolicyHooks;
using zeta::security::QuotaRequest;
using zeta::security::SecurityHooks;
using namespace zeta::security::test_support;
}  // namespace

int main() {
  Harness h;

  // No hooks injected at all: fail closed on both surfaces.
  {
    SecurityHooks hooks;
    CHECK(h, !hooks.has_egress_hook());
    CHECK(h, !hooks.has_quota_hook());
    auto decision = hooks.check_egress(EgressRequest{"example.test", "connect", 10});
    CHECK(h, !decision.ok());
    CHECK(h, decision.error().code == ErrorCode::kHookMissing);
    CHECK(h, std::string(decision.error().spec_code()) == "E-SEC-02");
    auto charge = hooks.charge_quota(QuotaRequest{"resource-a", 1});
    CHECK(h, !charge.ok());
    CHECK(h, charge.error().code == ErrorCode::kHookMissing);
    auto auth = hooks.authorize(EgressRequest{"example.test", "connect", 10},
                                  QuotaRequest{"resource-a", 1});
    CHECK(h, !auth.ok());
    CHECK(h, auth.error().code == ErrorCode::kHookMissing);
  }

  // Egress judge allows: decision propagates as Allow.
  {
    PolicyHooks policy;
    int judge_calls = 0;
    policy.egress_judge = [&](const EgressRequest& req) {
      ++judge_calls;
      CHECK(h, req.destination == "allowed.test");
      return HookDecision::kAllow;
    };
    SecurityHooks hooks(policy);
    auto decision = hooks.check_egress(EgressRequest{"allowed.test", "connect", 5});
    CHECK(h, decision.ok());
    CHECK(h, decision.value() == HookDecision::kAllow);
    CHECK(h, judge_calls == 1);
  }

  // Egress judge denies: decision is Deny, authorize converts to error
  // and must not charge quota.
  {
    PolicyHooks policy;
    int quota_calls = 0;
    policy.egress_judge = [](const EgressRequest&) { return HookDecision::kDeny; };
    policy.quota_charger = [&](const QuotaRequest&) { ++quota_calls; return true; };
    SecurityHooks hooks(policy);
    auto decision = hooks.check_egress(EgressRequest{"denied.test", "connect", 5});
    CHECK(h, decision.ok());
    CHECK(h, decision.value() == HookDecision::kDeny);
    auto auth = hooks.authorize(EgressRequest{"denied.test", "connect", 5},
                                  QuotaRequest{"resource-a", 1});
    CHECK(h, !auth.ok());
    CHECK(h, auth.error().code == ErrorCode::kDenied);
    CHECK(h, quota_calls == 0);
  }

  // Judge throws: fail closed, exception text never surfaces.
  {
    const std::string canary = "CANARY-JUDGE-THROW-9f27d";
    PolicyHooks policy;
    policy.egress_judge = [&](const EgressRequest&) -> HookDecision {
      throw std::runtime_error(canary);
    };
    SecurityHooks hooks(policy);
    auto decision = hooks.check_egress(EgressRequest{"x.test", "connect", 1});
    CHECK(h, !decision.ok());
    CHECK(h, decision.error().code == ErrorCode::kHookFailed);
    CHECK(h, !contains(decision.error().message(), canary));
  }

  // Empty destination: invalid argument, judge not consulted.
  {
    PolicyHooks policy;
    int judge_calls = 0;
    policy.egress_judge = [&](const EgressRequest&) { ++judge_calls; return HookDecision::kAllow; };
    SecurityHooks hooks(policy);
    auto decision = hooks.check_egress(EgressRequest{"", "connect", 1});
    CHECK(h, !decision.ok());
    CHECK(h, decision.error().code == ErrorCode::kInvalidArgument);
    CHECK(h, judge_calls == 0);
  }

  // Quota charger accepts: charge succeeds with request intact.
  {
    PolicyHooks policy;
    policy.quota_charger = [&](const QuotaRequest& req) {
      CHECK(h, req.resource == "tokens");
      CHECK(h, req.units == 7);
      return true;
    };
    SecurityHooks hooks(policy);
    auto charge = hooks.charge_quota(QuotaRequest{"tokens", 7});
    CHECK(h, charge.ok());
  }

  // Quota charger refuses (returns false): structured quota error.
  {
    PolicyHooks policy;
    policy.quota_charger = [](const QuotaRequest&) { return false; };
    SecurityHooks hooks(policy);
    auto charge = hooks.charge_quota(QuotaRequest{"tokens", 7});
    CHECK(h, !charge.ok());
    CHECK(h, charge.error().code == ErrorCode::kQuotaExceeded);
  }

  // Charger throws: fail closed with HookFailed, message stays clean.
  {
    const std::string canary = "CANARY-CHARGER-THROW-9f27d";
    PolicyHooks policy;
    policy.quota_charger = [&](const QuotaRequest&) -> bool {
      throw std::runtime_error(canary);
    };
    SecurityHooks hooks(policy);
    auto charge = hooks.charge_quota(QuotaRequest{"tokens", 1});
    CHECK(h, !charge.ok());
    CHECK(h, charge.error().code == ErrorCode::kHookFailed);
    CHECK(h, !contains(charge.error().message(), canary));
  }

  // Invalid quota requests never reach the charger.
  {
    PolicyHooks policy;
    int calls = 0;
    policy.quota_charger = [&](const QuotaRequest&) { ++calls; return true; };
    SecurityHooks hooks(policy);
    CHECK(h, hooks.charge_quota(QuotaRequest{"", 1}).error().code ==
          ErrorCode::kInvalidArgument);
    CHECK(h, hooks.charge_quota(QuotaRequest{"tokens", 0}).error().code ==
          ErrorCode::kInvalidArgument);
    CHECK(h, calls == 0);
  }

  // authorize happy path: egress allowed, then quota charged once.
  {
    PolicyHooks policy;
    int egress_calls = 0;
    int quota_calls = 0;
    policy.egress_judge = [&](const EgressRequest&) { ++egress_calls; return HookDecision::kAllow; };
    policy.quota_charger = [&](const QuotaRequest&) { ++quota_calls; return true; };
    SecurityHooks hooks(policy);
    auto auth = hooks.authorize(EgressRequest{"ok.test", "connect", 3},
                                  QuotaRequest{"tokens", 2});
    CHECK(h, auth.ok());
    CHECK(h, egress_calls == 1);
    CHECK(h, quota_calls == 1);
  }

  // authorize with egress allowed but quota refused: quota error.
  {
    PolicyHooks policy;
    policy.egress_judge = [](const EgressRequest&) { return HookDecision::kAllow; };
    policy.quota_charger = [](const QuotaRequest&) { return false; };
    SecurityHooks hooks(policy);
    auto auth = hooks.authorize(EgressRequest{"ok.test", "connect", 3},
                                  QuotaRequest{"tokens", 2});
    CHECK(h, !auth.ok());
    CHECK(h, auth.error().code == ErrorCode::kQuotaExceeded);
  }

  // authorize: egress allows but no quota hook -> hook missing.
  {
    PolicyHooks policy;
    policy.egress_judge = [](const EgressRequest&) { return HookDecision::kAllow; };
    SecurityHooks hooks(policy);
    auto auth = hooks.authorize(EgressRequest{"ok.test", "connect", 1},
                                  QuotaRequest{"tokens", 1});
    CHECK(h, !auth.ok());
    CHECK(h, auth.error().code == ErrorCode::kHookMissing);
  }

  // authorize: invalid egress request never reaches quota.
  {
    PolicyHooks policy;
    int quota_calls = 0;
    int judge_calls = 0;
    policy.egress_judge = [&](const EgressRequest&) { ++judge_calls; return HookDecision::kAllow; };
    policy.quota_charger = [&](const QuotaRequest&) { ++quota_calls; return true; };
    SecurityHooks hooks(policy);
    auto auth = hooks.authorize(EgressRequest{"", "connect", 1},
                                  QuotaRequest{"tokens", 1});
    CHECK(h, !auth.ok());
    CHECK(h, auth.error().code == ErrorCode::kInvalidArgument);
    CHECK(h, judge_calls == 0);
    CHECK(h, quota_calls == 0);
  }

  return h.finish("hooks");
}
