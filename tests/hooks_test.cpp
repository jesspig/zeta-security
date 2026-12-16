#include <stdexcept>
#include <string>
#include <vector>

#include "test_harness.hpp"
#include "zeta_security/hooks.hpp"

namespace {
using zeta::security::EgressReason;
using zeta::security::EgressRequest;
using zeta::security::EgressVerdict;
using zeta::security::ErrorCode;
using zeta::security::HookDenialRecord;
using zeta::security::PolicyHooks;
using zeta::security::QuotaAssessment;
using zeta::security::QuotaRequest;
using zeta::security::SecurityHooks;
using namespace zeta::security::test_support;

EgressRequest make_request() {
  EgressRequest request;
  request.host = "allowed.test";
  request.port = 443;
  request.resolved_addresses = {"93.184.216.34"};
  request.scheme = "https";
  request.destination = "https://allowed.test/";
  request.operation = "connect";
  request.payload_bytes = 5;
  return request;
}

std::string joined_records(const std::vector<HookDenialRecord>& records) {
  std::string out;
  for (const HookDenialRecord& r : records) {
    out += r.event + "|" + r.code + "|" + r.reason + ";";
  }
  return out;
}
}  // namespace

int main() {
  Harness h;

  // parse_egress_target: scheme/host/port/userinfo mechanism (S-05).
  {
    auto http = zeta::security::parse_egress_target("http://Example.TEST/path");
    CHECK(h, http.ok());
    CHECK(h, http.value().scheme == "http");
    CHECK(h, http.value().host == "example.test");
    CHECK(h, http.value().port == 80);
    CHECK(h, !http.value().carries_credential);
    auto https = zeta::security::parse_egress_target(
        "https://user:pw@api.example.test:8443/v1");
    CHECK(h, https.ok());
    CHECK(h, https.value().host == "api.example.test");
    CHECK(h, https.value().port == 8443);
    CHECK(h, https.value().carries_credential);
    CHECK(h, https.value().destination == "https://user:pw@api.example.test:8443/v1");
    auto v6 = zeta::security::parse_egress_target("https://[::1]:9443/");
    CHECK(h, v6.ok() && v6.value().host == "::1" && v6.value().port == 9443);
    CHECK(h, !zeta::security::parse_egress_target("ftp://example.test/").ok());
    CHECK(h, !zeta::security::parse_egress_target("https:///no-host").ok());
    CHECK(h, !zeta::security::parse_egress_target("example.test/no-scheme").ok());
    CHECK(h, !zeta::security::parse_egress_target("https://example.test:0/").ok());
    CHECK(h, !zeta::security::parse_egress_target("https://example.test:65536/").ok());
    CHECK(h, !zeta::security::parse_egress_target("https://example.test:abc/").ok());
    CHECK(h, !zeta::security::parse_egress_target("").ok());
    // from_target carries every structured field into the request.
    auto built = EgressRequest::from_target(https.value(), {"10.0.0.1"},
                                           "connect", 9);
    CHECK(h, built.host == "api.example.test" && built.port == 8443);
    CHECK(h, built.scheme == "https" && built.carries_credential);
    CHECK(h, built.resolved_addresses.size() == 1 &&
          built.resolved_addresses[0] == "10.0.0.1");
    CHECK(h, built.operation == "connect" && built.payload_bytes == 9);
  }

  // Reason code names are the stable spec strings.
  CHECK(h, std::string(zeta::security::egress_reason_name(
             EgressReason::kEgressDenied)) == "EGRESS_DENIED");
  CHECK(h, std::string(zeta::security::egress_reason_name(
             EgressReason::kPrivateAddress)) == "PRIVATE_ADDRESS");
  CHECK(h, std::string(zeta::security::egress_reason_name(
             EgressReason::kInsecureScheme)) == "INSECURE_SCHEME");

  // No hooks injected: fail closed on every surface.
  {
    SecurityHooks hooks;
    CHECK(h, !hooks.has_egress_hook());
    CHECK(h, !hooks.has_quota_hook());
    auto decision = hooks.check_egress(make_request());
    CHECK(h, !decision.ok());
    CHECK(h, decision.error().code == ErrorCode::kHookMissing);
    CHECK(h, std::string(decision.error().spec_code()) == "E-SEC-02");
    CHECK(h, !hooks.check_quota(QuotaRequest{"r", 1}).ok());
    CHECK(h, !hooks.charge_quota(QuotaRequest{"r", 1}).ok());
    CHECK(h, !hooks.reserve_quota(QuotaRequest{"r", 1}).ok());
    CHECK(h, !hooks.release_quota(QuotaRequest{"r", 1}).ok());
    CHECK(h, !hooks.remaining_quota(QuotaRequest{"r", 0}).ok());
    auto auth = hooks.authorize(make_request(), QuotaRequest{"r", 1});
    CHECK(h, !auth.ok() && auth.error().code == ErrorCode::kHookMissing);
  }

  // Judge allows: fields reach the judge intact; contradictory
  // reason on an allow is normalized to kAllowed.
  {
    PolicyHooks policy;
    int calls = 0;
    policy.egress_judge = [&](const EgressRequest& req) {
      ++calls;
      CHECK(h, req.host == "allowed.test" && req.port == 443);
      CHECK(h, req.scheme == "https" && !req.carries_credential);
      CHECK(h, req.resolved_addresses.size() == 1);
      return EgressVerdict{true, EgressReason::kPrivateAddress};
    };
    SecurityHooks hooks(policy);
    auto decision = hooks.check_egress(make_request());
    CHECK(h, decision.ok() && decision.value().allowed);
    CHECK(h, decision.value().reason == EgressReason::kAllowed);
    CHECK(h, calls == 1);
  }

  // Judge denies with each reason: verdict propagates; authorize
  // converts to kDenied carrying the reason, quota untouched, and
  // the injected sink records the fixed event/code/reason.
  for (EgressReason reason :
       {EgressReason::kEgressDenied, EgressReason::kPrivateAddress,
        EgressReason::kInsecureScheme}) {
    PolicyHooks policy;
    std::vector<HookDenialRecord> records;
    int quota_calls = 0;
    policy.egress_judge =
        [reason](const EgressRequest&) { return EgressVerdict{false, reason}; };
    policy.quota_reserver = [&](const QuotaRequest&) { ++quota_calls; return true; };
    policy.denial_sink = [&](const HookDenialRecord& r) { records.push_back(r); };
    SecurityHooks hooks(policy);
    auto decision = hooks.check_egress(make_request());
    CHECK(h, decision.ok() && !decision.value().allowed);
    CHECK(h, decision.value().reason == reason);
    auto auth = hooks.authorize(make_request(), QuotaRequest{"r", 1});
    CHECK(h, !auth.ok() && auth.error().code == ErrorCode::kDenied);
    CHECK(h, auth.error().native_code == static_cast<int>(reason));
    CHECK(h, quota_calls == 0);
    CHECK(h, records.size() == 2);
    if (records.size() == 2) {
      CHECK(h, records[0].event == "egress_denied");
      CHECK(h, records[0].code == "denied");
      CHECK(h, records[0].reason ==
            zeta::security::egress_reason_name(reason));
    }
  }

  // Judge throws: fail closed, exception text never surfaces,
  // sink still receives the fixed failure record.
  {
    const std::string canary = "CANARY-JUDGE-THROW-9f27d";
    PolicyHooks policy;
    std::vector<HookDenialRecord> records;
    policy.egress_judge = [&](const EgressRequest&) -> EgressVerdict {
      throw std::runtime_error(canary);
    };
    policy.denial_sink = [&](const HookDenialRecord& r) { records.push_back(r); };
    SecurityHooks hooks(policy);
    auto decision = hooks.check_egress(make_request());
    CHECK(h, !decision.ok());
    CHECK(h, decision.error().code == ErrorCode::kHookFailed);
    CHECK(h, !contains(decision.error().message(), canary));
    CHECK(h, records.size() == 1 && records[0].event == "egress_hook_failed");
    CHECK(h, !contains(joined_records(records), canary));
  }

  // Structurally invalid egress requests never reach the judge.
  {
    PolicyHooks policy;
    int calls = 0;
    policy.egress_judge = [&](const EgressRequest&) {
      ++calls;
      return EgressVerdict{true, EgressReason::kAllowed};
    };
    SecurityHooks hooks(policy);
    EgressRequest no_host = make_request();
    no_host.host = "";
    EgressRequest no_port = make_request();
    no_port.port = 0;
    CHECK(h, hooks.check_egress(no_host).error().code ==
          ErrorCode::kInvalidArgument);
    CHECK(h, hooks.check_egress(no_port).error().code ==
          ErrorCode::kInvalidArgument);
    CHECK(h, calls == 0);
  }

  // Quota check: assessment propagates; denial is data, not error.
  {
    PolicyHooks policy;
    policy.quota_checker = [](const QuotaRequest&) {
      return QuotaAssessment{true, 42};
    };
    SecurityHooks hooks(policy);
    auto checked = hooks.check_quota(QuotaRequest{"tokens", 7});
    CHECK(h, checked.ok() && checked.value().allowed);
    CHECK(h, checked.value().remaining == 42);
    PolicyHooks denying;
    denying.quota_checker = [](const QuotaRequest&) {
      return QuotaAssessment{false, 0};
    };
    SecurityHooks denying_hooks(denying);
    auto denied_check = denying_hooks.check_quota(QuotaRequest{"tokens", 7});
    CHECK(h, denied_check.ok() && !denied_check.value().allowed);
  }

  // Quota reserve: reserver result governs; checker is the
  // documented fallback for charge/reserve when no reserver exists.
  {
    PolicyHooks policy;
    policy.quota_reserver = [](const QuotaRequest&) { return true; };
    SecurityHooks hooks(policy);
    CHECK(h, hooks.has_quota_hook());
    CHECK(h, hooks.reserve_quota(QuotaRequest{"tokens", 3}).ok());
    CHECK(h, hooks.charge_quota(QuotaRequest{"tokens", 3}).ok());
    PolicyHooks refusing;
    refusing.quota_reserver = [](const QuotaRequest&) { return false; };
    SecurityHooks refusing_hooks(refusing);
    auto refused = refusing_hooks.reserve_quota(QuotaRequest{"tokens", 3});
    CHECK(h, !refused.ok() && refused.error().code == ErrorCode::kQuotaExceeded);
    PolicyHooks fallback;
    fallback.quota_checker = [](const QuotaRequest&) {
      return QuotaAssessment{true, 5};
    };
    SecurityHooks fallback_hooks(fallback);
    CHECK(h, fallback_hooks.charge_quota(QuotaRequest{"tokens", 1}).ok());
    PolicyHooks fallback_deny;
    fallback_deny.quota_checker = [](const QuotaRequest&) {
      return QuotaAssessment{false, 0};
    };
    SecurityHooks fallback_deny_hooks(fallback_deny);
    CHECK(h, fallback_deny_hooks.charge_quota(QuotaRequest{"tokens", 1})
              .error().code == ErrorCode::kQuotaExceeded);
  }

  // Quota release and remaining: full-shape surfaces.
  {
    PolicyHooks policy;
    int releases = 0;
    policy.quota_releaser = [&](const QuotaRequest& req) {
      ++releases;
      CHECK(h, req.resource == "tokens" && req.units == 4);
    };
    policy.quota_remaining = [](const QuotaRequest&) { return std::uint64_t{9}; };
    SecurityHooks hooks(policy);
    CHECK(h, hooks.release_quota(QuotaRequest{"tokens", 4}).ok());
    CHECK(h, releases == 1);
    auto remaining = hooks.remaining_quota(QuotaRequest{"tokens", 0});
    CHECK(h, remaining.ok() && remaining.value() == 9);
  }

  // Throwing quota callbacks fail closed on every surface.
  {
    const std::string canary = "CANARY-QUOTA-THROW-9f27d";
    PolicyHooks policy;
    policy.quota_checker = [&](const QuotaRequest&) -> QuotaAssessment {
      throw std::runtime_error(canary);
    };
    policy.quota_reserver = [&](const QuotaRequest&) -> bool {
      throw std::runtime_error(canary);
    };
    policy.quota_releaser = [&](const QuotaRequest&) {
      throw std::runtime_error(canary);
    };
    policy.quota_remaining = [&](const QuotaRequest&) -> std::uint64_t {
      throw std::runtime_error(canary);
    };
    SecurityHooks hooks(policy);
    auto c = hooks.check_quota(QuotaRequest{"tokens", 1});
    CHECK(h, !c.ok() && c.error().code == ErrorCode::kHookFailed);
    CHECK(h, !contains(c.error().message(), canary));
    auto r = hooks.reserve_quota(QuotaRequest{"tokens", 1});
    CHECK(h, !r.ok() && r.error().code == ErrorCode::kHookFailed);
    auto rel = hooks.release_quota(QuotaRequest{"tokens", 1});
    CHECK(h, !rel.ok() && rel.error().code == ErrorCode::kHookFailed);
    auto rem = hooks.remaining_quota(QuotaRequest{"tokens", 0});
    CHECK(h, !rem.ok() && rem.error().code == ErrorCode::kHookFailed);
  }

  // Invalid quota requests never reach any callback.
  {
    PolicyHooks policy;
    int calls = 0;
    policy.quota_checker = [&](const QuotaRequest&) {
      ++calls;
      return QuotaAssessment{true, 1};
    };
    policy.quota_reserver = [&](const QuotaRequest&) { ++calls; return true; };
    policy.quota_releaser = [&](const QuotaRequest&) { ++calls; };
    policy.quota_remaining = [&](const QuotaRequest&) { ++calls; return std::uint64_t{1}; };
    SecurityHooks hooks(policy);
    CHECK(h, hooks.check_quota(QuotaRequest{"", 1}).error().code ==
          ErrorCode::kInvalidArgument);
    CHECK(h, hooks.check_quota(QuotaRequest{"tokens", 0}).error().code ==
          ErrorCode::kInvalidArgument);
    CHECK(h, hooks.reserve_quota(QuotaRequest{"tokens", 0}).error().code ==
          ErrorCode::kInvalidArgument);
    CHECK(h, hooks.release_quota(QuotaRequest{"", 1}).error().code ==
          ErrorCode::kInvalidArgument);
    CHECK(h, hooks.remaining_quota(QuotaRequest{"", 0}).error().code ==
          ErrorCode::kInvalidArgument);
    CHECK(h, calls == 0);
  }

  // authorize happy path and quota-refused path.
  {
    PolicyHooks policy;
    int egress_calls = 0;
    int quota_calls = 0;
    policy.egress_judge = [&](const EgressRequest&) {
      ++egress_calls;
      return EgressVerdict{true, EgressReason::kAllowed};
    };
    policy.quota_reserver = [&](const QuotaRequest&) { ++quota_calls; return true; };
    SecurityHooks hooks(policy);
    auto auth = hooks.authorize(make_request(), QuotaRequest{"tokens", 2});
    CHECK(h, auth.ok() && egress_calls == 1 && quota_calls == 1);
    PolicyHooks refusing;
    refusing.egress_judge = [](const EgressRequest&) {
      return EgressVerdict{true, EgressReason::kAllowed};
    };
    refusing.quota_reserver = [](const QuotaRequest&) { return false; };
    SecurityHooks refusing_hooks(refusing);
    auto refused = refusing_hooks.authorize(make_request(),
                                            QuotaRequest{"tokens", 2});
    CHECK(h, !refused.ok() && refused.error().code == ErrorCode::kQuotaExceeded);
  }

  // A throwing sink never changes the fail-closed outcome.
  {
    PolicyHooks policy;
    policy.egress_judge = [](const EgressRequest&) {
      return EgressVerdict{false, EgressReason::kPrivateAddress};
    };
    policy.denial_sink = [](const HookDenialRecord&) {
      throw std::runtime_error("sink-boom");
    };
    SecurityHooks hooks(policy);
    auto decision = hooks.check_egress(make_request());
    CHECK(h, decision.ok() && !decision.value().allowed);
    auto auth = hooks.authorize(make_request(), QuotaRequest{"r", 1});
    CHECK(h, !auth.ok() && auth.error().code == ErrorCode::kDenied);
  }

  return h.finish("hooks");
}
