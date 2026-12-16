#include <memory>
#include <vector>
#include <stdexcept>
#include <string>

#include "test_harness.hpp"
#include "zeta/runtime/json.hpp"
#include "zeta/runtime/log.hpp"
#include "zeta_security/credential_store.hpp"
#include "zeta_security/hooks.hpp"
#include "zeta_security/redaction.hpp"

namespace {
using zeta::security::CredentialStore;
using zeta::security::CredentialStoreOptions;
using zeta::security::EgressReason;
using zeta::security::EgressRequest;
using zeta::security::EgressVerdict;
using zeta::security::HookDenialRecord;
using zeta::security::PolicyHooks;
using zeta::security::QuotaRequest;
using zeta::security::RedactionRule;
using zeta::security::SecurityHooks;
using namespace zeta::security::test_support;

// AC-04 scan surface: every error message plus every record written
// to the runtime log must be free of the canary material that was
// placed in keys, values, destinations, resources and exceptions.
constexpr std::string_view kCanaries[] = {
    "CANARY-LEAK-VALUE-9f27d",
    "CANARY-LEAK-KEY-9f27d",
    "CANARY-LEAK-DEST-9f27d",
    "CANARY-LEAK-RESOURCE-9f27d",
    "CANARY-LEAK-THROW-9f27d",
};

bool clean(std::string_view surface) {
  for (std::string_view canary : kCanaries) {
    if (contains(surface, canary)) return false;
  }
  return true;
}

EgressRequest egress_req() {
  EgressRequest request;
  request.host = "CANARY-LEAK-DEST-9f27d";
  request.port = 443;
  request.scheme = "https";
  request.destination = "https://CANARY-LEAK-DEST-9f27d/";
  return request;
}
}  // namespace

int main() {
  Harness h;
  TempDir tmp("noleak");

  // Route the runtime audit log into memory for the scan.
  auto sink = std::make_shared<zeta::runtime::MemorySink>();
  zeta::runtime::default_logger().set_sink(sink);
  zeta::runtime::default_logger().set_minimum_level(
      zeta::runtime::LogLevel::Trace);

  // Credential errors: missing key whose name carries a canary,
  // and a backend-facing failure after storing a canary value.
  {
    CredentialStoreOptions options;
    options.storage_directory = tmp.path;
    CredentialStore store(options);
    const std::string canary_key = "CANARY-LEAK-KEY-9f27d";
    const std::string canary_value = "CANARY-LEAK-VALUE-9f27d";
    auto missing = store.get(canary_key);
    CHECK(h, !missing.ok());
    CHECK(h, clean(missing.error().message()));
    CHECK(h, clean(missing.error().spec_code()));
    CHECK(h, store.put("plain-key", bytes_of(canary_value)).ok());
    auto erased = store.erase("plain-key");
    CHECK(h, erased.ok());
    auto gone = store.get("plain-key");
    CHECK(h, !gone.ok());
    CHECK(h, clean(gone.error().message()));
    auto bad_arg = store.get("");
    CHECK(h, !bad_arg.ok());
    CHECK(h, clean(bad_arg.error().message()));
  }

  // Hook errors and audit records: missing hooks, denials, quota
  // refusal and throwing callbacks, all fed canary-bearing inputs.
  {
    SecurityHooks bare;
    auto d1 = bare.check_egress(
        egress_req());
    CHECK(h, !d1.ok() && clean(d1.error().message()));
    auto q1 = bare.charge_quota(QuotaRequest{"CANARY-LEAK-RESOURCE-9f27d", 1});
    CHECK(h, !q1.ok() && clean(q1.error().message()));

    PolicyHooks policy;
    policy.egress_judge = [](const EgressRequest&) {
      return EgressVerdict{false, EgressReason::kEgressDenied};
    };
    policy.quota_reserver = [](const QuotaRequest&) { return false; };
    SecurityHooks hooks(policy);
    auto d2 = hooks.check_egress(
        egress_req());
    CHECK(h, d2.ok() && !d2.value().allowed);
    auto denied = hooks.authorize(
        egress_req(),
        QuotaRequest{"CANARY-LEAK-RESOURCE-9f27d", 1});
    CHECK(h, !denied.ok() && clean(denied.error().message()));
    auto refused = hooks.charge_quota(
        QuotaRequest{"CANARY-LEAK-RESOURCE-9f27d", 1});
    CHECK(h, !refused.ok() && clean(refused.error().message()));

    PolicyHooks throwing;
    throwing.egress_judge = [](const EgressRequest&) -> EgressVerdict {
      throw std::runtime_error("CANARY-LEAK-THROW-9f27d");
    };
    throwing.quota_reserver = [](const QuotaRequest&) -> bool {
      throw std::runtime_error("CANARY-LEAK-THROW-9f27d");
    };
    SecurityHooks throwing_hooks(throwing);
    auto d3 = throwing_hooks.check_egress(
        egress_req());
    CHECK(h, !d3.ok() && clean(d3.error().message()));
    auto q3 = throwing_hooks.charge_quota(
        QuotaRequest{"CANARY-LEAK-RESOURCE-9f27d", 1});
    CHECK(h, !q3.ok() && clean(q3.error().message()));
  }

  // Injected denial sink: records carry fixed fields only (S-07).
  {
    std::vector<HookDenialRecord> captured;
    PolicyHooks sink_policy;
    sink_policy.egress_judge = [](const EgressRequest&) {
      return EgressVerdict{false, EgressReason::kPrivateAddress};
    };
    sink_policy.quota_reserver = [](const QuotaRequest&) { return false; };
    sink_policy.denial_sink =
        [&](const HookDenialRecord& r) { captured.push_back(r); };
    SecurityHooks sink_hooks(sink_policy);
    auto denied2 = sink_hooks.authorize(
        egress_req(), QuotaRequest{"CANARY-LEAK-RESOURCE-9f27d", 1});
    CHECK(h, !denied2.ok() && clean(denied2.error().message()));
    auto refused2 = sink_hooks.charge_quota(
        QuotaRequest{"CANARY-LEAK-RESOURCE-9f27d", 1});
    CHECK(h, !refused2.ok() && clean(refused2.error().message()));
    CHECK(h, captured.size() == 2);
    for (const HookDenialRecord& r : captured) {
      CHECK(h, clean(r.event));
      CHECK(h, clean(r.code));
      CHECK(h, clean(r.reason));
    }
  }

  // Redaction errors never echo the injected pattern.
  {
    auto bad = zeta::security::redact_text(
        "text CANARY-LEAK-VALUE-9f27d",
        {RedactionRule::regex("([CANARY-LEAK-VALUE-9f27d")});
    CHECK(h, !bad.ok());
    CHECK(h, clean(bad.error().message()));
  }

  // Scan every audit record captured so far.
  const auto records = sink->records();
  CHECK(h, !records.empty());
  for (const auto& record : records) {
    CHECK(h, clean(record.category));
    CHECK(h, clean(record.message));
    auto rendered = zeta::runtime::serialize_json(record.fields);
    CHECK(h, rendered.ok());
    if (rendered.ok()) CHECK(h, clean(*rendered.text));
  }

  return h.finish("no_leak");
}
