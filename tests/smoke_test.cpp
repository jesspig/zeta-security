#include <string>

#include "test_harness.hpp"
#include "zeta_security/security.hpp"

int main() {
  zeta::security::test_support::Harness h;
  using namespace zeta::security;
  using namespace zeta::security::test_support;

  // Umbrella header smoke: one call per public surface.
  auto redacted = redact_text("password=hunter2",
                              {RedactionRule::regex("(password=)[^\\s]+", "$1***")});
  CHECK(h, redacted.ok() &&
             contains(redacted.value(), "password=***"));

  SecurityHooks hooks;
  auto denied = hooks.check_egress(EgressRequest{.host = "x.test", .port = 443, .scheme = "https"});
  CHECK(h, !denied.ok());
  CHECK(h, denied.error().code == ErrorCode::kHookMissing);

  const auto smoke_bytes = bytes_of("smoke");
  SecretBytes secret{std::span<const std::byte>(smoke_bytes)};
  CHECK(h, secret.size() == 5);
  CHECK(h, std::string(error_code_name(ErrorCode::kOk)) == "ok");

  return h.finish("smoke");
}
