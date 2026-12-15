#include "zeta_security/hooks.hpp"

#include "zeta/runtime/log.hpp"
#include "zeta/runtime/value.hpp"

namespace zeta::security {
namespace {

// Denial records carry a fixed message and the fixed error-code
// name only. Request destinations, resources, payload sizes and
// callback exception text never reach the log (AC-04).
void log_denial(const char* message, ErrorCode code) noexcept {
  try {
    zeta::runtime::default_logger().warn(
        "zeta.security.hooks", message,
        zeta::runtime::Value::object(
            {{"code", zeta::runtime::Value::string(error_code_name(code))}}));
  } catch (...) {
  }
}

}  // namespace

SecurityHooks::SecurityHooks(PolicyHooks hooks) : hooks_(std::move(hooks)) {}

Result<HookDecision> SecurityHooks::check_egress(
    const EgressRequest& request) const {
  if (request.destination.empty()) {
    return make_error(ErrorCode::kInvalidArgument);
  }
  if (!hooks_.egress_judge) {
    log_denial("egress hook missing", ErrorCode::kHookMissing);
    return make_error(ErrorCode::kHookMissing);
  }
  HookDecision decision = HookDecision::kDeny;
  try {
    decision = hooks_.egress_judge(request);
  } catch (...) {
    log_denial("egress hook failed", ErrorCode::kHookFailed);
    return make_error(ErrorCode::kHookFailed);
  }
  if (decision == HookDecision::kDeny) {
    log_denial("egress denied", ErrorCode::kDenied);
  }
  return decision;
}

Result<void> SecurityHooks::charge_quota(const QuotaRequest& request) const {
  if (request.resource.empty() || request.units == 0) {
    return make_error(ErrorCode::kInvalidArgument);
  }
  if (!hooks_.quota_charger) {
    log_denial("quota hook missing", ErrorCode::kHookMissing);
    return make_error(ErrorCode::kHookMissing);
  }
  bool charged = false;
  try {
    charged = hooks_.quota_charger(request);
  } catch (...) {
    log_denial("quota hook failed", ErrorCode::kHookFailed);
    return make_error(ErrorCode::kHookFailed);
  }
  if (!charged) {
    log_denial("quota refused", ErrorCode::kQuotaExceeded);
    return make_error(ErrorCode::kQuotaExceeded);
  }
  return Result<void>::success();
}

Result<void> SecurityHooks::authorize(const EgressRequest& egress,
                                      const QuotaRequest& quota) const {
  auto decision = check_egress(egress);
  if (!decision.ok()) {
    return decision.error();
  }
  if (decision.value() == HookDecision::kDeny) {
    return make_error(ErrorCode::kDenied);
  }
  return charge_quota(quota);
}

}  // namespace zeta::security
