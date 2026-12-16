#include "zeta_security/hooks.hpp"

#include "zeta/runtime/log.hpp"
#include "zeta/runtime/value.hpp"

namespace zeta::security {
namespace {

std::string lower_ascii(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (char c : text) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    out.push_back(c);
  }
  return out;
}

bool parse_port(std::string_view text, std::uint16_t& out) {
  if (text.empty()) return false;
  std::uint32_t value = 0;
  for (char c : text) {
    if (c < '0' || c > '9') return false;
    value = value * 10 + static_cast<std::uint32_t>(c - '0');
    if (value > 65535U) return false;
  }
  if (value == 0) return false;
  out = static_cast<std::uint16_t>(value);
  return true;
}

const char* denial_message(const std::string& event) {
  if (event == "egress_hook_missing") return "egress hook missing";
  if (event == "egress_hook_failed") return "egress hook failed";
  if (event == "egress_denied") return "egress denied";
  if (event == "quota_hook_missing") return "quota hook missing";
  if (event == "quota_hook_failed") return "quota hook failed";
  if (event == "quota_refused") return "quota refused";
  return "hook denial recorded";
}

void record_denial(const PolicyHooks& hooks, const char* event,
                   ErrorCode code, const char* reason) noexcept {
  try {
    if (hooks.denial_sink) {
      hooks.denial_sink(
          HookDenialRecord{event, error_code_name(code), reason});
      return;
    }
    zeta::runtime::Value::Object fields = {
        {"code", zeta::runtime::Value::string(error_code_name(code))}};
    if (reason != nullptr && reason[0] != '\0') {
      fields.push_back(
          {"reason", zeta::runtime::Value::string(reason)});
    }
    zeta::runtime::default_logger().warn(
        "zeta.security.hooks", denial_message(event),
        zeta::runtime::Value::object(std::move(fields)));
  } catch (...) {
  }
}

bool invalid_quota(const QuotaRequest& request) {
  return request.resource.empty() || request.units == 0;
}

}  // namespace

const char* egress_reason_name(EgressReason reason) noexcept {
  switch (reason) {
    case EgressReason::kAllowed: return "ALLOWED";
    case EgressReason::kEgressDenied: return "EGRESS_DENIED";
    case EgressReason::kPrivateAddress: return "PRIVATE_ADDRESS";
    case EgressReason::kInsecureScheme: return "INSECURE_SCHEME";
  }
  return "EGRESS_DENIED";
}

Result<EgressTarget> parse_egress_target(std::string_view url) {
  auto invalid = [] { return make_error(ErrorCode::kInvalidArgument); };
  if (url.empty()) return invalid();
  const std::size_t sep = url.find("://");
  if (sep == std::string_view::npos) return invalid();
  const std::string scheme = lower_ascii(url.substr(0, sep));
  if (scheme != "http" && scheme != "https") return invalid();
  const std::string_view rest = url.substr(sep + 3);
  const std::size_t authority_end = rest.find_first_of("/?#");
  const std::string_view authority =
      authority_end == std::string_view::npos
          ? rest
          : rest.substr(0, authority_end);
  if (authority.empty()) return invalid();
  bool carries_credential = false;
  std::string_view hostport = authority;
  if (const std::size_t at = authority.rfind('@');
      at != std::string_view::npos) {
    carries_credential = true;
    hostport = authority.substr(at + 1);
  }
  if (hostport.empty()) return invalid();
  std::string host;
  std::uint16_t port = scheme == "https" ? 443 : 80;
  if (hostport.front() == '[') {
    const std::size_t close = hostport.find(']');
    if (close == std::string_view::npos) return invalid();
    host = std::string(hostport.substr(1, close - 1));
    const std::string_view tail = hostport.substr(close + 1);
    if (!tail.empty()) {
      if (tail.front() != ':' || !parse_port(tail.substr(1), port)) {
        return invalid();
      }
    }
  } else {
    const std::size_t colon = hostport.find(':');
    if (colon == std::string_view::npos) {
      host = std::string(hostport);
    } else {
      host = std::string(hostport.substr(0, colon));
      if (!parse_port(hostport.substr(colon + 1), port)) return invalid();
    }
  }
  if (host.empty()) return invalid();
  host = lower_ascii(host);
  for (char c : host) {
    const auto u = static_cast<unsigned char>(c);
    if (u <= 0x20 || u == 0x7f || c == '[' || c == ']') return invalid();
  }
  EgressTarget target;
  target.host = std::move(host);
  target.port = port;
  target.scheme = scheme;
  target.carries_credential = carries_credential;
  target.destination = std::string(url);
  return target;
}

EgressRequest EgressRequest::from_target(
    const EgressTarget& target, std::vector<std::string> resolved_addresses,
    std::string operation, std::uint64_t payload_bytes) {
  EgressRequest request;
  request.host = target.host;
  request.port = target.port;
  request.resolved_addresses = std::move(resolved_addresses);
  request.scheme = target.scheme;
  request.carries_credential = target.carries_credential;
  request.destination = target.destination;
  request.operation = std::move(operation);
  request.payload_bytes = payload_bytes;
  return request;
}

SecurityHooks::SecurityHooks(PolicyHooks hooks) : hooks_(std::move(hooks)) {}

Result<EgressVerdict> SecurityHooks::check_egress(
    const EgressRequest& request) const {
  if (request.host.empty() || request.port == 0) {
    return make_error(ErrorCode::kInvalidArgument);
  }
  if (!hooks_.egress_judge) {
    record_denial(hooks_, "egress_hook_missing", ErrorCode::kHookMissing, "");
    return make_error(ErrorCode::kHookMissing);
  }
  EgressVerdict verdict;
  try {
    verdict = hooks_.egress_judge(request);
  } catch (...) {
    record_denial(hooks_, "egress_hook_failed", ErrorCode::kHookFailed, "");
    return make_error(ErrorCode::kHookFailed);
  }
  if (verdict.allowed) {
    verdict.reason = EgressReason::kAllowed;
  } else {
    if (verdict.reason == EgressReason::kAllowed) {
      verdict.reason = EgressReason::kEgressDenied;
    }
    record_denial(hooks_, "egress_denied", ErrorCode::kDenied,
                  egress_reason_name(verdict.reason));
  }
  return verdict;
}

Result<QuotaAssessment> SecurityHooks::check_quota(
    const QuotaRequest& request) const {
  if (invalid_quota(request)) return make_error(ErrorCode::kInvalidArgument);
  if (!hooks_.quota_checker) {
    record_denial(hooks_, "quota_hook_missing", ErrorCode::kHookMissing, "");
    return make_error(ErrorCode::kHookMissing);
  }
  try {
    return hooks_.quota_checker(request);
  } catch (...) {
    record_denial(hooks_, "quota_hook_failed", ErrorCode::kHookFailed, "");
    return make_error(ErrorCode::kHookFailed);
  }
}

Result<void> SecurityHooks::charge_quota(const QuotaRequest& request) const {
  if (invalid_quota(request)) return make_error(ErrorCode::kInvalidArgument);
  if (hooks_.quota_reserver) {
    bool reserved = false;
    try {
      reserved = hooks_.quota_reserver(request);
    } catch (...) {
      record_denial(hooks_, "quota_hook_failed", ErrorCode::kHookFailed, "");
      return make_error(ErrorCode::kHookFailed);
    }
    if (!reserved) {
      record_denial(hooks_, "quota_refused", ErrorCode::kQuotaExceeded, "");
      return make_error(ErrorCode::kQuotaExceeded);
    }
    return Result<void>::success();
  }
  if (hooks_.quota_checker) {
    QuotaAssessment assessment;
    try {
      assessment = hooks_.quota_checker(request);
    } catch (...) {
      record_denial(hooks_, "quota_hook_failed", ErrorCode::kHookFailed, "");
      return make_error(ErrorCode::kHookFailed);
    }
    if (!assessment.allowed) {
      record_denial(hooks_, "quota_refused", ErrorCode::kQuotaExceeded, "");
      return make_error(ErrorCode::kQuotaExceeded);
    }
    return Result<void>::success();
  }
  record_denial(hooks_, "quota_hook_missing", ErrorCode::kHookMissing, "");
  return make_error(ErrorCode::kHookMissing);
}

Result<void> SecurityHooks::reserve_quota(const QuotaRequest& request) const {
  return charge_quota(request);
}

Result<void> SecurityHooks::release_quota(const QuotaRequest& request) const {
  if (invalid_quota(request)) return make_error(ErrorCode::kInvalidArgument);
  if (!hooks_.quota_releaser) {
    record_denial(hooks_, "quota_hook_missing", ErrorCode::kHookMissing, "");
    return make_error(ErrorCode::kHookMissing);
  }
  try {
    hooks_.quota_releaser(request);
  } catch (...) {
    record_denial(hooks_, "quota_hook_failed", ErrorCode::kHookFailed, "");
    return make_error(ErrorCode::kHookFailed);
  }
  return Result<void>::success();
}

Result<std::uint64_t> SecurityHooks::remaining_quota(
    const QuotaRequest& request) const {
  if (request.resource.empty()) {
    return make_error(ErrorCode::kInvalidArgument);
  }
  if (!hooks_.quota_remaining) {
    record_denial(hooks_, "quota_hook_missing", ErrorCode::kHookMissing, "");
    return make_error(ErrorCode::kHookMissing);
  }
  try {
    return hooks_.quota_remaining(request);
  } catch (...) {
    record_denial(hooks_, "quota_hook_failed", ErrorCode::kHookFailed, "");
    return make_error(ErrorCode::kHookFailed);
  }
}

Result<void> SecurityHooks::authorize(const EgressRequest& egress,
                                      const QuotaRequest& quota) const {
  auto verdict = check_egress(egress);
  if (!verdict.ok()) return verdict.error();
  if (!verdict.value().allowed) {
    return make_error(ErrorCode::kDenied,
                      static_cast<int>(verdict.value().reason));
  }
  return charge_quota(quota);
}

}  // namespace zeta::security
