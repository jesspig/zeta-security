#include "zeta_security/error.hpp"

namespace zeta::security {

const char* error_code_name(ErrorCode code) noexcept {
  switch (code) {
    case ErrorCode::kOk: return "ok";
    case ErrorCode::kInvalidArgument: return "invalid_argument";
    case ErrorCode::kNotFound: return "not_found";
    case ErrorCode::kBackendUnavailable: return "backend_unavailable";
    case ErrorCode::kCorrupt: return "corrupt";
    case ErrorCode::kHookMissing: return "hook_missing";
    case ErrorCode::kDenied: return "denied";
    case ErrorCode::kQuotaExceeded: return "quota_exceeded";
    case ErrorCode::kHookFailed: return "hook_failed";
  }
  return "unknown";
}

std::string Error::message() const {
  switch (code) {
    case ErrorCode::kOk: return "ok";
    case ErrorCode::kInvalidArgument: return "invalid argument";
    case ErrorCode::kNotFound: return "credential not found";
    case ErrorCode::kBackendUnavailable:
      return "credential backend unavailable";
    case ErrorCode::kCorrupt: return "credential data is corrupt";
    case ErrorCode::kHookMissing:
      return "required policy hook is not installed";
    case ErrorCode::kDenied: return "operation denied by policy hook";
    case ErrorCode::kQuotaExceeded: return "quota refused by policy hook";
    case ErrorCode::kHookFailed: return "policy hook failed";
  }
  return "unknown error";
}

const char* Error::spec_code() const noexcept {
  switch (code) {
    case ErrorCode::kNotFound:
    case ErrorCode::kBackendUnavailable:
    case ErrorCode::kCorrupt:
      return "E-SEC-01";
    case ErrorCode::kHookMissing:
    case ErrorCode::kDenied:
    case ErrorCode::kQuotaExceeded:
    case ErrorCode::kHookFailed:
      return "E-SEC-02";
    case ErrorCode::kOk:
    case ErrorCode::kInvalidArgument:
      return "";
  }
  return "";
}

}  // namespace zeta::security
