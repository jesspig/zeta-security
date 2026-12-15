#pragma once

// Structured errors for the security primitives (IF-01..IF-03).
// Error text is fixed per error code: no key, value, destination,
// resource, pattern or exception text is ever interpolated, so
// messages are safe to log (DR-02, AC-04).

#include <optional>
#include <string>
#include <utility>

namespace zeta::security {

enum class ErrorCode : int {
  kOk = 0,
  kInvalidArgument,
  kNotFound,
  kBackendUnavailable,
  kCorrupt,
  kHookMissing,
  kDenied,
  kQuotaExceeded,
  kHookFailed,
};

// Fixed machine-readable name per code (for example "not_found").
const char* error_code_name(ErrorCode code) noexcept;

struct Error {
  ErrorCode code = ErrorCode::kOk;
  int native_code = 0;  // platform error number, never payload text

  [[nodiscard]] bool ok() const noexcept { return code == ErrorCode::kOk; }
  explicit operator bool() const noexcept { return ok(); }

  // Fixed safe message for the code; contains no caller data.
  [[nodiscard]] std::string message() const;

  // Spec family: credential failures map to "E-SEC-01", hook
  // failures to "E-SEC-02"; success and invalid arguments have
  // no spec code and return an empty string.
  [[nodiscard]] const char* spec_code() const noexcept;
};

inline Error make_error(ErrorCode code, int native_code = 0) {
  return Error{code, native_code};
}

template <typename T>
class Result {
 public:
  Result(T value) : value_(std::move(value)) {}
  Result(Error error) : error_(std::move(error)) {}

  [[nodiscard]] bool ok() const noexcept { return value_.has_value(); }
  explicit operator bool() const noexcept { return ok(); }
  [[nodiscard]] const Error& error() const noexcept { return error_; }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  T* operator->() { return &*value_; }
  const T* operator->() const { return &*value_; }

 private:
  std::optional<T> value_;
  Error error_;
};

template <>
class Result<void> {
 public:
  Result() = default;
  Result(Error error) : error_(std::move(error)) {}
  static Result success() { return Result{}; }

  [[nodiscard]] bool ok() const noexcept { return error_.ok(); }
  explicit operator bool() const noexcept { return ok(); }
  [[nodiscard]] const Error& error() const noexcept { return error_; }

 private:
  Error error_;
};

}  // namespace zeta::security
