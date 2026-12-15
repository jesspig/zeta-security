#include "credential_backend.hpp"

namespace zeta::security::detail {
namespace {

class UnsupportedBackend final : public CredentialBackend {
 public:
  Result<void> put(std::string_view, std::span<const std::byte>) const override {
    return make_error(ErrorCode::kBackendUnavailable);
  }
  Result<SecretBytes> get(std::string_view) const override {
    return make_error(ErrorCode::kBackendUnavailable);
  }
  Result<void> erase(std::string_view) const override {
    return make_error(ErrorCode::kBackendUnavailable);
  }
  Result<bool> exists(std::string_view) const override {
    return make_error(ErrorCode::kBackendUnavailable);
  }
};

}  // namespace

std::unique_ptr<CredentialBackend> make_credential_backend(
    std::filesystem::path) {
  return std::make_unique<UnsupportedBackend>();
}

}  // namespace zeta::security::detail
