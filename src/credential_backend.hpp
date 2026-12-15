#pragma once

// Internal backend seam shared by the platform credential
// stores. One implementation file is compiled per platform.

#include <cstddef>
#include <filesystem>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include "zeta_security/credential_store.hpp"

namespace zeta::security::detail {

class CredentialBackend {
 public:
  virtual ~CredentialBackend() = default;
  virtual Result<void> put(std::string_view key,
                           std::span<const std::byte> value) const = 0;
  virtual Result<SecretBytes> get(std::string_view key) const = 0;
  virtual Result<void> erase(std::string_view key) const = 0;
  virtual Result<bool> exists(std::string_view key) const = 0;
};

std::unique_ptr<CredentialBackend> make_credential_backend(
    std::filesystem::path storage_directory);

std::filesystem::path default_storage_directory();

// Lowercase hex SHA-256 of the input bytes (portable, in-tree).
std::string sha256_hex(std::string_view data);

// Best-effort overwrite used for SecretBytes storage.
void secure_zero(void* pointer, std::size_t size) noexcept;

}  // namespace zeta::security::detail
