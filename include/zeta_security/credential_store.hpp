#pragma once

// Credential storage primitive (IF-01): write, read, erase and
// existence query over opaque key/value bytes.
//
// Backends are direct system-API encapsulations with no
// third-party credential library:
//   Windows  DPAPI (CryptProtectData), blob per key on disk;
//   Linux    kernel keyring via keyctl/add_key syscalls;
//   macOS    Keychain services generic-password items.
// Failures are reported as structured errors carrying only a
// reason code; key and value bytes never appear in error text.
// Policy (which keys exist, lifetimes, rotation) belongs to the
// consuming application, not to this primitive.
//
// Correspondence note: this store is a byte-storage mechanism
// only. Binding placeholders to stored values, issuance checks
// (binding/TTL), rotation/revocation/status lifecycles and
// applying credentials to outbound requests are
// application-layer semantics built on top of put/get/erase;
// they are intentionally not modelled here.

#include <cstddef>
#include <filesystem>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

#include "zeta_security/error.hpp"

namespace zeta::security {

// Unified value-length bound on every platform. The tightest
// backend payload limit sets this ceiling: the Linux backend
// stores marker + value, and that encoded payload must stay
// below the kernel user-key limit, so the ceiling keeps the
// encoded length (at most 32766 bytes) under it with margin.
// The common layer enforces the bound before any backend is
// reached, so Windows, Linux and macOS accept and reject
// exactly the same sizes.
inline constexpr std::size_t kMaxCredentialValueBytes = 32765;

// Owning byte buffer for credential material. Move-only; the
// destructor and wipe() overwrite the bytes before releasing.
class SecretBytes {
 public:
  SecretBytes() = default;
  explicit SecretBytes(std::span<const std::byte> data);
  SecretBytes(const SecretBytes&) = delete;
  SecretBytes& operator=(const SecretBytes&) = delete;
  SecretBytes(SecretBytes&& other) noexcept;
  SecretBytes& operator=(SecretBytes&& other) noexcept;
  ~SecretBytes();

  [[nodiscard]] std::span<const std::byte> data() const noexcept {
    return data_;
  }
  [[nodiscard]] std::size_t size() const noexcept { return data_.size(); }
  [[nodiscard]] bool empty() const noexcept { return data_.empty(); }

  // Overwrite the bytes with zeros and drop them.
  void wipe() noexcept;

 private:
  std::vector<std::byte> data_;
};

struct CredentialStoreOptions {
  // Per-key blob directory for the Windows backend. Empty selects
  // the platform default. The Linux and macOS backends keep
  // material inside the operating system store and ignore this.
  std::filesystem::path storage_directory;
};

class CredentialStore {
 public:
  explicit CredentialStore(CredentialStoreOptions options = {});
  ~CredentialStore();
  CredentialStore(const CredentialStore&) = delete;
  CredentialStore& operator=(const CredentialStore&) = delete;
  CredentialStore(CredentialStore&&) noexcept;
  CredentialStore& operator=(CredentialStore&&) noexcept;

  // Insert or replace the value for key. Empty keys, keys
  // longer than the backend-portable bound, and values longer
  // than kMaxCredentialValueBytes are invalid.
  Result<void> put(std::string_view key,
                   std::span<const std::byte> value);
  Result<void> put(std::string_view key, const SecretBytes& value);

  // Read the value for key; kNotFound when absent.
  Result<SecretBytes> get(std::string_view key) const;

  // Remove the entry for key; kNotFound when absent.
  Result<void> erase(std::string_view key);

  // Report existence without reading the value.
  Result<bool> exists(std::string_view key) const;

  [[nodiscard]] const std::filesystem::path& storage_directory() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace zeta::security
