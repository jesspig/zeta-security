#include <cerrno>
#include <string>
#include <vector>

#include <sys/syscall.h>
#include <unistd.h>

#if defined(__has_include)
#if __has_include(<linux/keyctl.h>)
#include <linux/keyctl.h>
#endif
#endif

#include "credential_backend.hpp"

// Fallback constants when kernel headers are trimmed in a
// minimal CI image. Values are the stable Linux UAPI numbers.
#ifndef KEYCTL_GET_KEYRING_ID
#define KEYCTL_GET_KEYRING_ID 5
#endif
#ifndef KEYCTL_REVOKE
#define KEYCTL_REVOKE 8
#endif
#ifndef KEYCTL_UNLINK
#define KEYCTL_UNLINK 9
#endif
#ifndef KEYCTL_SEARCH
#define KEYCTL_SEARCH 10
#endif
#ifndef KEYCTL_READ
#define KEYCTL_READ 11
#endif
#ifndef KEY_SPEC_SESSION_KEYRING
#define KEY_SPEC_SESSION_KEYRING (-3)
#endif

namespace zeta::security::detail {
namespace {

long raw_keyctl(long operation, unsigned long arg2, unsigned long arg3,
                unsigned long arg4, unsigned long arg5) {
  return static_cast<long>(::syscall(SYS_keyctl, operation, arg2, arg3,
                                     arg4, arg5));
}

long session_keyring() {
  const long id = raw_keyctl(KEYCTL_GET_KEYRING_ID,
                             static_cast<unsigned long>(KEY_SPEC_SESSION_KEYRING),
                             1UL, 0UL, 0UL);
  return id;
}

// Returns a key serial, or -1 with errno preserved by the caller.
long search_user_key(long keyring_id, const std::string& description) {
  return raw_keyctl(KEYCTL_SEARCH, static_cast<unsigned long>(keyring_id),
                    reinterpret_cast<unsigned long>("user"),
                    reinterpret_cast<unsigned long>(description.c_str()),
                    0UL);
}

Error backend_error() {
  return make_error(ErrorCode::kBackendUnavailable, errno);
}

// Storage encoding marker: every payload is stored as this
// byte followed by the value bytes. See put() for the reason.
constexpr std::byte kStorageMarker = std::byte{0x01};

class LinuxBackend final : public CredentialBackend {
 public:
  Result<void> put(std::string_view key,
                   std::span<const std::byte> value) const override {
    // The kernel rejects zero-length user-key payloads, so the
    // stored form is marker + value: an empty value stores as
    // the marker alone (length 1) and stays distinct from every
    // non-empty value, including a single zero byte. The
    // encoded length (value + marker) stays below the kernel
    // user-key payload limit via the shared bound; this check
    // is defense in depth behind the common-layer validation.
    if (value.size() > kMaxCredentialValueBytes) {
      return make_error(ErrorCode::kInvalidArgument);
    }
    std::vector<std::byte> stored;
    stored.reserve(value.size() + 1U);
    stored.push_back(kStorageMarker);
    stored.insert(stored.end(), value.begin(), value.end());
    const long keyring_id = session_keyring();
    if (keyring_id < 0) return backend_error();
    const std::string description(key);
    const long key_id = static_cast<long>(::syscall(
        SYS_add_key, "user", description.c_str(),
        static_cast<const void*>(stored.data()), stored.size(),
        keyring_id));
    if (key_id < 0) return backend_error();
    return Result<void>::success();
  }

  Result<SecretBytes> get(std::string_view key) const override {
    const long keyring_id = session_keyring();
    if (keyring_id < 0) return backend_error();
    const long key_id = search_user_key(keyring_id, std::string(key));
    if (key_id < 0) {
      if (errno == ENOKEY) return make_error(ErrorCode::kNotFound);
      return backend_error();
    }
    std::vector<std::byte> buffer(4096U);
    for (;;) {
      const long read = raw_keyctl(
          KEYCTL_READ, static_cast<unsigned long>(key_id),
          reinterpret_cast<unsigned long>(buffer.data()),
          static_cast<unsigned long>(buffer.size()), 0UL);
      if (read < 0) {
        if (errno == ENOKEY) return make_error(ErrorCode::kNotFound);
        return backend_error();
      }
      if (static_cast<std::size_t>(read) <= buffer.size()) {
        buffer.resize(static_cast<std::size_t>(read));
        if (buffer.empty() || buffer.front() != kStorageMarker) {
          return make_error(ErrorCode::kCorrupt);
        }
        if (buffer.size() == 1U) return SecretBytes{};
        return SecretBytes(std::span<const std::byte>(
            buffer.data() + 1, buffer.size() - 1U));
      }
      buffer.resize(static_cast<std::size_t>(read));
    }
  }

  Result<void> erase(std::string_view key) const override {
    const long keyring_id = session_keyring();
    if (keyring_id < 0) return backend_error();
    const long key_id = search_user_key(keyring_id, std::string(key));
    if (key_id < 0) {
      if (errno == ENOKEY) return make_error(ErrorCode::kNotFound);
      return backend_error();
    }
    const long unlinked = raw_keyctl(
        KEYCTL_UNLINK, static_cast<unsigned long>(key_id),
        static_cast<unsigned long>(keyring_id), 0UL, 0UL);
    if (unlinked < 0) {
      if (errno == ENOKEY) return make_error(ErrorCode::kNotFound);
      return backend_error();
    }
    // Best-effort revocation of the detached serial.
    (void)raw_keyctl(KEYCTL_REVOKE, static_cast<unsigned long>(key_id), 0UL,
                     0UL, 0UL);
    return Result<void>::success();
  }

  Result<bool> exists(std::string_view key) const override {
    const long keyring_id = session_keyring();
    if (keyring_id < 0) return backend_error();
    const long key_id = search_user_key(keyring_id, std::string(key));
    if (key_id < 0) {
      if (errno == ENOKEY) return false;
      return backend_error();
    }
    return key_id >= 0;
  }
};

}  // namespace

std::unique_ptr<CredentialBackend> make_credential_backend(
    std::filesystem::path storage_directory) {
  (void)storage_directory;  // kernel keyring keeps material in-kernel
  return std::make_unique<LinuxBackend>();
}

}  // namespace zeta::security::detail
