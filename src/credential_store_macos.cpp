#include <string>
#include <vector>

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include "credential_backend.hpp"

namespace zeta::security::detail {
namespace {

class CfRef {
 public:
  explicit CfRef(CFTypeRef ref = nullptr) : ref_(ref) {}
  ~CfRef() { reset(); }
  CfRef(const CfRef&) = delete;
  CfRef& operator=(const CfRef&) = delete;
  CfRef(CfRef&& other) noexcept : ref_(other.release()) {}
  CfRef& operator=(CfRef&& other) noexcept {
    if (this != &other) {
      reset();
      ref_ = other.release();
    }
    return *this;
  }
  [[nodiscard]] CFTypeRef get() const { return ref_; }
  CFTypeRef release() noexcept {
    CFTypeRef taken = ref_;
    ref_ = nullptr;
    return taken;
  }

 private:
  void reset() noexcept {
    if (ref_ != nullptr) {
      CFRelease(ref_);
      ref_ = nullptr;
    }
  }
  CFTypeRef ref_;
};

// Owning handle that preserves the mutable dictionary type.
// Query dictionaries are created mutable (CFDictionaryCreateMutable)
// and stay typed as CFMutableDictionaryRef all the way to
// CFDictionarySetValue; no const-stripping cast is involved.
class MutableDictRef {
 public:
  explicit MutableDictRef(CFMutableDictionaryRef ref = nullptr) : ref_(ref) {}
  ~MutableDictRef() {
    if (ref_ != nullptr) CFRelease(ref_);
  }
  MutableDictRef(const MutableDictRef&) = delete;
  MutableDictRef& operator=(const MutableDictRef&) = delete;
  MutableDictRef(MutableDictRef&& other) noexcept : ref_(other.release()) {}
  MutableDictRef& operator=(MutableDictRef&& other) noexcept {
    if (this != &other) {
      if (ref_ != nullptr) CFRelease(ref_);
      ref_ = other.release();
    }
    return *this;
  }
  [[nodiscard]] CFMutableDictionaryRef get() const { return ref_; }
  CFMutableDictionaryRef release() noexcept {
    CFMutableDictionaryRef taken = ref_;
    ref_ = nullptr;
    return taken;
  }

 private:
  CFMutableDictionaryRef ref_;
};

void set_entry(CFMutableDictionaryRef dict, CFStringRef key, CFTypeRef value) {
  CFDictionarySetValue(dict, key, value);
}

MutableDictRef make_query(std::string_view key, ErrorCode& failure) {
  CFStringRef account = CFStringCreateWithBytes(
      kCFAllocatorDefault, reinterpret_cast<const UInt8*>(key.data()),
      static_cast<CFIndex>(key.size()), kCFStringEncodingUTF8, false);
  if (account == nullptr) {
    failure = ErrorCode::kInvalidArgument;
    return MutableDictRef{};
  }
  CfRef account_ref(account);
  CFMutableDictionaryRef raw = CFDictionaryCreateMutable(
      kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
      &kCFTypeDictionaryValueCallBacks);
  if (raw == nullptr) {
    failure = ErrorCode::kBackendUnavailable;
    return MutableDictRef{};
  }
  MutableDictRef dict(raw);
  set_entry(dict.get(), kSecClass, kSecClassGenericPassword);
  set_entry(dict.get(), kSecAttrService, CFSTR("zeta-security"));
  set_entry(dict.get(), kSecAttrAccount, account_ref.get());
  failure = ErrorCode::kOk;
  return dict;
}

// Storage encoding marker: every payload is stored as this
// byte followed by the value bytes. See put() for the reason.
constexpr std::byte kStorageMarker = std::byte{0x01};

Error from_status(OSStatus status) {
  if (status == errSecItemNotFound) return make_error(ErrorCode::kNotFound);
  return make_error(ErrorCode::kBackendUnavailable, static_cast<int>(status));
}

class MacosBackend final : public CredentialBackend {
 public:
  Result<void> put(std::string_view key,
                   std::span<const std::byte> value) const override {
    ErrorCode failure = ErrorCode::kOk;
    MutableDictRef query = make_query(key, failure);
    if (query.get() == nullptr) return make_error(failure);
    // Same storage encoding as the Linux backend. A
    // zero-length kSecValueData payload is rejected with
    // errSecParam by some Keychain versions, so the stored
    // form is marker + value: an empty value stores as the
    // marker alone (length 1) and stays distinct from every
    // non-empty value, including a single zero byte.
    std::vector<std::byte> stored;
    stored.reserve(value.size() + 1U);
    stored.push_back(kStorageMarker);
    stored.insert(stored.end(), value.begin(), value.end());
    CfRef data(CFDataCreate(
        kCFAllocatorDefault,
        reinterpret_cast<const UInt8*>(stored.data()),
        static_cast<CFIndex>(stored.size())));
    if (data.get() == nullptr) {
      return make_error(ErrorCode::kBackendUnavailable);
    }
    set_entry(query.get(), kSecValueData, data.get());
    set_entry(query.get(), kSecAttrAccessible, kSecAttrAccessibleWhenUnlocked);
    const OSStatus added =
        SecItemAdd(query.get(), nullptr);
    if (added == errSecSuccess) return Result<void>::success();
    if (added != errSecDuplicateItem) {
      return make_error(ErrorCode::kBackendUnavailable, static_cast<int>(added));
    }
    ErrorCode update_failure = ErrorCode::kOk;
    MutableDictRef update_query = make_query(key, update_failure);
    if (update_query.get() == nullptr) return make_error(update_failure);
    MutableDictRef attributes(CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks));
    if (attributes.get() == nullptr) {
      return make_error(ErrorCode::kBackendUnavailable);
    }
    set_entry(attributes.get(), kSecValueData, data.get());
    const OSStatus updated = SecItemUpdate(update_query.get(), attributes.get());
    if (updated != errSecSuccess) {
      return make_error(ErrorCode::kBackendUnavailable,
                        static_cast<int>(updated));
    }
    return Result<void>::success();
  }

  Result<SecretBytes> get(std::string_view key) const override {
    ErrorCode failure = ErrorCode::kOk;
    MutableDictRef query = make_query(key, failure);
    if (query.get() == nullptr) return make_error(failure);
    set_entry(query.get(), kSecReturnData, kCFBooleanTrue);
    set_entry(query.get(), kSecMatchLimit, kSecMatchLimitOne);
    CFTypeRef result = nullptr;
    const OSStatus status =
        SecItemCopyMatching(query.get(), &result);
    if (status != errSecSuccess) return from_status(status);
    CfRef result_ref(result);
    const auto* data = reinterpret_cast<CFDataRef>(result_ref.get());
    const CFIndex length = CFDataGetLength(data);
    if (length == 0) return make_error(ErrorCode::kCorrupt);
    const UInt8* bytes = CFDataGetBytePtr(data);
    if (bytes == nullptr) return make_error(ErrorCode::kCorrupt);
    if (bytes[0] !=
        static_cast<UInt8>(static_cast<unsigned char>(kStorageMarker))) {
      return make_error(ErrorCode::kCorrupt);
    }
    if (length == 1) return SecretBytes{};
    return SecretBytes(std::span<const std::byte>(
        reinterpret_cast<const std::byte*>(bytes + 1),
        static_cast<std::size_t>(length - 1)));
  }

  Result<void> erase(std::string_view key) const override {
    ErrorCode failure = ErrorCode::kOk;
    MutableDictRef query = make_query(key, failure);
    if (query.get() == nullptr) return make_error(failure);
    const OSStatus status =
        SecItemDelete(query.get());
    if (status != errSecSuccess) return from_status(status);
    return Result<void>::success();
  }

  Result<bool> exists(std::string_view key) const override {
    ErrorCode failure = ErrorCode::kOk;
    MutableDictRef query = make_query(key, failure);
    if (query.get() == nullptr) return make_error(failure);
    set_entry(query.get(), kSecMatchLimit, kSecMatchLimitOne);
    CFTypeRef result = nullptr;
    const OSStatus status =
        SecItemCopyMatching(query.get(), &result);
    if (result != nullptr) CFRelease(result);
    if (status == errSecSuccess) return true;
    if (status == errSecItemNotFound) return false;
    return from_status(status);
  }
};

}  // namespace

std::unique_ptr<CredentialBackend> make_credential_backend(
    std::filesystem::path storage_directory) {
  (void)storage_directory;  // Keychain keeps material in the OS store
  return std::make_unique<MacosBackend>();
}

}  // namespace zeta::security::detail
