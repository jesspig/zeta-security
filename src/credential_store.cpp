#include "zeta_security/credential_store.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>

#include "credential_backend.hpp"

#if defined(_WIN32)
#include <windows.h>
#endif

namespace zeta::security {
namespace {

// Portable key bound across the three platform backends (the
// kernel keyring and Keychain account names are the tightest).
constexpr std::size_t kMaxKeyBytes = 256;

bool valid_key(std::string_view key) {
  return !key.empty() && key.size() <= kMaxKeyBytes;
}

std::uint32_t rotr(std::uint32_t value, std::uint32_t bits) {
  return (value >> bits) | (value << (32 - bits));
}

constexpr std::array<std::uint32_t, 64> kSha256RoundConstants = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU,
    0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U,
    0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U,
    0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U,
    0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
    0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
    0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U,
    0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U, 0x1e376c08U,
    0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU,
    0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};

}  // namespace

namespace detail {

void secure_zero(void* pointer, std::size_t size) noexcept {
  if (pointer == nullptr || size == 0) return;
#if defined(_WIN32)
  SecureZeroMemory(pointer, size);
#else
  volatile auto* bytes = static_cast<volatile unsigned char*>(pointer);
  for (std::size_t i = 0; i < size; ++i) bytes[i] = 0;
#endif
}

std::filesystem::path default_storage_directory() {
#if defined(_WIN32)
  char* raw = nullptr;
  std::size_t raw_size = 0;
  if (_dupenv_s(&raw, &raw_size, "LOCALAPPDATA") == 0 && raw != nullptr) {
    std::filesystem::path base(raw);
    std::free(raw);
    return base / "zeta-security" / "credentials";
  }
#endif
  std::error_code ec;
  auto base = std::filesystem::temp_directory_path(ec);
  if (ec) return std::filesystem::path("zeta-security") / "credentials";
  return base / "zeta-security" / "credentials";
}

std::string sha256_hex(std::string_view data) {
  std::array<std::uint32_t, 8> state = {0x6a09e667U, 0xbb67ae85U,
                                        0x3c6ef372U, 0xa54ff53aU,
                                        0x510e527fU, 0x9b05688cU,
                                        0x1f83d9abU, 0x5be0cd19U};
  std::vector<std::uint8_t> message(data.begin(), data.end());
  const std::uint64_t bit_length =
      static_cast<std::uint64_t>(data.size()) * 8U;
  message.push_back(0x80U);
  while (message.size() % 64U != 56U) message.push_back(0U);
  for (int shift = 56; shift >= 0; shift -= 8) {
    message.push_back(
        static_cast<std::uint8_t>((bit_length >> shift) & 0xffU));
  }
  for (std::size_t block = 0; block < message.size(); block += 64U) {
    std::array<std::uint32_t, 64> w{};
    for (std::size_t i = 0; i < 16U; ++i) {
      const std::size_t at = block + i * 4U;
      w[i] = (static_cast<std::uint32_t>(message[at]) << 24U) |
             (static_cast<std::uint32_t>(message[at + 1U]) << 16U) |
             (static_cast<std::uint32_t>(message[at + 2U]) << 8U) |
             static_cast<std::uint32_t>(message[at + 3U]);
    }
    for (std::size_t i = 16U; i < 64U; ++i) {
      const std::uint32_t s0 =
          rotr(w[i - 15U], 7U) ^ rotr(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
      const std::uint32_t s1 =
          rotr(w[i - 2U], 17U) ^ rotr(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
      w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }
    std::uint32_t a = state[0];
    std::uint32_t b = state[1];
    std::uint32_t c = state[2];
    std::uint32_t d = state[3];
    std::uint32_t e = state[4];
    std::uint32_t f = state[5];
    std::uint32_t g = state[6];
    std::uint32_t h = state[7];
    for (std::size_t i = 0; i < 64U; ++i) {
      const std::uint32_t sum1 = rotr(e, 6U) ^ rotr(e, 11U) ^ rotr(e, 25U);
      const std::uint32_t choose = (e & f) ^ (~e & g);
      const std::uint32_t temp1 =
          h + sum1 + choose + kSha256RoundConstants[i] + w[i];
      const std::uint32_t sum0 = rotr(a, 2U) ^ rotr(a, 13U) ^ rotr(a, 22U);
      const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
      const std::uint32_t temp2 = sum0 + majority;
      h = g;
      g = f;
      f = e;
      e = d + temp1;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(64U);
  for (std::uint32_t word : state) {
    for (int shift = 28; shift >= 0; shift -= 4) {
      out.push_back(kHex[(word >> shift) & 0xfU]);
    }
  }
  return out;
}

}  // namespace detail

SecretBytes::SecretBytes(std::span<const std::byte> data)
    : data_(data.begin(), data.end()) {}

SecretBytes::SecretBytes(SecretBytes&& other) noexcept
    : data_(std::move(other.data_)) {
  other.data_.clear();
}

SecretBytes& SecretBytes::operator=(SecretBytes&& other) noexcept {
  if (this != &other) {
    wipe();
    data_ = std::move(other.data_);
    other.data_.clear();
  }
  return *this;
}

SecretBytes::~SecretBytes() { wipe(); }

void SecretBytes::wipe() noexcept {
  detail::secure_zero(data_.data(), data_.size());
  data_.clear();
}

struct CredentialStore::Impl {
  std::filesystem::path storage_directory;
  std::unique_ptr<detail::CredentialBackend> backend;
};

CredentialStore::CredentialStore(CredentialStoreOptions options)
    : impl_(std::make_unique<Impl>()) {
  impl_->storage_directory = options.storage_directory;
  impl_->backend =
      detail::make_credential_backend(options.storage_directory);
}

CredentialStore::~CredentialStore() = default;
CredentialStore::CredentialStore(CredentialStore&&) noexcept = default;
CredentialStore& CredentialStore::operator=(CredentialStore&&) noexcept =
    default;

Result<void> CredentialStore::put(std::string_view key,
                                  std::span<const std::byte> value) {
  if (!valid_key(key) || value.size() > kMaxCredentialValueBytes) {
    return make_error(ErrorCode::kInvalidArgument);
  }
  if (!impl_ || !impl_->backend) {
    return make_error(ErrorCode::kBackendUnavailable);
  }
  return impl_->backend->put(key, value);
}

Result<void> CredentialStore::put(std::string_view key,
                                  const SecretBytes& value) {
  return put(key, value.data());
}

Result<SecretBytes> CredentialStore::get(std::string_view key) const {
  if (!valid_key(key)) return make_error(ErrorCode::kInvalidArgument);
  if (!impl_ || !impl_->backend) {
    return make_error(ErrorCode::kBackendUnavailable);
  }
  return impl_->backend->get(key);
}

Result<void> CredentialStore::erase(std::string_view key) {
  if (!valid_key(key)) return make_error(ErrorCode::kInvalidArgument);
  if (!impl_ || !impl_->backend) {
    return make_error(ErrorCode::kBackendUnavailable);
  }
  return impl_->backend->erase(key);
}

Result<bool> CredentialStore::exists(std::string_view key) const {
  if (!valid_key(key)) return make_error(ErrorCode::kInvalidArgument);
  if (!impl_ || !impl_->backend) {
    return make_error(ErrorCode::kBackendUnavailable);
  }
  return impl_->backend->exists(key);
}

const std::filesystem::path& CredentialStore::storage_directory() const noexcept {
  static const std::filesystem::path kEmpty;
  return impl_ ? impl_->storage_directory : kEmpty;
}

}  // namespace zeta::security
