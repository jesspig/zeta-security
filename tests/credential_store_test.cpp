#include <fstream>
#include <string>
#include <string_view>
#include <vector>

#include "test_harness.hpp"
#include "zeta_security/credential_store.hpp"

namespace {
using zeta::security::CredentialStore;
using zeta::security::CredentialStoreOptions;
using zeta::security::ErrorCode;
using zeta::security::SecretBytes;
using namespace zeta::security::test_support;

CredentialStore make_store(const std::filesystem::path& dir) {
  CredentialStoreOptions options;
  options.storage_directory = dir;
  return CredentialStore(std::move(options));
}
}  // namespace

int main() {
  Harness h;
  TempDir tmp("credentials");
  auto store = make_store(tmp.path);

  // Missing key: structured NotFound, no value, E-SEC-01 family.
  auto missing = store.get("absent-key");
  CHECK(h, !missing.ok());
  CHECK(h, missing.error().code == ErrorCode::kNotFound);
  CHECK(h, std::string_view(missing.error().spec_code()) == "E-SEC-01");
  auto missing_exists = store.exists("absent-key");
  CHECK(h, missing_exists.ok());
  if (missing_exists.ok()) {
    CHECK(h, !missing_exists.value());
  }

  // Basic round trip.
  const std::string secret_text = "s3cr3t-value-for-round-trip";
  auto secret = bytes_of(secret_text);
  CHECK(h, store.put("api-key", secret).ok());
  auto read_back = store.get("api-key");
  CHECK(h, read_back.ok());
  if (read_back.ok()) {
    CHECK(h, string_of(read_back.value().data()) == secret_text);
  }
  auto exists = store.exists("api-key");
  CHECK(h, exists.ok() && exists.value());

  // Overwrite replaces the value.
  const std::string replaced = "replaced-value";
  CHECK(h, store.put("api-key", bytes_of(replaced)).ok());
  auto after_overwrite = store.get("api-key");
  CHECK(h, after_overwrite.ok());
  if (after_overwrite.ok()) {
    CHECK(h, string_of(after_overwrite.value().data()) == replaced);
  }

  // Binary payload with embedded NUL bytes round-trips byte-exact.
  std::vector<std::byte> binary = {std::byte{0x00}, std::byte{0xff},
                                   std::byte{0x61}, std::byte{0x00},
                                   std::byte{0x7f}};
  CHECK(h, store.put("binary-key", binary).ok());
  auto binary_back = store.get("binary-key");
  CHECK(h, binary_back.ok());
  if (binary_back.ok()) {
    CHECK(h, string_of(binary_back.value().data()) == string_of(binary));
  }

  // Empty value round-trips as empty.
  CHECK(h, store.put("empty-key", std::span<const std::byte>{}).ok());
  auto empty_back = store.get("empty-key");
  CHECK(h, empty_back.ok());
  if (empty_back.ok()) {
    CHECK(h, empty_back.value().size() == 0);
  }

  // A single zero byte is a real value, distinct from empty;
  // its round trip must not be confused with the empty case.
  {
    const std::vector<std::byte> one_zero = {std::byte{0x00}};
    CHECK(h, store.put("one-zero-key", one_zero).ok());
    auto zero_back = store.get("one-zero-key");
    CHECK(h, zero_back.ok());
    if (zero_back.ok()) {
      CHECK(h, zero_back.value().size() == 1);
      CHECK(h, string_of(zero_back.value().data()) == string_of(one_zero));
    }
    auto empty_again = store.get("empty-key");
    CHECK(h, empty_again.ok() && empty_again.value().size() == 0);
  }

  // Distinct keys are isolated from each other.
  CHECK(h, store.put("key-a", bytes_of("value-a")).ok());
  CHECK(h, store.put("key-b", bytes_of("value-b")).ok());
  auto a_back = store.get("key-a");
  auto b_back = store.get("key-b");
  CHECK(h, a_back.ok() && string_of(a_back.value().data()) == "value-a");
  CHECK(h, b_back.ok() && string_of(b_back.value().data()) == "value-b");

  // A fresh store instance over the same directory reads the
  // persisted entry (Windows DPAPI blob survives reopening).
  auto reopened = make_store(tmp.path);
  auto reopened_read = reopened.get("key-a");
  CHECK(h, reopened_read.ok());
  if (reopened_read.ok()) {
    CHECK(h, string_of(reopened_read.value().data()) == "value-a");
  }

  // Erase removes the entry; a second erase reports NotFound.
  CHECK(h, store.erase("key-a").ok());
  auto after_erase = store.exists("key-a");
  CHECK(h, after_erase.ok() && !after_erase.value());
  auto erased_read = store.get("key-a");
  CHECK(h, !erased_read.ok());
  CHECK(h, erased_read.error().code == ErrorCode::kNotFound);
  auto erase_missing = store.erase("key-a");
  CHECK(h, !erase_missing.ok());
  CHECK(h, erase_missing.error().code == ErrorCode::kNotFound);

  // Empty key is rejected on every operation.
  CHECK(h, store.put("", bytes_of("x")).error().code ==
        ErrorCode::kInvalidArgument);
  CHECK(h, store.get("").error().code == ErrorCode::kInvalidArgument);
  CHECK(h, store.erase("").error().code == ErrorCode::kInvalidArgument);
  CHECK(h, store.exists("").error().code == ErrorCode::kInvalidArgument);

  // Oversized key is rejected before reaching any backend.
  const std::string huge_key(4096, 'k');
  CHECK(h, store.put(huge_key, bytes_of("x")).error().code ==
        ErrorCode::kInvalidArgument);
  CHECK(h, store.get(huge_key).error().code == ErrorCode::kInvalidArgument);

  // Unified value-length bound (S-08): the declared maximum
  // round-trips on every platform; one byte over is invalid
  // before any backend is reached.
  {
    const std::vector<std::byte> at_max(
        zeta::security::kMaxCredentialValueBytes, std::byte{0x61});
    CHECK(h, store.put("max-value-key", at_max).ok());
    auto max_back = store.get("max-value-key");
    CHECK(h, max_back.ok());
    if (max_back.ok()) {
      CHECK(h, max_back.value().size() == at_max.size());
      CHECK(h, string_of(max_back.value().data()) == string_of(at_max));
    }
    const std::vector<std::byte> over_max(
        zeta::security::kMaxCredentialValueBytes + 1, std::byte{0x61});
    CHECK(h, store.put("over-value-key", over_max).error().code ==
          ErrorCode::kInvalidArgument);
  }

  // put accepts a SecretBytes value directly.
  {
    std::vector<std::byte> payload = bytes_of("secret-bytes-value");
    SecretBytes payload_secret{std::span<const std::byte>(payload)};
    CHECK(h, store.put("secret-bytes-key", payload_secret).ok());
    auto back = store.get("secret-bytes-key");
    CHECK(h, back.ok() && string_of(back.value().data()) == "secret-bytes-value");
  }

  // Key length boundary: 256 bytes works, 257 is invalid.
  {
    const std::string at_bound(256, 'b');
    const std::string over_bound(257, 'b');
    CHECK(h, store.put(at_bound, bytes_of("bound")).ok());
    auto bound_back = store.get(at_bound);
    CHECK(h, bound_back.ok() && string_of(bound_back.value().data()) == "bound");
    CHECK(h, store.put(over_bound, bytes_of("x")).error().code ==
          ErrorCode::kInvalidArgument);
    CHECK(h, store.get(over_bound).error().code ==
          ErrorCode::kInvalidArgument);
  }

  // A moved-from store fails closed instead of dereferencing.
  {
    auto movable_store = make_store(tmp.path);
    auto moved_store = std::move(movable_store);
    auto moved_get = movable_store.get("key-b");
    CHECK(h, !moved_get.ok());
    CHECK(h, moved_get.error().code == ErrorCode::kBackendUnavailable);
    CHECK(h, movable_store.put("key-b", bytes_of("x")).error().code ==
          ErrorCode::kBackendUnavailable);
    auto still_ok = moved_store.get("key-b");
    CHECK(h, still_ok.ok());
  }

  // SecretBytes: move transfers content and empties the source;
  // wipe clears the content.
  std::vector<std::byte> owned_source = bytes_of("wipe-me");
  SecretBytes owned{std::span<const std::byte>(owned_source)};
  std::vector<std::byte> source = bytes_of("wipe-me");
  SecretBytes movable{std::span<const std::byte>(source)};
  SecretBytes moved = std::move(movable);
  CHECK(h, movable.size() == 0);
  CHECK(h, string_of(moved.data()) == "wipe-me");
  moved.wipe();
  CHECK(h, moved.size() == 0);
  CHECK(h, string_of(owned.data()) == "wipe-me");
  owned.wipe();
  CHECK(h, owned.empty());
  // The caller-side source buffer is zeroized by wipe on the copy
  // the store returns (checked via a fresh read: value intact).
  auto intact = store.get("key-b");
  CHECK(h, intact.ok() && string_of(intact.value().data()) == "value-b");

#if defined(_WIN32)
  // Windows backend stores one DPAPI blob per key under a
  // SHA-256-derived file name. SHA-256("abc") is a public constant.
  CHECK(h, store.put("abc", bytes_of("hash-check")).ok());
  const auto expected_file =
      tmp.path /
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.dpapi";
  CHECK(h, std::filesystem::exists(expected_file));
  // The stored blob must never contain the plaintext value.
  std::string blob_text;
  {
    std::error_code ec;
    auto size = std::filesystem::file_size(expected_file, ec);
    CHECK(h, !ec && size > 0);
    std::ifstream stream(expected_file, std::ios::binary);
    CHECK(h, stream.good());
    if (stream) {
      std::vector<char> buf(static_cast<std::size_t>(size));
      stream.read(buf.data(), static_cast<std::streamsize>(buf.size()));
      CHECK(h, stream.good());
      blob_text.assign(buf.begin(), buf.end());
    }
  }
  CHECK(h, !contains(blob_text, "hash-check"));

  // A tampered blob is reported as corrupt, never as plaintext.
  {
    std::ofstream corrupt(expected_file, std::ios::binary | std::ios::trunc);
    corrupt << "not-a-dpapi-blob";
    corrupt.flush();
    CHECK(h, corrupt.good());
  }
  auto corrupt_read = store.get("abc");
  CHECK(h, !corrupt_read.ok());
  CHECK(h, corrupt_read.error().code == ErrorCode::kCorrupt);
#endif

  return h.finish("credential_store");
}
