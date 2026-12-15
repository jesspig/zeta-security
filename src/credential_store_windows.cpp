#include <fstream>
#include <string>
#include <vector>

#include <windows.h>

#include "credential_backend.hpp"

namespace zeta::security::detail {
namespace {

class WindowsBackend final : public CredentialBackend {
 public:
  explicit WindowsBackend(std::filesystem::path storage_directory)
      : directory_(storage_directory.empty()
                       ? default_storage_directory()
                       : std::move(storage_directory)) {}

  Result<void> put(std::string_view key,
                   std::span<const std::byte> value) const override {
    std::error_code ec;
    std::filesystem::create_directories(directory_, ec);
    if (ec) return make_error(ErrorCode::kBackendUnavailable);

    static const std::byte kEmptyByte = std::byte{0};
    const std::byte* raw_input =
        value.empty() ? &kEmptyByte : value.data();
    DATA_BLOB input{static_cast<DWORD>(value.size()),
                    reinterpret_cast<BYTE*>(const_cast<std::byte*>(raw_input))};
    DATA_BLOB entropy{static_cast<DWORD>(key.size()),
                     reinterpret_cast<BYTE*>(const_cast<char*>(key.data()))};
    DATA_BLOB output{};
    if (!CryptProtectData(&input, nullptr, &entropy, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &output)) {
      return make_error(ErrorCode::kBackendUnavailable,
                        static_cast<int>(GetLastError()));
    }
    const std::filesystem::path target = path_for(key);
    std::ofstream stream(target, std::ios::binary | std::ios::trunc);
    bool written = false;
    if (stream) {
      stream.write(reinterpret_cast<const char*>(output.pbData),
                   static_cast<std::streamsize>(output.cbData));
      stream.flush();
      written = stream.good();
    }
    if (output.pbData != nullptr) LocalFree(output.pbData);
    if (!written) return make_error(ErrorCode::kBackendUnavailable);
    return Result<void>::success();
  }

  Result<SecretBytes> get(std::string_view key) const override {
    const std::filesystem::path source = path_for(key);
    std::error_code ec;
    const bool present = std::filesystem::exists(source, ec);
    if (ec) return make_error(ErrorCode::kBackendUnavailable);
    if (!present) return make_error(ErrorCode::kNotFound);

    std::vector<std::byte> blob;
    if (!read_all(source, blob)) {
      return make_error(ErrorCode::kBackendUnavailable);
    }
    static const std::byte kEmptyByte = std::byte{0};
    DATA_BLOB input{static_cast<DWORD>(blob.size()),
                    reinterpret_cast<BYTE*>(
                        blob.empty() ? const_cast<std::byte*>(&kEmptyByte)
                                     : blob.data())};
    DATA_BLOB entropy{static_cast<DWORD>(key.size()),
                     reinterpret_cast<BYTE*>(const_cast<char*>(key.data()))};
    DATA_BLOB output{};
    if (!CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &output)) {
      return make_error(ErrorCode::kCorrupt,
                        static_cast<int>(GetLastError()));
    }
    if (output.cbData == 0) {
      if (output.pbData != nullptr) LocalFree(output.pbData);
      return SecretBytes{};
    }
    SecretBytes secret(std::span<const std::byte>(
        reinterpret_cast<const std::byte*>(output.pbData), output.cbData));
    if (output.pbData != nullptr) LocalFree(output.pbData);
    return secret;
  }

  Result<void> erase(std::string_view key) const override {
    const std::filesystem::path target = path_for(key);
    std::error_code ec;
    const bool present = std::filesystem::exists(target, ec);
    if (ec) return make_error(ErrorCode::kBackendUnavailable);
    if (!present) return make_error(ErrorCode::kNotFound);
    if (!std::filesystem::remove(target, ec) || ec) {
      return make_error(ErrorCode::kBackendUnavailable);
    }
    return Result<void>::success();
  }

  Result<bool> exists(std::string_view key) const override {
    std::error_code ec;
    const bool present = std::filesystem::exists(path_for(key), ec);
    if (ec) return make_error(ErrorCode::kBackendUnavailable);
    return present;
  }

 private:
  [[nodiscard]] std::filesystem::path path_for(std::string_view key) const {
    return directory_ / (sha256_hex(key) + ".dpapi");
  }

  static bool read_all(const std::filesystem::path& path,
                       std::vector<std::byte>& out) {
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream) return false;
    const std::streampos end = stream.tellg();
    if (end < 0) return false;
    out.resize(static_cast<std::size_t>(end));
    stream.seekg(0, std::ios::beg);
    if (!out.empty()) {
      stream.read(reinterpret_cast<char*>(out.data()),
                  static_cast<std::streamsize>(out.size()));
      if (!stream.good()) return false;
    }
    return true;
  }

  std::filesystem::path directory_;
};

}  // namespace

std::unique_ptr<CredentialBackend> make_credential_backend(
    std::filesystem::path storage_directory) {
  return std::make_unique<WindowsBackend>(std::move(storage_directory));
}

}  // namespace zeta::security::detail
