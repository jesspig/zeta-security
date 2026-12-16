#include "zeta_security/atomic_file.hpp"

#include <cerrno>
#include <chrono>
#include <random>
#include <string>

#if defined(_WIN32)
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace zeta::security {
namespace {

struct TempHandle {
#if defined(_WIN32)
  HANDLE handle = INVALID_HANDLE_VALUE;
#else
  int fd = -1;
#endif
};

int native_error() {
#if defined(_WIN32)
  return static_cast<int>(GetLastError());
#else
  return errno;
#endif
}

std::string random_suffix() {
  static thread_local std::mt19937_64 rng{
      std::random_device{}() ^
      static_cast<unsigned long long>(
          std::chrono::steady_clock::now().time_since_epoch().count())};
  static constexpr char kHex[] = "0123456789abcdef";
  const unsigned long long value = rng();
  std::string out;
  for (int shift = 60; shift >= 0; shift -= 4) {
    out.push_back(kHex[(value >> shift) & 0xfULL]);
  }
  return out;
}

bool create_temp_file(const std::filesystem::path& parent,
                      const std::string& base_name,
                      std::filesystem::path& out_path, TempHandle& out) {
  for (int attempt = 0; attempt < 8; ++attempt) {
    const std::filesystem::path candidate =
        parent / ("." + base_name + ".tmp-" + random_suffix());
#if defined(_WIN32)
    HANDLE handle = CreateFileW(candidate.wstring().c_str(), GENERIC_WRITE, 0,
                                nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
                                nullptr);
    if (handle != INVALID_HANDLE_VALUE) {
      out_path = candidate;
      out.handle = handle;
      return true;
    }
    if (GetLastError() != ERROR_FILE_EXISTS) return false;
#else
    const int fd = ::open(candidate.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
                          0600);
    if (fd >= 0) {
      struct stat st {}; 
      if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        std::error_code ec;
        std::filesystem::remove(candidate, ec);
        return false;
      }
      out_path = candidate;
      out.fd = fd;
      return true;
    }
    if (errno != EEXIST) return false;
#endif
  }
  return false;
}

bool write_all(const TempHandle& temp, const std::byte* data, std::size_t size) {
  std::size_t done = 0;
  while (done < size) {
    const std::size_t remaining = size - done;
#if defined(_WIN32)
    const DWORD chunk = static_cast<DWORD>(remaining < (1ULL << 30) ? remaining : (1ULL << 30));
    DWORD written = 0;
    if (!WriteFile(temp.handle, data + done, chunk, &written, nullptr) ||
        written == 0) {
      return false;
    }
    done += written;
#else
    const ssize_t written = ::write(temp.fd, data + done, remaining);
    if (written < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (written == 0) return false;
    done += static_cast<std::size_t>(written);
#endif
  }
  return true;
}

bool sync_temp(const TempHandle& temp) {
#if defined(_WIN32)
  return FlushFileBuffers(temp.handle) != 0;
#else
  while (::fsync(temp.fd) != 0) {
    if (errno != EINTR) return false;
  }
  return true;
#endif
}

bool close_temp(TempHandle& temp) {
#if defined(_WIN32)
  if (temp.handle == INVALID_HANDLE_VALUE) return true;
  const bool ok = CloseHandle(temp.handle) != 0;
  temp.handle = INVALID_HANDLE_VALUE;
  return ok;
#else
  if (temp.fd < 0) return true;
  const bool ok = ::close(temp.fd) == 0;
  temp.fd = -1;
  return ok;
#endif
}

void discard_temp(TempHandle& temp, const std::filesystem::path& path) {
  (void)close_temp(temp);
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

bool rename_replace(const std::filesystem::path& from,
                    const std::filesystem::path& to, int& native) {
#if defined(_WIN32)
  if (MoveFileExW(from.wstring().c_str(), to.wstring().c_str(),
                  MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0) {
    return true;
  }
  native = static_cast<int>(GetLastError());
  return false;
#else
  if (::rename(from.c_str(), to.c_str()) == 0) return true;
  native = errno;
  return false;
#endif
}

bool sync_directory(const std::filesystem::path& parent, int& native) {
#if defined(_WIN32)
  HANDLE dir = CreateFileW(parent.wstring().c_str(), GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,
                           nullptr);
  if (dir == INVALID_HANDLE_VALUE) {
    native = static_cast<int>(GetLastError());
    return false;
  }
  const bool ok = FlushFileBuffers(dir) != 0;
  if (!ok) native = static_cast<int>(GetLastError());
  CloseHandle(dir);
  return ok;
#else
  const int fd = ::open(parent.c_str(), O_RDONLY);
  if (fd < 0) {
    native = errno;
    return false;
  }
  bool ok = true;
  while (::fsync(fd) != 0) {
    if (errno != EINTR) {
      ok = false;
      native = errno;
      break;
    }
  }
  ::close(fd);
  return ok;
#endif
}

bool run_hook(const AtomicWriteOptions& options, AtomicStage stage) {
  if (!options.stage_hook) return true;
  try {
    options.stage_hook(stage);
    return true;
  } catch (...) {
    return false;
  }
}

}  // namespace

const char* atomic_stage_name(AtomicStage stage) noexcept {
  switch (stage) {
    case AtomicStage::kTempCreated: return "temp_created";
    case AtomicStage::kWritten: return "written";
    case AtomicStage::kFileSynced: return "file_synced";
    case AtomicStage::kRenamed: return "renamed";
    case AtomicStage::kDirectorySynced: return "directory_synced";
  }
  return "unknown";
}

Result<void> atomic_write_file(const std::filesystem::path& target,
                               std::span<const std::byte> data,
                               const AtomicWriteOptions& options) {
  if (target.empty() || target.filename().empty()) {
    return make_error(ErrorCode::kInvalidArgument);
  }
  std::filesystem::path parent = target.parent_path();
  if (parent.empty()) parent = ".";
  std::error_code ec;
  if (!std::filesystem::is_directory(parent, ec)) {
    return make_error(ErrorCode::kBackendUnavailable, ec.value());
  }
  TempHandle temp;
  std::filesystem::path temp_path;
  if (!create_temp_file(parent, target.filename().string(), temp_path, temp)) {
    return make_error(ErrorCode::kBackendUnavailable, native_error());
  }
  auto abort_with = [&](ErrorCode code, int native) {
    discard_temp(temp, temp_path);
    return make_error(code, native);
  };
  if (!run_hook(options, AtomicStage::kTempCreated)) {
    return abort_with(ErrorCode::kHookFailed, 0);
  }
  if (!write_all(temp, data.data(), data.size())) {
    return abort_with(ErrorCode::kBackendUnavailable, native_error());
  }
  if (!run_hook(options, AtomicStage::kWritten)) {
    return abort_with(ErrorCode::kHookFailed, 0);
  }
  if (!sync_temp(temp)) {
    return abort_with(ErrorCode::kBackendUnavailable, native_error());
  }
  if (!run_hook(options, AtomicStage::kFileSynced)) {
    return abort_with(ErrorCode::kHookFailed, 0);
  }
  if (!close_temp(temp)) {
    return abort_with(ErrorCode::kBackendUnavailable, native_error());
  }
  int native = 0;
  if (!rename_replace(temp_path, target, native)) {
    discard_temp(temp, temp_path);
    return make_error(ErrorCode::kBackendUnavailable, native);
  }
  if (!run_hook(options, AtomicStage::kRenamed)) {
    return make_error(ErrorCode::kHookFailed, 0);
  }
  native = 0;
  if (!sync_directory(parent, native)) {
    return make_error(ErrorCode::kBackendUnavailable, native);
  }
  if (!run_hook(options, AtomicStage::kDirectorySynced)) {
    return make_error(ErrorCode::kHookFailed, 0);
  }
  return Result<void>::success();
}

Result<void> atomic_write_file(const std::filesystem::path& target,
                               std::string_view text,
                               const AtomicWriteOptions& options) {
  static const std::byte kEmptyByte = std::byte{0};
  const std::byte* bytes = text.empty()
                             ? &kEmptyByte
                             : reinterpret_cast<const std::byte*>(text.data());
  return atomic_write_file(
      target, std::span<const std::byte>(bytes, text.size()), options);
}

}  // namespace zeta::security
