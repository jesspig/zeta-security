#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

#include "test_harness.hpp"
#include "zeta_security/atomic_file.hpp"

namespace {
using namespace zeta::security::test_support;
using zeta::security::AtomicStage;
using zeta::security::AtomicWriteOptions;
using zeta::security::ErrorCode;

std::string read_file(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
}

std::size_t dir_entries(const std::filesystem::path& dir) {
  std::size_t count = 0;
  for (const auto& entry : std::filesystem::directory_iterator(dir)) {
    (void)entry;
    ++count;
  }
  return count;
}
}  // namespace

int main() {
  Harness h;
  TempDir tmp("atomic");
  const auto target = tmp.path / "data.bin";

  // Basic write, binary content, overwrite, empty file.
  const std::string binary("a\0b", 3);
  CHECK(h, zeta::security::atomic_write_file(target, bytes_of(binary)).ok());
  CHECK(h, read_file(target) == binary);
  CHECK(h, zeta::security::atomic_write_file(target, bytes_of("second")).ok());
  CHECK(h, read_file(target) == "second");
  CHECK(h, zeta::security::atomic_write_file(
               target, std::span<const std::byte>{}).ok());
  CHECK(h, std::filesystem::file_size(target) == 0);
  // string_view overload.
  CHECK(h, zeta::security::atomic_write_file(target, std::string_view("text-body")).ok());
  CHECK(h, read_file(target) == "text-body");

  // Stage hook observes every stage in order.
  {
    std::vector<AtomicStage> stages;
    AtomicWriteOptions options;
    options.stage_hook = [&](AtomicStage s) { stages.push_back(s); };
    CHECK(h, zeta::security::atomic_write_file(target, bytes_of("staged"),
                                               options).ok());
    CHECK(h, (stages == std::vector<AtomicStage>{AtomicStage::kTempCreated,
                                                AtomicStage::kWritten,
                                                AtomicStage::kFileSynced,
                                                AtomicStage::kRenamed,
                                                AtomicStage::kDirectorySynced}));
  }

  // Hook failure before rename aborts: old content intact, no temp left.
  {
    CHECK(h, zeta::security::atomic_write_file(target, bytes_of("old")).ok());
    AtomicWriteOptions options;
    options.stage_hook = [](AtomicStage s) {
      if (s == AtomicStage::kWritten) throw std::runtime_error("boom");
    };
    auto failed = zeta::security::atomic_write_file(target, bytes_of("new"),
                                                    options);
    CHECK(h, !failed.ok());
    CHECK(h, failed.error().code == ErrorCode::kHookFailed);
    CHECK(h, read_file(target) == "old");
    CHECK(h, dir_entries(tmp.path) == 1);
  }

  // Hook failure after rename reports failure but the new content
  // is already committed (documented semantics).
  {
    AtomicWriteOptions options;
    options.stage_hook = [](AtomicStage s) {
      if (s == AtomicStage::kRenamed) throw std::runtime_error("boom");
    };
    auto failed = zeta::security::atomic_write_file(target, bytes_of("committed"),
                                                    options);
    CHECK(h, !failed.ok());
    CHECK(h, failed.error().code == ErrorCode::kHookFailed);
    CHECK(h, read_file(target) == "committed");
    CHECK(h, dir_entries(tmp.path) == 1);
  }

  // Invalid inputs: empty target path, missing parent directory.
  CHECK(h, zeta::security::atomic_write_file({}, bytes_of("x")).error().code ==
        ErrorCode::kInvalidArgument);
  CHECK(h, zeta::security::atomic_write_file(tmp.path / "missing" / "f.txt",
                                             bytes_of("x")).error().code ==
        ErrorCode::kBackendUnavailable);

#if !defined(_WIN32)
  // POSIX: final mode is 0600 and a symlink target is replaced,
  // never followed.
  {
    struct stat st {}; 
    CHECK(h, ::stat(target.c_str(), &st) == 0);
    CHECK(h, (st.st_mode & 0777) == 0600);
    const auto outside = tmp.path / "outside.txt";
    const auto link = tmp.path / "link.txt";
    {
      std::ofstream out(outside);
      out << "original";
    }
    std::filesystem::create_symlink(outside, link);
    CHECK(h, zeta::security::atomic_write_file(link, bytes_of("replaced")).ok());
    CHECK(h, read_file(outside) == "original");
    CHECK(h, read_file(link) == "replaced");
    CHECK(h, !std::filesystem::is_symlink(link));
  }
#endif

  return h.finish("atomic_file");
}
