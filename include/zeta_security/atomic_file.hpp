#pragma once

// Atomic file write primitive: staged creation in the target
// directory (0600, exclusive create, no-follow on POSIX),
// write, file fsync, atomic rename, directory fsync. The
// target is replaced only after the new content is durable;
// a failure before the rename leaves the previous file and
// no temporary residue. Stage hooks observe each stage; a
// throwing hook before the rename aborts the write
// (kHookFailed). A throwing hook at or after the rename
// also reports kHookFailed, but the new content is already
// committed at that point (documented, cannot roll back).

#include <cstddef>
#include <filesystem>
#include <functional>
#include <span>
#include <string_view>

#include "zeta_security/error.hpp"

namespace zeta::security {

enum class AtomicStage : int {
  kTempCreated = 0,
  kWritten,
  kFileSynced,
  kRenamed,
  kDirectorySynced,
};

const char* atomic_stage_name(AtomicStage stage) noexcept;

using AtomicStageHook = std::function<void(AtomicStage)>;

struct AtomicWriteOptions {
  AtomicStageHook stage_hook;
};

// The parent directory must already exist. Empty target paths
// (or paths without a file name) are kInvalidArgument.
Result<void> atomic_write_file(const std::filesystem::path& target,
                               std::span<const std::byte> data,
                               const AtomicWriteOptions& options = {});

Result<void> atomic_write_file(const std::filesystem::path& target,
                               std::string_view text,
                               const AtomicWriteOptions& options = {});

}  // namespace zeta::security
