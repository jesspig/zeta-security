#pragma once

// Path-boundary primitives: lexical confinement of a relative
// path under a root, segment-aware containment tests,
// symlink-resolving snapshots that must stay inside the
// canonical root, and a no-follow assertion for leaf paths.
// These are pure mechanism checks; which roots are trusted
// is application policy.

#include <filesystem>

#include "zeta_security/error.hpp"

namespace zeta::security {

// Segment-aware containment on lexically normalized absolute
// forms: true when candidate equals root or lies under it.
bool path_is_inside(const std::filesystem::path& root,
                    const std::filesystem::path& candidate);

// Join relative under root and normalize. Absolute relatives
// and lexical escapes (\"..\" past the root) are
// kInvalidArgument. An empty relative resolves to the root.
Result<std::filesystem::path> confined_path(
    const std::filesystem::path& root,
    const std::filesystem::path& relative);

// Resolve relative under root through existing symlinks
// (canonical root required; missing trailing components are
// appended unresolved under their resolved parent). A
// resolution landing outside the canonical root is kDenied;
// lexical escapes are kInvalidArgument as in confined_path.
Result<std::filesystem::path> confined_snapshot(
    const std::filesystem::path& root,
    const std::filesystem::path& relative);

// kNotFound when the path does not exist (including a dangling
// link target check via symlink_status), kDenied when the leaf
// is a symlink/reparse point, success otherwise.
Result<void> assert_no_follow(const std::filesystem::path& path);

}  // namespace zeta::security
