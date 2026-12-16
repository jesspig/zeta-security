#include "zeta_security/path_boundary.hpp"

#include <vector>

#if defined(_WIN32)
#include <windows.h>
#endif

namespace zeta::security {
namespace {

// lexically_normal leaves a trailing empty element for a final
// \".\" or separator (\"a/.\" -> \"a/\"); strip it so equal
// paths compare equal. A drive root (\"C:\\\\\") is kept intact.
std::filesystem::path strip_trailing_separators(std::filesystem::path path) {
  std::string text = path.string();
  while (text.size() > 1 && (text.back() == '/' || text.back() == '\\')) {
    if (text.size() == 3 && text[1] == ':') break;
    text.pop_back();
  }
  return std::filesystem::path(text);
}

std::filesystem::path normalize_absolute(const std::filesystem::path& path) {
  std::error_code ec;
  std::filesystem::path absolute_path = std::filesystem::absolute(path, ec);
  if (ec) absolute_path = path;
  return strip_trailing_separators(absolute_path.lexically_normal());
}

bool segments_inside(const std::filesystem::path& root,
                     const std::filesystem::path& candidate) {
  auto root_it = root.begin();
  auto cand_it = candidate.begin();
  for (; root_it != root.end(); ++root_it, ++cand_it) {
    if (cand_it == candidate.end()) return false;
    if (*root_it != *cand_it) return false;
  }
  return true;
}

}  // namespace

bool path_is_inside(const std::filesystem::path& root,
                    const std::filesystem::path& candidate) {
  if (root.empty() || candidate.empty()) return false;
  return segments_inside(normalize_absolute(root),
                         normalize_absolute(candidate));
}

Result<std::filesystem::path> confined_path(
    const std::filesystem::path& root,
    const std::filesystem::path& relative) {
  if (root.empty()) return make_error(ErrorCode::kInvalidArgument);
  const std::filesystem::path root_norm = normalize_absolute(root);
  if (relative.empty()) return root_norm;
  if (relative.is_absolute()) return make_error(ErrorCode::kInvalidArgument);
  const std::filesystem::path joined =
      strip_trailing_separators((root_norm / relative).lexically_normal());
  if (!segments_inside(root_norm, joined)) {
    return make_error(ErrorCode::kInvalidArgument);
  }
  // A trailing separator left by normalization (from a "."
  // relative) must not make the root itself compare unequal.
  if (segments_inside(joined, root_norm)) return root_norm;
  return joined;
}

Result<std::filesystem::path> confined_snapshot(
    const std::filesystem::path& root,
    const std::filesystem::path& relative) {
  std::error_code ec;
  const std::filesystem::path canonical_root = std::filesystem::canonical(root, ec);
  if (ec) {
    return make_error(ErrorCode::kBackendUnavailable, ec.value());
  }
  auto lexical = confined_path(root, relative);
  if (!lexical.ok()) return lexical.error();
  std::filesystem::path current = lexical.value();
  std::vector<std::filesystem::path> suffix;
  while (!std::filesystem::exists(current)) {
    suffix.push_back(current.filename());
    std::filesystem::path parent = current.parent_path();
    if (parent.empty() || parent == current) {
      return make_error(ErrorCode::kBackendUnavailable);
    }
    current = parent;
  }
  std::filesystem::path resolved = std::filesystem::canonical(current, ec);
  if (ec) return make_error(ErrorCode::kBackendUnavailable, ec.value());
  for (auto it = suffix.rbegin(); it != suffix.rend(); ++it) {
    resolved /= *it;
  }
  if (!segments_inside(canonical_root, resolved)) {
    return make_error(ErrorCode::kDenied);
  }
  return resolved;
}

Result<void> assert_no_follow(const std::filesystem::path& path) {
  if (path.empty()) return make_error(ErrorCode::kInvalidArgument);
  std::error_code ec;
  const std::filesystem::file_status status =
      std::filesystem::symlink_status(path, ec);
  if (ec) return make_error(ErrorCode::kNotFound, ec.value());
  if (status.type() == std::filesystem::file_type::symlink) {
    return make_error(ErrorCode::kDenied);
  }
#if defined(_WIN32)
  const DWORD attributes = GetFileAttributesW(path.wstring().c_str());
  if (attributes != INVALID_FILE_ATTRIBUTES &&
      (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return make_error(ErrorCode::kDenied);
  }
#endif
  return Result<void>::success();
}

}  // namespace zeta::security
