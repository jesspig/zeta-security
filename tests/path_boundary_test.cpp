#include <fstream>
#include <string>

#include "test_harness.hpp"
#include "zeta_security/path_boundary.hpp"

namespace {
using namespace zeta::security::test_support;
using zeta::security::ErrorCode;
}  // namespace

int main() {
  Harness h;
  TempDir tmp("boundary");
  const auto root = tmp.path / "root";
  std::filesystem::create_directories(root / "sub");
  const auto norm_root = root.lexically_normal();

  // Lexical confinement.
  {
    auto inside = zeta::security::confined_path(root, "a/b.txt");
    CHECK(h, inside.ok() && inside.value() == norm_root / "a" / "b.txt");
    auto dots = zeta::security::confined_path(root, "sub/../b.txt");
    CHECK(h, dots.ok() && dots.value() == norm_root / "b.txt");
    auto self = zeta::security::confined_path(root, "");
    CHECK(h, self.ok() && self.value() == norm_root);
    auto dot = zeta::security::confined_path(root, ".");
    CHECK(h, dot.ok() && dot.value() == norm_root);
    CHECK(h, zeta::security::confined_path(root, "../escape").error().code ==
          ErrorCode::kInvalidArgument);
    CHECK(h, zeta::security::confined_path(root, "sub/../../escape")
              .error().code == ErrorCode::kInvalidArgument);
    CHECK(h, zeta::security::confined_path(
              root, (tmp.path / "abs.txt").string()).error().code ==
          ErrorCode::kInvalidArgument);
  }

  // Segment-aware containment (no string-prefix tricks).
  CHECK(h, zeta::security::path_is_inside(root, root));
  CHECK(h, zeta::security::path_is_inside(root, root / "x"));
  CHECK(h, !zeta::security::path_is_inside(root, tmp.path / "root-evil"));
  CHECK(h, !zeta::security::path_is_inside(root, tmp.path));

  // Snapshot of an existing file resolves inside the canonical root.
  {
    {
      std::ofstream out(root / "sub" / "real.txt");
      out << "real";
    }
    auto snap = zeta::security::confined_snapshot(root, "sub/real.txt");
    CHECK(h, snap.ok());
    if (snap.ok()) {
      CHECK(h, std::filesystem::equivalent(snap.value(),
                                           root / "sub" / "real.txt"));
    }
    auto future = zeta::security::confined_snapshot(root, "sub/future.txt");
    CHECK(h, future.ok());
    if (future.ok()) {
      CHECK(h, zeta::security::path_is_inside(
               std::filesystem::canonical(root), future.value()));
      CHECK(h, future.value().filename() == "future.txt");
    }
    CHECK(h, zeta::security::confined_snapshot(tmp.path / "no-root", "x")
              .error().code == ErrorCode::kBackendUnavailable);
    CHECK(h, zeta::security::confined_snapshot(root, "../escape").error().code ==
          ErrorCode::kInvalidArgument);
  }

  // assert_no_follow on a regular file / missing path.
  CHECK(h, zeta::security::assert_no_follow(root / "sub" / "real.txt").ok());
  CHECK(h, zeta::security::assert_no_follow(root / "missing")
            .error().code == ErrorCode::kNotFound);

#if !defined(_WIN32)
  // POSIX symlinks: snapshot follows only inside the root;
  // escaping links and assert_no_follow are denied.
  {
    const auto outside = tmp.path / "outside.txt";
    {
      std::ofstream out(outside);
      out << "outside";
    }
    std::filesystem::create_symlink(root / "sub" / "real.txt",
                                    root / "link-inside");
    std::filesystem::create_symlink(outside, root / "link-outside");
    auto inside_snap = zeta::security::confined_snapshot(root, "link-inside");
    CHECK(h, inside_snap.ok());
    if (inside_snap.ok()) {
      CHECK(h, std::filesystem::equivalent(inside_snap.value(),
                                           root / "sub" / "real.txt"));
    }
    CHECK(h, zeta::security::confined_snapshot(root, "link-outside")
              .error().code == ErrorCode::kDenied);
    CHECK(h, zeta::security::assert_no_follow(root / "link-inside")
              .error().code == ErrorCode::kDenied);
  }
#endif

  return h.finish("path_boundary");
}
