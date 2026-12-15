#pragma once

#include <chrono>
#include <cstddef>
#include <cstdio>
#include <filesystem>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace zeta::security::test_support {

struct Harness {
  int checks = 0;
  int failures = 0;

  void expect(bool condition, const char* expression, int line) {
    ++checks;
    if (!condition) {
      ++failures;
      std::fprintf(stderr, "FAIL line %d: %s\n", line, expression);
    }
  }

  int finish(const char* suite) {
    std::fprintf(stdout, "%s: %d checks, %d failures\n", suite, checks,
                 failures);
    return failures == 0 ? 0 : 1;
  }
};

inline std::vector<std::byte> bytes_of(std::string_view text) {
  std::vector<std::byte> out;
  out.reserve(text.size());
  for (char c : text) {
    out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
  }
  return out;
}

inline std::string string_of(std::span<const std::byte> bytes) {
  std::string out;
  out.reserve(bytes.size());
  for (std::byte b : bytes) {
    out.push_back(static_cast<char>(static_cast<unsigned char>(b)));
  }
  return out;
}

inline bool contains(std::string_view haystack, std::string_view needle) {
  return !needle.empty() && haystack.find(needle) != std::string_view::npos;
}

inline std::filesystem::path make_temp_dir(std::string_view tag) {
  static std::mt19937_64 rng{std::random_device{}() +
                            static_cast<unsigned long long>(
                                std::chrono::steady_clock::now()
                                    .time_since_epoch()
                                    .count())};
  const auto stamp = std::to_string(rng());
  auto dir = std::filesystem::temp_directory_path() /
           ("zeta-security-test-" + std::string(tag) + "-" + stamp);
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  return dir;
}

struct TempDir {
  std::filesystem::path path;
  explicit TempDir(std::string_view tag) : path(make_temp_dir(tag)) {}
  ~TempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
  TempDir(const TempDir&) = delete;
  TempDir& operator=(const TempDir&) = delete;
};

}  // namespace zeta::security::test_support

#define CHECK(harness, condition) \
  (harness).expect(static_cast<bool>(condition), #condition, __LINE__)
