#include <string>
#include <string_view>

#include "test_harness.hpp"
#include "zeta_security/redaction.hpp"

namespace {
using zeta::security::ErrorCode;
using zeta::security::RedactionOptions;
using zeta::security::RedactionRule;
using zeta::security::StreamingRedactor;
using namespace zeta::security::test_support;

std::string run(std::string_view text,
                const std::vector<RedactionRule>& rules) {
  auto result = zeta::security::redact_text(text, rules);
  return result.ok() ? result.value() : std::string("<error>");
}

std::string stream_all(const std::vector<RedactionRule>& rules,
                       std::string_view text, std::size_t chunk_size) {
  auto created = StreamingRedactor::create(rules);
  if (!created.ok()) return "<create-error>";
  auto stream = std::move(created).value();
  std::string out;
  for (std::size_t i = 0; i < text.size(); i += chunk_size) {
    auto piece = stream.push(text.substr(i, chunk_size));
    if (!piece.ok()) return "<push-error>";
    out += piece.value();
  }
  auto tail = stream.finish();
  if (!tail.ok()) return "<finish-error>";
  out += tail.value();
  return out;
}
}  // namespace

int main() {
  Harness h;
  using R = RedactionRule;

  // Literal rule: every occurrence is masked, other text passes.
  CHECK(h, run("token=abc123 ok abc123", {R::literal("abc123")}) ==
        "token=*** ok ***");
  // No hit: text passes through unchanged.
  CHECK(h, run("nothing sensitive here", {R::literal("abc123")}) ==
        "nothing sensitive here");
  // Empty text stays empty; empty needle rule is ignored.
  CHECK(h, run("", {R::literal("x")}) == "");
  CHECK(h, run("abc", {R::literal("")}) == "abc");
  // Empty rule set is a pass-through.
  CHECK(h, run("abc", {}) == "abc");
  // Custom mask replaces the default.
  {
    RedactionOptions options;
    options.mask = "[redacted]";
    auto result = zeta::security::redact_text("pw=hunter2!",
                                              {R::literal("hunter2")},
                                              options);
    CHECK(h, result.ok() && result.value() == "pw=[redacted]!");
  }
  // Adjacent and repeated occurrences, occurrence at both ends.
  CHECK(h, run("aa aa", {R::literal("aa")}) == "*** ***");
  CHECK(h, run("aaaa", {R::literal("aa")}) == "******");
  // Multiple literal rules combine (earliest start, longest win).
  CHECK(h, run("abcd", {R::literal("ab"), R::literal("abcd")}) ==
        "***");
  CHECK(h, run("abcd", {R::literal("abcd"), R::literal("ab")}) ==
        "***");
  CHECK(h, run("xx secret yy token zz",
               {R::literal("secret"), R::literal("token")}) ==
        "xx *** yy *** zz");

  // Field rule: JSON string value.
  CHECK(h, run("{\"password\": \"hunter2\", \"user\": \"bob\"}",
               {R::field("password")}) ==
        "{\"password\": \"***\", \"user\": \"bob\"}");
  // Field rule: JSON value with escaped quote inside.
  CHECK(h, run("{\"password\": \"a\\\"b\"}", {R::field("password")}) ==
        "{\"password\": \"***\"}");
  // Field rule: key=value form stops at whitespace and separators.
  CHECK(h, run("password=hunter2 user=bob", {R::field("password")}) ==
        "password=*** user=bob");
  CHECK(h, run("password=hunter2&user=bob", {R::field("password")}) ==
        "password=***&user=bob");
  // Field rule: key: value form.
  CHECK(h, run("password: hunter2, user: bob", {R::field("password")}) ==
        "password: ***, user: bob");
  // Field rule: non-matching field names are untouched.
  CHECK(h, run("username=bob", {R::field("password")}) == "username=bob");
  CHECK(h, run("passwords=bob", {R::field("password")}) ==
        "passwords=bob");
  // Field rule with empty value leaves the empty value alone.
  CHECK(h, run("password= user=bob", {R::field("password")}) ==
        "password= user=bob");
  // Field + literal rules compose in list order.
  CHECK(h, run("password=hunter2 note=hunter2",
               {R::field("password"), R::literal("hunter2")}) ==
        "password=*** note=***");

  // Regex rule: whole match is masked.
  CHECK(h, run("card 4111-1111-1111-1111 end",
               {R::regex("[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{4}")}) ==
        "card *** end");
  // Invalid regex: structured error, pattern text stays out of it.
  {
    const std::string bad_pattern = "([unclosed-secret-pattern";
    auto result = zeta::security::redact_text("some text",
                                              {R::regex(bad_pattern)});
    CHECK(h, !result.ok());
    CHECK(h, result.error().code == ErrorCode::kInvalidArgument);
    CHECK(h, !contains(result.error().message(), bad_pattern));
    CHECK(h, !contains(result.error().message(), "unclosed-secret"));
  }

  // Empty mask, empty field name and empty regex are invalid.
  {
    RedactionOptions empty_mask;
    empty_mask.mask = "";
    auto bad_mask = zeta::security::redact_text("abc", {R::literal("a")},
                                                empty_mask);
    CHECK(h, !bad_mask.ok());
    CHECK(h, bad_mask.error().code == ErrorCode::kInvalidArgument);
    auto bad_field = zeta::security::redact_text("abc", {R::field("")});
    CHECK(h, !bad_field.ok());
    CHECK(h, bad_field.error().code == ErrorCode::kInvalidArgument);
    auto bad_regex = zeta::security::redact_text("abc", {R::regex("")});
    CHECK(h, !bad_regex.ok());
    CHECK(h, bad_regex.error().code == ErrorCode::kInvalidArgument);
  }
  // Field rule: JSON bare (unquoted) value form.
  CHECK(h, run("{\"token\": abc123, \"user\": bob}", {R::field("token")}) ==
        "{\"token\": ***, \"user\": bob}");
  // Regex rule with an empty-capable pattern masks empty matches
  // without looping forever.
  CHECK(h, run("ab", {R::regex("x*")}) == "***a***b***");

  // Oversize input: a large repeated text is fully processed.
  {
    std::string big;
    big.reserve(1'000'000);
    for (int i = 0; i < 50'000; ++i) big += "leak=canary-9 ";
    auto result = zeta::security::redact_text(big, {R::literal("canary-9")});
    CHECK(h, result.ok());
    CHECK(h, !contains(result.value(), "canary-9"));
  }

  // Streaming: chunked output equals one-shot output for every
  // split point of a text containing a literal secret, including
  // byte-at-a-time feeding.
  {
    const std::string text = "prefix-canary-9-suffix and canary-9 again";
    const std::vector<RedactionRule> rules = {R::literal("canary-9")};
    const std::string expected = run(text, rules);

    for (std::size_t split = 0; split <= text.size(); ++split) {
      auto created = StreamingRedactor::create(rules);
      CHECK(h, created.ok());
      auto stream = std::move(created).value();
      std::string joined;
      auto p1 = stream.push(text.substr(0, split));
      auto p2 = stream.push(text.substr(split));
      auto fin = stream.finish();
      CHECK(h, p1.ok() && p2.ok() && fin.ok());
      joined += p1.value() + p2.value() + fin.value();
      CHECK(h, joined == expected);
    }
    CHECK(h, stream_all(rules, text, 1) == expected);
    CHECK(h, stream_all(rules, text, 5) == expected);
    CHECK(h, stream_all(rules, text, 1024) == expected);
  }
  // Streaming with two needles of different lengths: every
  // two-chunk split still equals the one-shot result.
  {
    const std::string text = "xxabcdyyabzz abcd";
    const std::vector<RedactionRule> rules = {R::literal("ab"),
                                              R::literal("abcd")};
    const std::string expected = run(text, rules);
    CHECK(h, expected == "xx***yy***zz ***");
    for (std::size_t split = 0; split <= text.size(); ++split) {
      auto created = StreamingRedactor::create(rules);
      auto stream = std::move(created).value();
      std::string joined;
      auto p1 = stream.push(text.substr(0, split));
      auto p2 = stream.push(text.substr(split));
      auto fin = stream.finish();
      joined += p1.value() + p2.value() + fin.value();
      CHECK(h, joined == expected);
    }
  }
  // Streaming: trailing partial needle is flushed verbatim (no hit).
  CHECK(h, stream_all({R::literal("canary-9")}, "ends with canar", 3) ==
        "ends with canar");
  // Streaming: needle completed only by the final chunk is masked.
  CHECK(h, stream_all({R::literal("canary-9")}, "x canary-9", 2) ==
        "x ***");
  // Streaming rejects non-literal rules at creation time.
  {
    auto bad = StreamingRedactor::create({R::field("password")});
    CHECK(h, !bad.ok());
    CHECK(h, bad.error().code == ErrorCode::kInvalidArgument);
  }
  // Streaming: push after finish fails closed; finish is idempotent.
  {
    auto created =
        StreamingRedactor::create({R::literal("canary-9")});
    CHECK(h, created.ok());
    auto stream = std::move(created).value();
    CHECK(h, stream.push("canary-").ok());
    auto tail = stream.finish();
    CHECK(h, tail.ok() && tail.value() == "canary-");
    CHECK(h, !stream.push("9").ok());
    auto again = stream.finish();
    CHECK(h, again.ok() && again.value().empty());
  }

  return h.finish("redaction");
}
