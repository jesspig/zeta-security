#include <string>
#include <string_view>

#include "test_harness.hpp"
#include "zeta_security/redaction.hpp"

namespace {
using zeta::security::ErrorCode;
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

  // Literal rule: every occurrence is replaced, other text passes.
  CHECK(h, run("token=abc123 ok abc123", {R::literal("abc123")}) ==
        "token=*** ok ***");
  // No hit: text passes through unchanged.
  CHECK(h, run("nothing sensitive here", {R::literal("abc123")}) ==
        "nothing sensitive here");
  // Empty text stays empty; empty rule set is a pass-through.
  CHECK(h, run("", {R::literal("x")}) == "");
  CHECK(h, run("abc", {}) == "abc");
  // Custom replacement and deletion replacement.
  CHECK(h, run("pw=hunter2!", {R::literal("hunter2", "[redacted]")}) ==
        "pw=[redacted]!");
  CHECK(h, run("axbxc", {R::literal("x", "")}) == "abc");
  // Empty literal needle is invalid (documented guard).
  {
    auto bad = zeta::security::redact_text("abc", {R::literal("")});
    CHECK(h, !bad.ok());
    CHECK(h, bad.error().code == ErrorCode::kInvalidArgument);
  }
  // Adjacent and repeated occurrences, occurrence at both ends.
  CHECK(h, run("aa aa", {R::literal("aa")}) == "*** ***");
  CHECK(h, run("aaaa", {R::literal("aa")}) == "******");

  // Sequential semantics (S-02): rules apply one after another in
  // list order; earlier replacements change what later rules see.
  // "ab" with a->*** then ab->*** yields "***b" (not "***").
  CHECK(h, run("ab", {R::literal("a"), R::literal("ab")}) == "***b");
  CHECK(h, run("ab", {R::literal("ab"), R::literal("a")}) == "***");
  CHECK(h, run("a", {R::regex("a", "b"), R::literal("b", "X")}) == "X");
  CHECK(h, run("a", {R::literal("b", "X"), R::regex("a", "b")}) == "b");

  // Regex rule: whole-match replacement and forced global scan.
  CHECK(h, run("ab12cd34ef", {R::regex("[0-9]+", "<n>")}) ==
        "ab<n>cd<n>ef");
  // Regex replacement backfill: $1/$2 groups, $& whole match, $$.
  CHECK(h, run("alpha-beta", {R::regex("(alpha)-(beta)", "$2-$1")}) ==
        "beta-alpha");
  CHECK(h, run("xy", {R::regex("(x)(y)", "$&$2$1")}) == "xyyx");
  CHECK(h, run("x", {R::regex("x", "$$5")}) == "$5");
  // Backfill of a non-participating group expands to empty; an
  // out-of-range group reference stays literal.
  CHECK(h, run("a", {R::regex("(a)(b)?", "<$2>")}) == "<>");
  CHECK(h, run("a", {R::regex("(a)", "$3")}) == "$3");
  // Empty-capable regex matches empty at every position (JS-like).
  CHECK(h, run("ab", {R::regex("x*", "*")}) == "*a*b*");
  CHECK(h, run("ab", {R::regex("", "*")}) == "*a*b*");
  // Invalid regex: structured error, pattern text stays out of it.
  {
    const std::string bad_pattern = "([unclosed-secret-pattern";
    auto result = zeta::security::redact_text("some text",
                                              {R::regex(bad_pattern, "***")});
    CHECK(h, !result.ok());
    CHECK(h, result.error().code == ErrorCode::kInvalidArgument);
    CHECK(h, !contains(result.error().message(), bad_pattern));
    CHECK(h, !contains(result.error().message(), "unclosed-secret"));
  }

  // Field masking expressed as regex rules with $1 backfill (S-03):
  // the prefix (field name and separator, incl. whitespace) is
  // kept, the value is replaced.
  CHECK(h, run("{\"password\": \"hunter2\", \"user\": \"bob\"}",
               {R::regex("(\"password\"\\s*:\\s*\")[^\"]*\"",
                          "$1***\"")}) ==
        "{\"password\": \"***\", \"user\": \"bob\"}");
  // key=value form, including whitespace after the separator.
  CHECK(h, run("password=hunter2 user=bob",
               {R::regex("(password\\s*=\\s*)[^\\s&,;]+", "$1***")}) ==
        "password=*** user=bob");
  CHECK(h, run("password= hunter2 user=bob",
               {R::regex("(password\\s*=\\s*)[^\\s&,;]+", "$1***")}) ==
        "password= *** user=bob");
  // Empty value: a *-quantified value part still matches empty.
  CHECK(h, run("password= user=bob",
               {R::regex("(password=)\\S*", "$1***")}) ==
        "password=*** user=bob");
  // key: value form.
  CHECK(h, run("password: hunter2, user: bob",
               {R::regex("(password\\s*:\\s*)[^\\s,;]+", "$1***")}) ==
        "password: ***, user: bob");
  // Similar-but-different field names are not matched by the pattern.
  CHECK(h, run("passwords=bob",
               {R::regex("(password\\s*=\\s*)[^\\s&,;]+", "$1***")}) ==
        "passwords=bob");
  // JSON bare value form via regex.
  CHECK(h, run("{\"token\": abc123, \"user\": bob}",
               {R::regex("(\"token\"\\s*:\\s*)[^\\s,}]+" , "$1***")}) ==
        "{\"token\": ***, \"user\": bob}");
  // JSON string value containing an escaped quote.
  CHECK(h, run("{\"password\": \"a\\\"b\"}",
               {R::regex("\"password\"\\s*:\\s*\"(?:\\\\.|[^\"\\\\])*\"",
                          "\"password\":\"***\"")}) ==
        "{\"password\":\"***\"}");

  // Oversize input: a large repeated text is fully processed.
  {
    std::string big;
    big.reserve(1000000);
    for (int i = 0; i < 50000; ++i) big += "leak=canary-9 ";
    auto result = zeta::security::redact_text(big, {R::literal("canary-9")});
    CHECK(h, result.ok());
    CHECK(h, !contains(result.value(), "canary-9"));
  }

  // StreamingRedactor is a NEW API (S-04): literal-only, and its
  // concatenated output must equal one-shot sequential output for
  // every chunking. Matrix over rule sets x chunk sizes x texts.
  {
    struct MatrixCase {
      std::vector<RedactionRule> rules;
      std::string text;
    };
    const std::vector<MatrixCase> cases = {
        {{R::literal("canary-9")}, "prefix-canary-9-suffix and canary-9 again"},
        {{R::literal("a"), R::literal("ab")}, "aab ab ba"},
        {{R::literal("ab"), R::literal("abcd", "[x]")}, "xxabcdyyabzz abcd"},
        {{R::literal("x", "")}, "axbxcxx"},
        {{R::literal("canary-9", "<secret>")}, "canary-9canary-9"},
        {{}, "no rules at all"},
    };
    for (const MatrixCase& c : cases) {
      const std::string expected = run(c.text, c.rules);
      for (std::size_t chunk : {std::size_t{1}, std::size_t{2}, std::size_t{3},
                                std::size_t{5}, std::size_t{64}, std::size_t{1024}}) {
        CHECK(h, stream_all(c.rules, c.text, chunk) == expected);
      }
    }
    // Every two-chunk split for the sequential overlapping case:
    CHECK(h, run("xxabcdyyabzz abcd",
                 {R::literal("ab"), R::literal("abcd", "[x]")}) ==
        "xx***cdyy***zz ***cd");
    const std::vector<RedactionRule> rules = {R::literal("ab"),
                                              R::literal("abcd", "[x]")};
    const std::string text = "xxabcdyyabzz abcd";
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
  }
  // Streaming: trailing partial needle is flushed verbatim (no hit).
  CHECK(h, stream_all({R::literal("canary-9")}, "ends with canar", 3) ==
        "ends with canar");
  // Streaming rejects regex rules and empty needles at creation.
  {
    auto bad_regex = StreamingRedactor::create({R::regex("x", "y")});
    CHECK(h, !bad_regex.ok());
    CHECK(h, bad_regex.error().code == ErrorCode::kInvalidArgument);
    auto bad_empty = StreamingRedactor::create({R::literal("")});
    CHECK(h, !bad_empty.ok());
    CHECK(h, bad_empty.error().code == ErrorCode::kInvalidArgument);
  }
  // Streaming: push after finish fails; finish is idempotent.
  {
    auto created = StreamingRedactor::create({R::literal("canary-9")});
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
