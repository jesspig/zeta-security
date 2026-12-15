#pragma once

// Output redaction primitive (IF-02). The caller injects the
// full rule set; this library holds no built-in patterns, field
// lists or thresholds (DR-01).
//
// Rule kinds:
//   literal  mask every occurrence of an exact byte string;
//   field    mask the value bound to a named field in JSON
//            (\"name\": \"value\" or \"name\": bare), name=value
//            and name: value text forms;
//   regex    mask every match of an ECMAScript pattern.
// Rules apply in list order, except that all literal rules are
// applied together as one combined pass (earliest start wins,
// longest match wins) at the position of the first literal rule.
// StreamingRedactor applies literal rules incrementally and its
// concatenated output equals one-shot redact_text output.

#include <string>
#include <string_view>
#include <vector>

#include "zeta_security/error.hpp"

namespace zeta::security {

enum class RedactionRuleKind : int { kLiteral = 0, kField, kRegex };

struct RedactionRule {
  RedactionRuleKind kind = RedactionRuleKind::kLiteral;
  // Literal needle, field name, or regex pattern, per kind.
  std::string text;

  static RedactionRule literal(std::string needle) {
    return RedactionRule{RedactionRuleKind::kLiteral, std::move(needle)};
  }
  static RedactionRule field(std::string field_name) {
    return RedactionRule{RedactionRuleKind::kField, std::move(field_name)};
  }
  static RedactionRule regex(std::string pattern) {
    return RedactionRule{RedactionRuleKind::kRegex, std::move(pattern)};
  }
};

struct RedactionOptions {
  std::string mask = "***";
};

// Redact text with the injected rule set. An invalid regex rule
// or an empty mask is kInvalidArgument; error text never echoes
// rule content.
Result<std::string> redact_text(std::string_view text,
                                const std::vector<RedactionRule>& rules,
                                const RedactionOptions& options = {});

// Incremental literal-only redactor. Bytes that could still be
// the prefix of a needle spanning chunk boundaries are held
// back until finish() or a later push resolves them.
class StreamingRedactor {
 public:
  // kInvalidArgument when any rule is not literal or the mask
  // is empty.
  static Result<StreamingRedactor> create(
      const std::vector<RedactionRule>& rules,
      const RedactionOptions& options = {});

  Result<std::string> push(std::string_view chunk);
  // Flush held bytes. Idempotent: later calls return empty.
  Result<std::string> finish();

 private:
  StreamingRedactor(std::vector<std::string> needles, std::string mask);
  std::vector<std::string> needles_;
  std::string mask_;
  std::string buffer_;
  bool finished_ = false;
};

}  // namespace zeta::security
