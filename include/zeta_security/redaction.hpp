#pragma once

// Output redaction primitive (IF-02). The caller injects the
// full rule set; this library holds no built-in patterns or
// field lists (DR-01).
//
// Rule shape: { match, replace }. Rules apply strictly in list
// order, each over the output of the previous one. A literal
// rule replaces every non-overlapping occurrence of its match
// string (split/join semantics). A regex rule scans globally
// (forced global) and expands its replacement per match with
// $-backfill: $$ is a literal $, $& is the whole match, $1..$9
// (and $nn when that group exists) are capture groups - a
// group that did not participate expands to nothing - $` is
// the text before the match and $' the text after it; an
// out-of-range group reference stays literal. Field masking
// is expressed with regex rules using $1 prefix backfill,
// e.g. match "(password\\s*=\\s*)[^\\s&,;]+" replace "$1***".
//
// StreamingRedactor is an additional (new) API beyond the
// one-shot shape: literal rules only, applied as a pipeline
// of per-rule stages so chunked output concatenates to
// exactly the one-shot sequential result at any chunking.

#include <string>
#include <string_view>
#include <vector>

#include "zeta_security/error.hpp"

namespace zeta::security {

struct RedactionRule {
  bool is_regex = false;
  std::string match;
  std::string replace = "***";

  static RedactionRule literal(std::string needle,
                               std::string replacement = "***") {
    return RedactionRule{false, std::move(needle), std::move(replacement)};
  }
  static RedactionRule regex(std::string pattern,
                             std::string replacement = "***") {
    return RedactionRule{true, std::move(pattern), std::move(replacement)};
  }
};

// Redact text with the injected rule set in order. An empty
// literal needle or an invalid regex pattern is
// kInvalidArgument; error text never echoes rule content.
Result<std::string> redact_text(std::string_view text,
                                const std::vector<RedactionRule>& rules);

// Incremental literal-only redactor (new API, see header note).
class StreamingRedactor {
 public:
  // kInvalidArgument when any rule is a regex rule or has an
  // empty literal needle.
  static Result<StreamingRedactor> create(
      const std::vector<RedactionRule>& rules);

  Result<std::string> push(std::string_view chunk);
  // Flush held bytes through every stage. Idempotent: later
  // calls return empty.
  Result<std::string> finish();

 private:
  struct Stage {
    std::string needle;
    std::string replacement;
    std::string buffer;
  };
  explicit StreamingRedactor(std::vector<Stage> stages);
  std::vector<Stage> stages_;
  bool finished_ = false;
};

}  // namespace zeta::security
