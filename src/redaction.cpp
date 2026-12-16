#include "zeta_security/redaction.hpp"

#include <cctype>
#include <optional>
#include <regex>

namespace zeta::security {
namespace {

// Single literal rule: split/join replacement of every
// non-overlapping occurrence, left to right.
std::string apply_literal(std::string_view text, std::string_view needle,
                          const std::string& replacement) {
  if (needle.empty()) return std::string(text);
  std::string out;
  out.reserve(text.size());
  std::size_t pos = 0;
  for (;;) {
    const std::size_t found = text.find(needle, pos);
    if (found == std::string_view::npos) break;
    out.append(text.data() + pos, found - pos);
    out += replacement;
    pos = found + needle.size();
  }
  out.append(text.data() + pos, text.size() - pos);
  return out;
}

using MatchResults = std::match_results<std::string::const_iterator>;

// JS-style substitution expansion for one match ($$, $&, $`, $',
// $n/$nn capture references; out-of-range references stay literal).
std::string expand_replacement(const std::string& replacement,
                               const MatchResults& match,
                               const std::string& source) {
  std::string out;
  const std::size_t group_count = match.size() - 1;
  auto append_group = [&](std::size_t g) {
    if (g < match.size() && match[g].matched) out += match[g].str();
  };
  std::size_t i = 0;
  while (i < replacement.size()) {
    const char c = replacement[i];
    if (c != '$' || i + 1 >= replacement.size()) {
      out.push_back(c);
      ++i;
      continue;
    }
    const char next = replacement[i + 1];
    if (next == '$') {
      out.push_back('$');
      i += 2;
    } else if (next == '&') {
      append_group(0);
      i += 2;
    } else if (next == '`') {
      const auto at = static_cast<std::size_t>(
          std::distance(source.begin(), match[0].first));
      out.append(source.data(), at);
      i += 2;
    } else if (next == '\'') {
      const auto at = static_cast<std::size_t>(
          std::distance(source.begin(), match[0].second));
      out.append(source.data() + at, source.size() - at);
      i += 2;
    } else if (std::isdigit(static_cast<unsigned char>(next)) != 0) {
      const std::size_t first = static_cast<std::size_t>(next - '0');
      bool consumed = false;
      if (i + 2 < replacement.size() &&
          std::isdigit(static_cast<unsigned char>(replacement[i + 2])) != 0) {
        const std::size_t two =
            first * 10 + static_cast<std::size_t>(replacement[i + 2] - '0');
        if (two >= 1 && two <= group_count) {
          append_group(two);
          i += 3;
          consumed = true;
        }
      }
      if (!consumed && first >= 1 && first <= group_count) {
        append_group(first);
        i += 2;
        consumed = true;
      }
      if (!consumed) {
        out.push_back('$');
        ++i;
      }
    } else {
      out.push_back('$');
      ++i;
    }
  }
  return out;
}

std::optional<std::string> apply_regex(std::string_view text,
                                       const std::string& pattern,
                                       const std::string& replacement) {
  std::regex expression;
  try {
    expression = std::regex(pattern);
  } catch (const std::regex_error&) {
    return std::nullopt;
  }
  const std::string source(text);
  std::string out;
  out.reserve(source.size());
  auto current = source.begin();
  const auto end = source.end();
  MatchResults match;
  while (std::regex_search(current, end, match, expression)) {
    out.append(current, match[0].first);
    out += expand_replacement(replacement, match, source);
    if (match[0].first == match[0].second) {
      if (match[0].first == end) break;
      out.push_back(*match[0].first);
      current = match[0].first + 1;
    } else {
      current = match[0].second;
    }
  }
  if (current != end) out.append(current, end);
  return out;
}

// Earliest start whose remaining suffix is a proper prefix of
// the needle; bytes before it can never join a future match.
std::size_t hold_start(std::string_view buffer, std::string_view needle) {
  for (std::size_t pos = 0; pos < buffer.size(); ++pos) {
    const std::size_t suffix = buffer.size() - pos;
    if (suffix < needle.size() &&
        needle.compare(0, suffix, buffer.data() + pos, suffix) == 0) {
      return pos;
    }
  }
  return buffer.size();
}

std::string stage_push(std::string& buffer, const std::string& needle,
                       const std::string& replacement,
                       std::string_view input) {
  buffer.append(input.data(), input.size());
  const std::size_t hold = hold_start(buffer, needle);
  std::string out = apply_literal(buffer.substr(0, hold), needle, replacement);
  buffer.erase(0, hold);
  return out;
}

std::string stage_flush(std::string& buffer, const std::string& needle,
                        const std::string& replacement) {
  std::string out = apply_literal(buffer, needle, replacement);
  buffer.clear();
  return out;
}

}  // namespace

Result<std::string> redact_text(std::string_view text,
                                const std::vector<RedactionRule>& rules) {
  std::string current(text);
  for (const RedactionRule& rule : rules) {
    if (!rule.is_regex) {
      if (rule.match.empty()) return make_error(ErrorCode::kInvalidArgument);
      current = apply_literal(current, rule.match, rule.replace);
    } else {
      auto next = apply_regex(current, rule.match, rule.replace);
      if (!next.has_value()) return make_error(ErrorCode::kInvalidArgument);
      current = std::move(*next);
    }
  }
  return current;
}

StreamingRedactor::StreamingRedactor(std::vector<Stage> stages)
    : stages_(std::move(stages)) {}

Result<StreamingRedactor> StreamingRedactor::create(
    const std::vector<RedactionRule>& rules) {
  std::vector<Stage> stages;
  stages.reserve(rules.size());
  for (const RedactionRule& rule : rules) {
    if (rule.is_regex || rule.match.empty()) {
      return make_error(ErrorCode::kInvalidArgument);
    }
    stages.push_back(Stage{rule.match, rule.replace, ""});
  }
  return StreamingRedactor(std::move(stages));
}

Result<std::string> StreamingRedactor::push(std::string_view chunk) {
  if (finished_) return make_error(ErrorCode::kInvalidArgument);
  std::string current(chunk);
  for (Stage& stage : stages_) {
    current = stage_push(stage.buffer, stage.needle, stage.replacement, current);
  }
  return current;
}

Result<std::string> StreamingRedactor::finish() {
  if (finished_) return std::string{};
  finished_ = true;
  std::string out;
  for (std::size_t i = 0; i < stages_.size(); ++i) {
    std::string current =
        stage_flush(stages_[i].buffer, stages_[i].needle,
                    stages_[i].replacement);
    for (std::size_t j = i + 1; j < stages_.size(); ++j) {
      current = stage_push(stages_[j].buffer, stages_[j].needle,
                           stages_[j].replacement, current);
    }
    out += current;
  }
  return out;
}

}  // namespace zeta::security
