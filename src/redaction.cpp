#include "zeta_security/redaction.hpp"

#include <cctype>
#include <optional>
#include <regex>

namespace zeta::security {
namespace {

void append_sv(std::string& out, std::string_view piece) {
  out.append(piece.data(), piece.size());
}

bool is_space(char c) {
  return std::isspace(static_cast<unsigned char>(c)) != 0;
}

bool is_ident_char(char c) {
  const auto u = static_cast<unsigned char>(c);
  return std::isalnum(u) != 0 || c == '_' || c == '-';
}

// One combined literal pass: at the earliest position where any
// needle matches, the longest needle there wins (header rule).
std::string apply_literals(std::string_view text,
                           const std::vector<std::string>& needles,
                           const std::string& mask) {
  std::vector<std::string_view> active;
  for (const std::string& needle : needles) {
    if (!needle.empty()) active.emplace_back(needle);
  }
  if (active.empty()) return std::string(text);
  std::string out;
  out.reserve(text.size());
  std::size_t i = 0;
  while (i < text.size()) {
    std::size_t best_length = 0;
    for (std::size_t pos = i; pos < text.size() && best_length == 0; ++pos) {
      for (std::string_view needle : active) {
        if (needle.size() <= text.size() - pos &&
            text.compare(pos, needle.size(), needle) == 0 &&
            needle.size() > best_length) {
          best_length = needle.size();
        }
      }
      if (best_length > 0) {
        append_sv(out, text.substr(i, pos - i));
        out += mask;
        i = pos + best_length;
      }
    }
    if (best_length == 0) {
      append_sv(out, text.substr(i));
      break;
    }
  }
  return out;
}

bool parse_quoted_token(std::string_view text, std::size_t start,
                        std::size_t& content_begin, std::size_t& content_end,
                        std::size_t& token_end) {
  content_begin = start + 1;
  for (std::size_t j = start + 1; j < text.size(); ++j) {
    if (text[j] == '\\') {
      ++j;
      continue;
    }
    if (text[j] == '"') {
      content_end = j;
      token_end = j + 1;
      return true;
    }
  }
  content_end = text.size();
  token_end = text.size();
  return false;
}

std::string apply_field(std::string_view text, std::string_view field,
                        const std::string& mask) {
  std::string out;
  out.reserve(text.size());
  const std::size_t n = text.size();
  std::size_t i = 0;
  while (i < n) {
    const char c = text[i];
    if (c == '"') {
      std::size_t cb = 0;
      std::size_t ce = 0;
      std::size_t te = 0;
      const bool closed = parse_quoted_token(text, i, cb, ce, te);
      std::size_t after = te;
      while (after < n && is_space(text[after])) ++after;
      const bool is_field = closed && text.substr(cb, ce - cb) == field &&
                            after < n && text[after] == ':';
      if (!is_field) {
        append_sv(out, text.substr(i, te - i));
        i = te;
        continue;
      }
      std::size_t value = after + 1;
      while (value < n && is_space(text[value])) ++value;
      append_sv(out, text.substr(i, value - i));
      if (value < n && text[value] == '"') {
        std::size_t vb = 0;
        std::size_t ve = 0;
        std::size_t vte = 0;
        const bool value_closed =
            parse_quoted_token(text, value, vb, ve, vte);
        out.push_back('"');
        if (ve > vb) out += mask;
        if (value_closed) out.push_back('"');
        i = vte;
      } else {
        std::size_t vend = value;
        while (vend < n && !is_space(text[vend]) && text[vend] != ',' &&
               text[vend] != '}' && text[vend] != ']') {
          ++vend;
        }
        if (vend > value) out += mask;
        i = vend;
      }
      continue;
    }
    if (is_ident_char(c) && (i == 0 || !is_ident_char(text[i - 1]))) {
      std::size_t j = i;
      while (j < n && is_ident_char(text[j])) ++j;
      const std::string_view token = text.substr(i, j - i);
      if (token != field) {
        append_sv(out, token);
        i = j;
        continue;
      }
      std::size_t k = j;
      while (k < n && is_space(text[k])) ++k;
      if (k >= n || (text[k] != '=' && text[k] != ':')) {
        append_sv(out, token);
        i = j;
        continue;
      }
      const char separator = text[k];
      std::size_t value = k + 1;
      if (separator == ':') {
        while (value < n && is_space(text[value])) ++value;
      }
      std::size_t vend = value;
      while (vend < n && !is_space(text[vend]) && text[vend] != ',' &&
             text[vend] != ';' && text[vend] != '&' && text[vend] != '}' &&
             text[vend] != ']' && text[vend] != ')' && text[vend] != '"') {
        ++vend;
      }
      append_sv(out, text.substr(i, value - i));
      if (vend > value) out += mask;
      i = vend;
      continue;
    }
    out.push_back(c);
    ++i;
  }
  return out;
}

std::optional<std::string> apply_regex(std::string_view text,
                                       std::string_view pattern,
                                       const std::string& mask) {
  std::regex expression;
  try {
    expression = std::regex(std::string(pattern));
  } catch (const std::regex_error&) {
    return std::nullopt;
  }
  const std::string source(text);
  std::string out;
  out.reserve(source.size());
  auto current = source.begin();
  const auto end = source.end();
  std::match_results<std::string::const_iterator> match;
  while (std::regex_search(current, end, match, expression)) {
    out.append(current, match[0].first);
    out += mask;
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

std::vector<std::string> literal_needles(
    const std::vector<RedactionRule>& rules) {
  std::vector<std::string> needles;
  for (const RedactionRule& rule : rules) {
    if (rule.kind == RedactionRuleKind::kLiteral && !rule.text.empty()) {
      needles.push_back(rule.text);
    }
  }
  return needles;
}

// Earliest start whose remaining suffix is a proper prefix of
// some needle; bytes before it can never join a future match.
std::size_t hold_start(std::string_view buffer,
                       const std::vector<std::string>& needles) {
  for (std::size_t pos = 0; pos < buffer.size(); ++pos) {
    const std::size_t suffix = buffer.size() - pos;
    for (const std::string& needle : needles) {
      if (suffix < needle.size() &&
          needle.compare(0, suffix, buffer.data() + pos, suffix) == 0) {
        return pos;
      }
    }
  }
  return buffer.size();
}

}  // namespace

Result<std::string> redact_text(std::string_view text,
                                const std::vector<RedactionRule>& rules,
                                const RedactionOptions& options) {
  if (options.mask.empty()) return make_error(ErrorCode::kInvalidArgument);
  for (const RedactionRule& rule : rules) {
    if (rule.kind == RedactionRuleKind::kField && rule.text.empty()) {
      return make_error(ErrorCode::kInvalidArgument);
    }
    if (rule.kind == RedactionRuleKind::kRegex && rule.text.empty()) {
      return make_error(ErrorCode::kInvalidArgument);
    }
  }
  std::string current(text);
  bool literals_done = false;
  const std::vector<std::string> needles = literal_needles(rules);
  for (const RedactionRule& rule : rules) {
    switch (rule.kind) {
      case RedactionRuleKind::kLiteral:
        if (!literals_done) {
          current = apply_literals(current, needles, options.mask);
          literals_done = true;
        }
        break;
      case RedactionRuleKind::kField:
        current = apply_field(current, rule.text, options.mask);
        break;
      case RedactionRuleKind::kRegex: {
        auto next = apply_regex(current, rule.text, options.mask);
        if (!next.has_value()) {
          return make_error(ErrorCode::kInvalidArgument);
        }
        current = std::move(*next);
        break;
      }
    }
  }
  return current;
}

StreamingRedactor::StreamingRedactor(std::vector<std::string> needles,
                                     std::string mask)
    : needles_(std::move(needles)), mask_(std::move(mask)) {}

Result<StreamingRedactor> StreamingRedactor::create(
    const std::vector<RedactionRule>& rules,
    const RedactionOptions& options) {
  if (options.mask.empty()) return make_error(ErrorCode::kInvalidArgument);
  for (const RedactionRule& rule : rules) {
    if (rule.kind != RedactionRuleKind::kLiteral) {
      return make_error(ErrorCode::kInvalidArgument);
    }
  }
  return StreamingRedactor(literal_needles(rules), options.mask);
}

Result<std::string> StreamingRedactor::push(std::string_view chunk) {
  if (finished_) return make_error(ErrorCode::kInvalidArgument);
  buffer_.append(chunk.data(), chunk.size());
  if (needles_.empty()) {
    std::string out = std::move(buffer_);
    buffer_.clear();
    return out;
  }
  const std::size_t hold = hold_start(buffer_, needles_);
  std::string out = apply_literals(
      std::string_view(buffer_).substr(0, hold), needles_, mask_);
  buffer_.erase(0, hold);
  return out;
}

Result<std::string> StreamingRedactor::finish() {
  if (finished_) return std::string{};
  finished_ = true;
  std::string out = apply_literals(buffer_, needles_, mask_);
  buffer_.clear();
  return out;
}

}  // namespace zeta::security
