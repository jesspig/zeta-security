#include "zeta_security/outbox.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <random>

#include "zeta_security/atomic_file.hpp"

namespace zeta::security {
namespace {

bool ends_with(std::string_view text, std::string_view suffix) {
  return text.size() >= suffix.size() &&
         text.substr(text.size() - suffix.size()) == suffix;
}

std::string random_hex8() {
  static thread_local std::mt19937_64 rng{
      std::random_device{}() ^
      static_cast<unsigned long long>(
          std::chrono::steady_clock::now().time_since_epoch().count())};
  static constexpr char kHex[] = "0123456789abcdef";
  const unsigned long long value = rng();
  std::string out;
  for (int shift = 28; shift >= 0; shift -= 4) {
    out.push_back(kHex[(value >> shift) & 0xfULL]);
  }
  return out;
}

std::string format_record(const OutboxRecord& record) {
  std::string content = "zeta-outbox 1\n";
  content += std::to_string(record.sequence);
  content.push_back('\n');
  content += record.id;
  content.push_back('\n');
  content += std::to_string(record.payload.size());
  content.push_back('\n');
  content += record.payload;
  return content;
}

bool take_line(const std::string& content, std::size_t& pos, std::string& line) {
  const std::size_t nl = content.find('\n', pos);
  if (nl == std::string::npos) return false;
  line = content.substr(pos, nl - pos);
  pos = nl + 1;
  return true;
}

bool parse_unsigned(const std::string& text, std::uint64_t& out) {
  if (text.empty()) return false;
  std::uint64_t value = 0;
  for (char c : text) {
    if (c < '0' || c > '9') return false;
    value = value * 10 + static_cast<std::uint64_t>(c - '0');
  }
  out = value;
  return true;
}

bool parse_record(const std::string& content, bool withheld,
                  OutboxRecord& out) {
  std::size_t pos = 0;
  std::string magic;
  std::string sequence_text;
  std::string length_text;
  if (!take_line(content, pos, magic) || magic != "zeta-outbox 1") return false;
  if (!take_line(content, pos, sequence_text)) return false;
  if (!take_line(content, pos, out.id) || out.id.empty()) return false;
  if (!take_line(content, pos, length_text)) return false;
  std::uint64_t length = 0;
  if (!parse_unsigned(sequence_text, out.sequence)) return false;
  if (!parse_unsigned(length_text, length)) return false;
  if (content.size() - pos != length) return false;
  out.payload = content.substr(pos);
  out.withheld = withheld;
  return true;
}

bool is_record_name(const std::string& name, bool& withheld) {
  if (ends_with(name, ".record.withheld")) {
    withheld = true;
    return true;
  }
  if (ends_with(name, ".record")) {
    withheld = false;
    return true;
  }
  return false;
}

Result<std::vector<OutboxRecord>> load_records(
    const std::filesystem::path& directory) {
  std::vector<OutboxRecord> records;
  std::error_code ec;
  for (const auto& entry : std::filesystem::directory_iterator(directory, ec)) {
    bool withheld = false;
    const std::string name = entry.path().filename().string();
    if (!is_record_name(name, withheld)) continue;
    if (!entry.is_regular_file(ec) || ec) {
      return make_error(ErrorCode::kCorrupt);
    }
    std::ifstream in(entry.path(), std::ios::binary);
    if (!in) return make_error(ErrorCode::kBackendUnavailable);
    const std::string content((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
    OutboxRecord record;
    if (!parse_record(content, withheld, record)) {
      return make_error(ErrorCode::kCorrupt);
    }
    records.push_back(std::move(record));
  }
  if (ec) return make_error(ErrorCode::kBackendUnavailable, ec.value());
  std::sort(records.begin(), records.end(),
            [](const OutboxRecord& a, const OutboxRecord& b) {
              if (a.sequence != b.sequence) return a.sequence < b.sequence;
              return a.id < b.id;
            });
  return records;
}

std::optional<std::filesystem::path> find_record_file(
    const std::filesystem::path& directory, const std::string& id, bool withheld) {
  const std::filesystem::path candidate =
      directory / (id + (withheld ? ".record.withheld" : ".record"));
  std::error_code ec;
  if (std::filesystem::is_regular_file(candidate, ec)) return candidate;
  return std::nullopt;
}

}  // namespace

const char* commit_outcome_name(CommitOutcome outcome) noexcept {
  switch (outcome) {
    case CommitOutcome::kCommitted: return "committed";
    case CommitOutcome::kNotCommitted: return "not_committed";
    case CommitOutcome::kUnknown: return "unknown_outcome";
  }
  return "unknown_outcome";
}

std::string describe_unknown_outcome(CommitOutcome outcome) {
  switch (outcome) {
    case CommitOutcome::kCommitted: return "committed";
    case CommitOutcome::kNotCommitted: return "not committed";
    case CommitOutcome::kUnknown:
      return "unknown outcome: the operation may or may not have been committed";
  }
  return "unknown outcome: the operation may or may not have been committed";
}

PersistentOutbox::PersistentOutbox(std::filesystem::path directory)
    : directory_(std::move(directory)) {}

Result<PersistentOutbox> PersistentOutbox::open(
    const std::filesystem::path& directory) {
  if (directory.empty()) return make_error(ErrorCode::kInvalidArgument);
  std::error_code ec;
  std::filesystem::create_directories(directory, ec);
  if (ec) return make_error(ErrorCode::kBackendUnavailable, ec.value());
  PersistentOutbox outbox(directory);
  auto loaded = outbox.pending();
  if (!loaded.ok()) return loaded.error();
  auto held = outbox.withheld();
  if (!held.ok()) return held.error();
  return outbox;
}

Result<OutboxRecord> PersistentOutbox::append(std::string_view payload) {
  auto loaded = load_records(directory_);
  if (!loaded.ok()) return loaded.error();
  std::uint64_t next_sequence = 1;
  for (const OutboxRecord& record : loaded.value()) {
    if (record.sequence >= next_sequence) next_sequence = record.sequence + 1;
  }
  OutboxRecord record;
  record.sequence = next_sequence;
  record.id = std::to_string(next_sequence) + "-" + random_hex8();
  record.payload = std::string(payload);
  record.withheld = false;
  const std::string content = format_record(record);
  const auto path = directory_ / (record.id + ".record");
  auto written = atomic_write_file(
      path, std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(content.data()),
                content.size()));
  if (!written.ok()) return written.error();
  return record;
}

Result<std::vector<OutboxRecord>> PersistentOutbox::pending() const {
  auto loaded = load_records(directory_);
  if (!loaded.ok()) return loaded.error();
  std::vector<OutboxRecord> out;
  for (OutboxRecord& record : loaded.value()) {
    if (!record.withheld) out.push_back(std::move(record));
  }
  return out;
}

Result<std::vector<OutboxRecord>> PersistentOutbox::withheld() const {
  auto loaded = load_records(directory_);
  if (!loaded.ok()) return loaded.error();
  std::vector<OutboxRecord> out;
  for (OutboxRecord& record : loaded.value()) {
    if (record.withheld) out.push_back(std::move(record));
  }
  return out;
}

Result<void> PersistentOutbox::withhold(const std::string& id) {
  auto source = find_record_file(directory_, id, false);
  if (!source.has_value()) return make_error(ErrorCode::kNotFound);
  std::filesystem::path withheld_path = *source;
  withheld_path += ".withheld";
  std::error_code ec;
  std::filesystem::rename(*source, withheld_path, ec);
  if (ec) return make_error(ErrorCode::kBackendUnavailable, ec.value());
  return Result<void>::success();
}

Result<void> PersistentOutbox::compensate(const std::string& id) {
  std::optional<std::filesystem::path> target =
      find_record_file(directory_, id, false);
  if (!target.has_value()) target = find_record_file(directory_, id, true);
  if (!target.has_value()) return make_error(ErrorCode::kNotFound);
  std::error_code ec;
  if (!std::filesystem::remove(*target, ec) || ec) {
    return make_error(ErrorCode::kBackendUnavailable, ec.value());
  }
  return Result<void>::success();
}

Result<std::size_t> PersistentOutbox::dispatch(const OutboxHandler& handler) {
  if (!handler) return make_error(ErrorCode::kInvalidArgument);
  auto pending = this->pending();
  if (!pending.ok()) return pending.error();
  std::size_t dispatched = 0;
  for (const OutboxRecord& record : pending.value()) {
    bool delivered = false;
    try {
      delivered = handler(record);
    } catch (...) {
      return make_error(ErrorCode::kHookFailed);
    }
    if (!delivered) break;
    auto removed = compensate(record.id);
    if (!removed.ok()) return removed.error();
    ++dispatched;
  }
  return dispatched;
}

}  // namespace zeta::security
