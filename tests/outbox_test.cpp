#include <stdexcept>
#include <string>
#include <vector>

#include "test_harness.hpp"
#include "zeta_security/outbox.hpp"

namespace {
using namespace zeta::security::test_support;
using zeta::security::ErrorCode;
using zeta::security::OutboxRecord;
using zeta::security::PersistentOutbox;
}  // namespace

int main() {
  Harness h;
  TempDir tmp("outbox");
  const auto dir = tmp.path / "box";

  // Durable vocabulary helpers are fixed strings.
  CHECK(h, std::string(zeta::security::commit_outcome_name(
             zeta::security::CommitOutcome::kCommitted)) == "committed");
  CHECK(h, std::string(zeta::security::commit_outcome_name(
             zeta::security::CommitOutcome::kUnknown)) == "unknown_outcome");
  CHECK(h, zeta::security::describe_unknown_outcome(
             zeta::security::CommitOutcome::kUnknown) ==
        "unknown outcome: the operation may or may not have been committed");
  CHECK(h, zeta::security::kDurableReadyState == "ready");
  CHECK(h, zeta::security::kDurableUnknownOutcomeState == "unknown-outcome");

  // Append and pending order, including newline/NUL payloads.
  // Every .value() below is guarded by its ok() so a failure is a
  // recorded FAIL line, never a dereference abort.
  auto opened_box = PersistentOutbox::open(dir);
  CHECK(h, opened_box.ok());
  if (!opened_box.ok()) {
    return h.finish("outbox");
  }
  PersistentOutbox box = std::move(opened_box).value();
  const std::string tricky("line1\nline2\0tail", 16);
  auto first = box.append("first");
  auto second = box.append(tricky);
  auto third = box.append("third");
  CHECK(h, first.ok());
  CHECK(h, second.ok());
  CHECK(h, third.ok());
  if (first.ok() && second.ok() && third.ok()) {
    CHECK(h, first.value().sequence < second.value().sequence &&
          second.value().sequence < third.value().sequence);
  }
  auto pending = box.pending();
  CHECK(h, pending.ok() && pending.value().size() == 3);
  if (pending.ok() && pending.value().size() == 3) {
    CHECK(h, pending.value()[0].payload == "first");
    CHECK(h, pending.value()[1].payload == tricky);
    CHECK(h, pending.value()[2].payload == "third");
    CHECK(h, !pending.value()[0].withheld);
  }

  // Reopen: records persist; sequence continues from the maximum.
  {
    auto reopened = PersistentOutbox::open(dir);
    CHECK(h, reopened.ok());
    if (reopened.ok()) {
      auto again = reopened.value().pending();
      CHECK(h, again.ok() && again.value().size() == 3);
      auto fourth = reopened.value().append("fourth");
      CHECK(h, fourth.ok());
      if (fourth.ok() && third.ok()) {
        CHECK(h, fourth.value().sequence > third.value().sequence);
      }
      if (fourth.ok()) {
        CHECK(h, reopened.value().compensate(fourth.value().id).ok());
      }
    }
  }

  // Withhold excludes from pending; compensate removes either state.
  {
    auto held = box.pending();
    CHECK(h, held.ok() && held.value().size() >= 2);
    if (held.ok() && held.value().size() >= 2) {
      const std::string mid_id = held.value()[1].id;
      CHECK(h, box.withhold(mid_id).ok());
      auto after = box.pending();
      CHECK(h, after.ok());
      bool still_pending = false;
      if (after.ok()) {
        for (const OutboxRecord& r : after.value()) {
          if (r.id == mid_id) still_pending = true;
        }
      }
      CHECK(h, !still_pending);
      auto held_list = box.withheld();
      CHECK(h, held_list.ok() && held_list.value().size() == 1 &&
            held_list.value()[0].withheld);
      CHECK(h, box.withhold(mid_id).error().code == ErrorCode::kNotFound);
      CHECK(h, box.compensate(mid_id).ok());
      auto held_after = box.withheld();
      CHECK(h, held_after.ok() && held_after.value().empty());
    }
    CHECK(h, box.withhold("no-such-id").error().code == ErrorCode::kNotFound);
    CHECK(h, box.compensate("no-such-id").error().code == ErrorCode::kNotFound);
  }

  // Dispatch: in-order handler calls; success removes, false stops
  // and preserves the remainder; a throw fails closed.
  {
    auto fresh = PersistentOutbox::open(dir);
    CHECK(h, fresh.ok());
    if (fresh.ok()) {
      PersistentOutbox& dispatch_box = fresh.value();
      std::vector<std::string> seen;
      auto dispatched = dispatch_box.dispatch([&](const OutboxRecord& r) {
        seen.push_back(r.payload);
        return seen.size() < 2;
      });
      CHECK(h, dispatched.ok() && dispatched.value() == 1);
      CHECK(h, seen.size() == 2);
      auto left = dispatch_box.pending();
      CHECK(h, left.ok() && left.value().size() == 1 &&
            left.value()[0].payload == "third");
      auto thrown = dispatch_box.dispatch([](const OutboxRecord&) -> bool {
        throw std::runtime_error("handler-boom");
      });
      CHECK(h, !thrown.ok() && thrown.error().code == ErrorCode::kHookFailed);
      auto left_after_throw = dispatch_box.pending();
      CHECK(h, left_after_throw.ok() && left_after_throw.value().size() == 1);
      CHECK(h, dispatch_box.dispatch({}).error().code ==
            ErrorCode::kInvalidArgument);
      auto drained = dispatch_box.dispatch([](const OutboxRecord&) { return true; });
      CHECK(h, drained.ok() && drained.value() == 1);
      auto left_after_drain = dispatch_box.pending();
      CHECK(h, left_after_drain.ok() && left_after_drain.value().empty());
    }
  }

  return h.finish("outbox");
}
