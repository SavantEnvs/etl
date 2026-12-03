// etl::bip_buffer_spsc_atomic, single-threaded: write_reserve (incl. huge sizes), write_commit,
// read_reserve, read_commit, clear; data must come out in the order it went in (std::deque model).
#include "etl/bip_buffer_spsc_atomic.h"
#include "fuzz_common.h"
#include <deque>
#include <limits>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  Bytes in(data, size);
  etl::bip_buffer_spsc_atomic<uint8_t, 16> bb;
  std::deque<uint8_t> model;
  uint8_t counter = 0;
  try {
    while (!in.empty()) {
      uint8_t op = in.u8();
      uint8_t arg = in.u8();
      switch (op % 6) {
        case 0:
        case 1: {
          size_t want = (op & 0x80) ? std::numeric_limits<size_t>::max() - (arg & 3) : size_t(arg % 20);
          etl::span<uint8_t> s = (op % 6 == 0) ? bb.write_reserve(want) : bb.write_reserve_optimal(arg % 20 + 1);
          size_t commit = s.size() ? (in.u8() % (s.size() + 1)) : 0;
          for (size_t i = 0; i < s.size(); ++i) s[i] = 0xEE;
          for (size_t i = 0; i < commit; ++i) { s[i] = counter; model.push_back(counter); ++counter; }
          bb.write_commit(s.first(commit));
        } break;
        case 2:
        case 3: {
          etl::span<uint8_t> s = bb.read_reserve(arg % 20);
          FUZZ_CHECK(s.size() <= model.size());
          size_t commit = s.size() ? (in.u8() % (s.size() + 1)) : 0;
          for (size_t i = 0; i < commit; ++i) { FUZZ_CHECK(s[i] == model.front()); model.pop_front(); }
          bb.read_commit(s.first(commit));
        } break;
        case 4: bb.clear(); model.clear(); break;
        default: break;
      }
      FUZZ_CHECK(bb.size() == model.size());
      FUZZ_CHECK(bb.empty() == model.empty());
      (void)bb.available();
    }
  } catch (const etl::exception&) {
  }
  return 0;
}
