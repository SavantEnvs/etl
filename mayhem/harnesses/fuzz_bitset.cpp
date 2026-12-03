// etl::bitset::from_string (single-element and multi-element storage) and the bit operations that
// follow, compared bit for bit against std::bitset built from the same text.
#include "etl/bitset.h"
#include "fuzz_common.h"
#include <bitset>
#include <string>

template <size_t N, typename TElement>
static void check(const std::string& text, Bytes ops) {
  etl::bitset<N, TElement> e;
  e.from_string(text.c_str());
  std::bitset<N> s(text);
  for (int step = 0; step < 16 && !ops.empty(); ++step) {
    uint8_t op = ops.u8();
    size_t pos = ops.u8() % (N + 8);
    switch (op % 8) {
      case 0: e <<= pos; s <<= pos; break;
      case 1: e >>= pos; s >>= pos; break;
      case 2: e.flip(); s.flip(); break;
      case 3: if (pos < N) { e.set(pos); s.set(pos); } break;
      case 4: if (pos < N) { e.reset(pos); s.reset(pos); } break;
      case 5: if (pos < N) { e.flip(pos); s.flip(pos); } break;
      case 6: { etl::bitset<N, TElement> o; o.from_string(text.c_str()); e ^= o; s ^= std::bitset<N>(text); } break;
      default: { (void)e.find_first(true); (void)e.find_next(false, pos % N); } break;
    }
    FUZZ_CHECK(e.count() == s.count());
    FUZZ_CHECK(e.any() == s.any());
    for (size_t i = 0; i < N; ++i) FUZZ_CHECK(e.test(i) == s.test(i));
  }
  for (size_t i = 0; i < N; ++i) FUZZ_CHECK(e.test(i) == s.test(i));
  FUZZ_CHECK(e.count() == s.count());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return 0;
  Bytes in(data, size);
  uint8_t sel = in.u8();
  size_t len = in.u8() % 140;  // text length, may be 0 (empty string)
  std::string text;
  for (size_t i = 0; i < len && !in.empty(); ++i) text.push_back((in.u8() & 1) ? '1' : '0');
  try {
    switch (sel % 8) {
      case 0: check<7, uint8_t>(text, in); break;
      case 1: check<8, uint8_t>(text, in); break;
      case 2: check<32, uint32_t>(text, in); break;
      case 3: check<64, uint64_t>(text, in); break;
      case 4: check<13, uint16_t>(text, in); break;
      case 5: check<70, uint8_t>(text, in); break;
      case 6: check<129, uint32_t>(text, in); break;
      default: check<70, uint64_t>(text, in); break;
    }
  } catch (const etl::exception&) {
  }
  return 0;
}
