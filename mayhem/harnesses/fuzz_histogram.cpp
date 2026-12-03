// etl::histogram (compile-time and run-time start index) and etl::sparse_histogram: add, copy and
// move construction/assignment, then more adds; counts are compared with a std::map model.
#include "etl/histogram.h"
#include "fuzz_common.h"
#include <map>

template <typename H, typename M>
static void compare(const H& h, const M& m, int start, int n) {
  for (int k = start; k < start + n; ++k) {
    typename M::const_iterator it = m.find(k);
    uint32_t want = it == m.end() ? 0u : it->second;
    FUZZ_CHECK(h[static_cast<typename H::key_type>(k)] == want);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 3) return 0;
  Bytes in(data, size);
  int16_t start = int16_t(in.u16() % 60000 - 30000);
  try {
    etl::histogram<int16_t, uint32_t, 32> rt(start);
    etl::histogram<int16_t, uint32_t, 32, -5> ct;
    etl::sparse_histogram<uint8_t, uint32_t, 16> sp;
    std::map<int, uint32_t> mrt, mct, msp;
    while (!in.empty()) {
      uint8_t op = in.u8();
      uint8_t k = in.u8();
      switch (op % 6) {
        case 0: rt.add(int16_t(start + k % 32)); ++mrt[start + k % 32];
                ct.add(int16_t(-5 + k % 32)); ++mct[-5 + k % 32]; break;
        case 1: if (sp.size() < sp.max_size() || msp.count(k)) { sp.add(k); ++msp[k]; } break;
        case 2: { etl::histogram<int16_t, uint32_t, 32> c(rt); rt = c; etl::histogram<int16_t, uint32_t, 32, -5> cc(ct); ct = cc; } break;
        case 3: { etl::histogram<int16_t, uint32_t, 32> c(etl::move(rt)); rt = etl::move(c); } break;
        case 4: { etl::histogram<int16_t, uint32_t, 32> c(start); c = rt; c.add(int16_t(start + k % 32)); rt = c; ++mrt[start + k % 32]; } break;
        default: { etl::sparse_histogram<uint8_t, uint32_t, 16> c(sp); sp = c; } break;
      }
      compare(rt, mrt, start, 32);
      compare(ct, mct, -5, 32);
      FUZZ_CHECK(sp.size() == msp.size());
      for (std::map<int, uint32_t>::const_iterator it = msp.begin(); it != msp.end(); ++it) FUZZ_CHECK(sp[uint8_t(it->first)].second == it->second);
    }
  } catch (const etl::exception&) {
  }
  return 0;
}
