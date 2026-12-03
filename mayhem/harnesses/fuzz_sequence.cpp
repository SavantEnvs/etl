// Sequence containers at their capacity limits: etl::vector, deque, list, forward_list,
// circular_buffer, each driven by an op stream and compared with its std:: counterpart.
#include "etl/vector.h"
#include "etl/deque.h"
#include "etl/list.h"
#include "etl/forward_list.h"
#include "etl/circular_buffer.h"
#include "fuzz_common.h"
#include <deque>
#include <list>
#include <vector>
#include <algorithm>

static const size_t CAP = 16;

template <typename E, typename M>
static void same(const E& e, const M& m) {
  FUZZ_CHECK(size_t(std::distance(e.begin(), e.end())) == m.size());
  FUZZ_CHECK(std::equal(e.begin(), e.end(), m.begin()));
}

template <typename E>
static void run_random_access(Bytes& in) {  // vector, deque
  E e;
  std::deque<int> m;
  for (int step = 0; step < 64 && !in.empty(); ++step) {
    uint8_t op = in.u8();
    int v = in.u8();
    size_t pos = m.empty() ? 0 : v % (m.size() + 1);
    switch (op % 9) {
      case 0: if (m.size() < CAP) { e.push_back(v); m.push_back(v); } break;
      case 1: if (!m.empty()) { e.pop_back(); m.pop_back(); } break;
      case 2: if (m.size() < CAP) { e.insert(e.begin() + pos, v); m.insert(m.begin() + pos, v); } break;
      case 3: if (pos < m.size()) { e.erase(e.begin() + pos); m.erase(m.begin() + pos); } break;
      case 4: { size_t n = v % (CAP + 1); e.resize(n, op); m.resize(n, op); } break;
      case 5: { size_t n = v % (CAP + 1); e.assign(n, op); m.assign(n, op); } break;
      case 6: { size_t n = in.u8() % 4; if (m.size() + n <= CAP) { e.insert(e.begin() + pos, n, v); m.insert(m.begin() + pos, n, v); } } break;
      case 7: { size_t last = pos + in.u8() % 4; if (last > m.size()) last = m.size(); e.erase(e.begin() + pos, e.begin() + last); m.erase(m.begin() + pos, m.begin() + last); } break;
      default: { E c(e); e = c; std::reverse(e.begin(), e.end()); std::reverse(m.begin(), m.end()); } break;
    }
    same(e, m);
    if (!m.empty()) { FUZZ_CHECK(e.front() == m.front()); FUZZ_CHECK(e.back() == m.back()); FUZZ_CHECK(e[m.size() / 2] == m[m.size() / 2]); }
  }
}

static void run_list(Bytes& in) {
  etl::list<int, CAP> e;
  etl::list<int, CAP> other;
  std::list<int> m;
  std::list<int> mo;
  for (int step = 0; step < 64 && !in.empty(); ++step) {
    uint8_t op = in.u8();
    int v = in.u8();
    switch (op % 10) {
      case 0: if (m.size() < CAP) { e.push_back(v); m.push_back(v); } break;
      case 1: if (m.size() < CAP) { e.push_front(v); m.push_front(v); } break;
      case 2: if (!m.empty()) { e.pop_front(); m.pop_front(); } break;
      case 3: e.sort(); m.sort(); break;
      case 4: e.unique(); m.unique(); break;
      case 5: e.remove(v % 8); m.remove(v % 8); break;
      case 6: e.reverse(); m.reverse(); break;
      case 7: if (mo.size() < CAP) { other.push_back(v); mo.push_back(v); } break;
      case 8: if (m.size() + mo.size() <= CAP) { e.splice(e.begin(), other); m.splice(m.begin(), mo); } break;
      default: if (m.size() + mo.size() <= CAP) { e.sort(); other.sort(); m.sort(); mo.sort(); e.merge(other); m.merge(mo); } break;
    }
    same(e, m);
    same(other, mo);
  }
}

static void run_forward_list(Bytes& in) {
  etl::forward_list<int, CAP> e;
  std::list<int> m;
  for (int step = 0; step < 64 && !in.empty(); ++step) {
    uint8_t op = in.u8();
    int v = in.u8();
    switch (op % 6) {
      case 0: if (m.size() < CAP) { e.push_front(v); m.push_front(v); } break;
      case 1: if (!m.empty()) { e.pop_front(); m.pop_front(); } break;
      case 2: e.sort(); m.sort(); break;
      case 3: e.unique(); m.unique(); break;
      case 4: e.reverse(); m.reverse(); break;
      default: if (m.size() < CAP && !m.empty()) { e.insert_after(e.begin(), v); m.insert(std::next(m.begin()), v); } break;
    }
    same(e, m);
  }
}

static void run_circular(Bytes& in) {
  etl::circular_buffer<int, CAP> e;
  std::deque<int> m;
  for (int step = 0; step < 64 && !in.empty(); ++step) {
    uint8_t op = in.u8();
    int v = in.u8();
    switch (op % 4) {
      case 0: case 1: e.push(v); m.push_back(v); if (m.size() > CAP) m.pop_front(); break;
      case 2: if (!m.empty()) { e.pop(); m.pop_front(); } break;
      default: { size_t n = v % (CAP + 1); if (n > m.size()) n = m.size(); e.pop(n); m.erase(m.begin(), m.begin() + n); } break;
    }
    same(e, m);
    if (!m.empty()) { FUZZ_CHECK(e.front() == m.front()); FUZZ_CHECK(e.back() == m.back()); FUZZ_CHECK(e[m.size() - 1] == m[m.size() - 1]); }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return 0;
  Bytes in(data, size);
  uint8_t sel = in.u8();
  try {
    switch (sel % 5) {
      case 0: run_random_access<etl::vector<int, CAP> >(in); break;
      case 1: run_random_access<etl::deque<int, CAP> >(in); break;
      case 2: run_list(in); break;
      case 3: run_forward_list(in); break;
      default: run_circular(in); break;
    }
  } catch (const etl::exception&) {
  }
  return 0;
}
