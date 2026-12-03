// Associative containers: etl::map, multimap, set, flat_map, flat_multiset, unordered_map and
// priority_queue, each driven by an op stream and compared with its std:: counterpart.
#include "etl/map.h"
#include "etl/multimap.h"
#include "etl/set.h"
#include "etl/flat_map.h"
#include "etl/flat_multiset.h"
#include "etl/unordered_map.h"
#include "etl/priority_queue.h"
#include "fuzz_common.h"
#include <map>
#include <set>
#include <queue>
#include <algorithm>

static const size_t CAP = 16;

template <typename E, typename M>
static void same_ordered(const E& e, const M& m) {
  FUZZ_CHECK(e.size() == m.size());
  FUZZ_CHECK(std::equal(e.begin(), e.end(), m.begin(), m.end(),
             [](const typename E::value_type& a, const typename M::value_type& b) { return a == b; }));
}

template <typename E, typename M>
static void run_map(Bytes& in) {  // map, flat_map: unique keys
  E e;
  M m;
  for (int step = 0; step < 64 && !in.empty(); ++step) {
    uint8_t op = in.u8();
    int k = in.u8() % 32;
    switch (op % 7) {
      case 0: if (m.size() < CAP || m.count(k)) { e.insert(std::make_pair(k, int(op))); m.insert(std::make_pair(k, int(op))); } break;
      case 1: FUZZ_CHECK(e.erase(k) == m.erase(k)); break;
      case 2: { typename E::iterator it = e.lower_bound(k); typename M::iterator mt = m.lower_bound(k);
                FUZZ_CHECK((it == e.end()) == (mt == m.end())); if (it != e.end()) FUZZ_CHECK(it->first == mt->first);
                it = e.upper_bound(k); mt = m.upper_bound(k); FUZZ_CHECK((it == e.end()) == (mt == m.end())); } break;
      case 3: { typename E::iterator it = e.find(k); FUZZ_CHECK((it == e.end()) == (m.find(k) == m.end())); if (it != e.end()) { e.erase(it); m.erase(k); } } break;
      case 4: { int k2 = k + int(in.u8() % 8); e.erase(e.lower_bound(k), e.lower_bound(k2)); m.erase(m.lower_bound(k), m.lower_bound(k2)); } break;
      case 5: { E c(e); e.clear(); e = c; } break;
      default: if (m.size() < CAP || m.count(k)) { e[k] = op; m[k] = op; } break;
    }
    same_ordered(e, m);
  }
}

static void run_multimap(Bytes& in) {
  etl::multimap<int, int, CAP> e;
  std::multimap<int, int> m;
  for (int step = 0; step < 64 && !in.empty(); ++step) {
    uint8_t op = in.u8();
    int k = in.u8() % 8;
    switch (op % 4) {
      case 0: if (m.size() < CAP) { e.insert(std::make_pair(k, int(op))); m.insert(std::make_pair(k, int(op))); } break;
      case 1: FUZZ_CHECK(e.erase(k) == m.erase(k)); break;
      case 2: FUZZ_CHECK(size_t(std::distance(e.equal_range(k).first, e.equal_range(k).second)) == m.count(k)); break;
      default: { etl::multimap<int, int, CAP>::iterator it = e.find(k); if (it != e.end()) { e.erase(it); m.erase(m.find(k)); } } break;
    }
    FUZZ_CHECK(e.size() == m.size());
    etl::multimap<int, int, CAP>::const_iterator a = e.begin();
    std::multimap<int, int>::const_iterator b = m.begin();
    for (; a != e.end() && b != m.end(); ++a, ++b) FUZZ_CHECK(a->first == b->first);
  }
}

template <typename E, typename M>
static void run_set(Bytes& in) {  // set, flat_multiset
  E e;
  M m;
  for (int step = 0; step < 64 && !in.empty(); ++step) {
    uint8_t op = in.u8();
    int k = in.u8() % 32;
    switch (op % 4) {
      case 0: if (m.size() < CAP) { e.insert(k); m.insert(k); } break;
      case 1: FUZZ_CHECK(e.erase(k) == m.erase(k)); break;
      case 2: FUZZ_CHECK(e.count(k) == m.count(k)); break;
      default: { typename E::iterator it = e.find(k); if (it != e.end()) { e.erase(it); m.erase(m.find(k)); } } break;
    }
    same_ordered(e, m);
  }
}

static void run_unordered(Bytes& in) {
  etl::unordered_map<int, int, CAP, 8> e;
  std::map<int, int> m;
  for (int step = 0; step < 64 && !in.empty(); ++step) {
    uint8_t op = in.u8();
    int k = in.u8() % 64;
    switch (op % 4) {
      case 0: if (m.size() < CAP || m.count(k)) { e.insert(std::make_pair(k, int(op))); m.insert(std::make_pair(k, int(op))); } break;
      case 1: FUZZ_CHECK(e.erase(k) == m.erase(k)); break;
      case 2: { etl::unordered_map<int, int, CAP, 8> c(e); e = c; } break;
      default: { etl::unordered_map<int, int, CAP, 8>::iterator it = e.find(k); FUZZ_CHECK((it == e.end()) == (m.find(k) == m.end())); if (it != e.end()) FUZZ_CHECK(it->second == m[k]); } break;
    }
    FUZZ_CHECK(e.size() == m.size());
    std::map<int, int> seen(e.begin(), e.end());
    FUZZ_CHECK(seen == m);
  }
}

static void run_priority_queue(Bytes& in) {
  etl::priority_queue<int, CAP> e;
  std::priority_queue<int> m;
  for (int step = 0; step < 64 && !in.empty(); ++step) {
    uint8_t op = in.u8();
    int v = in.u8();
    if ((op & 1) && m.size() < CAP) { e.push(v); m.push(v); }
    else if (!m.empty()) { e.pop(); m.pop(); }
    FUZZ_CHECK(e.size() == m.size());
    if (!m.empty()) FUZZ_CHECK(e.top() == m.top());
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return 0;
  Bytes in(data, size);
  uint8_t sel = in.u8();
  try {
    switch (sel % 7) {
      case 0: run_map<etl::map<int, int, CAP>, std::map<int, int> >(in); break;
      case 1: run_map<etl::flat_map<int, int, CAP>, std::map<int, int> >(in); break;
      case 2: run_multimap(in); break;
      case 3: run_set<etl::set<int, CAP>, std::set<int> >(in); break;
      case 4: run_set<etl::flat_multiset<int, CAP>, std::multiset<int> >(in); break;
      case 5: run_unordered(in); break;
      default: run_priority_queue(in); break;
    }
  } catch (const etl::exception&) {
  }
  return 0;
}
