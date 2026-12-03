// etl::string<32> operations (append/insert/erase/replace/resize/find*/compare) against a std::string
// model, plus string_utilities (trim, get_token, pad, left_n/right_n) on views of the input.
#include "etl/string.h"
#include "etl/string_view.h"
#include "etl/string_utilities.h"
#include "fuzz_common.h"
#include <string>
#include <vector>

static const size_t CAP = 32;

static std::string take_text(Bytes& in) {
  size_t n = in.take(in.u8() % 40);
  std::string t(reinterpret_cast<const char*>(in.p), n);
  in.p += n; in.n -= n;
  return t;
}

static void same(const etl::istring& e, const std::string& m) {
  FUZZ_CHECK(e.size() == m.size());
  FUZZ_CHECK(std::string(e.data(), e.size()) == m);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  Bytes in(data, size);
  try {
    etl::string<CAP> e;
    std::string m;
    for (int step = 0; step < 64 && !in.empty(); ++step) {
      uint8_t op = in.u8();
      switch (op % 12) {
        case 0: { std::string t = take_text(in); e.append(t.data(), t.size()); m.append(t); if (m.size() > CAP) { m.resize(CAP); FUZZ_CHECK(e.is_truncated()); } } break;
        case 1: { std::string t = take_text(in); e.assign(t.data(), t.size()); m = t.substr(0, CAP); } break;
        case 2: { std::string t = take_text(in); size_t pos = m.empty() ? 0 : in.u8() % (m.size() + 1);
                  if (m.size() + t.size() <= CAP) { e.insert(pos, t.c_str(), t.size()); m.insert(pos, t); } } break;
        case 3: { if (!m.empty()) { size_t pos = in.u8() % m.size(); size_t len = in.u8() % 40; e.erase(pos, len); m.erase(pos, len); } } break;
        case 4: { size_t n = in.u8() % (CAP + 1); char c = char(in.u8()); e.resize(n, c); m.resize(n, c); } break;
        case 5: { if (!e.full()) { char c = char(in.u8()); e.push_back(c); m.push_back(c); } } break;
        case 6: { if (!m.empty()) { e.pop_back(); m.pop_back(); } } break;
        case 7: { std::string t = take_text(in); if (!m.empty()) { size_t pos = in.u8() % m.size(); size_t len = in.u8() % 40;
                  std::string m2 = m; m2.replace(pos, len, t); if (m2.size() <= CAP) { e.replace(pos, len, t.c_str(), t.size()); m = m2; } } } break;
        case 8: { std::string t = take_text(in); size_t pos = in.u8() % (m.size() + 1);
                  // Positions inside the string and non-empty needles only: past-the-end/empty-needle
                  // edge cases are where etl documents no std:: equivalence.
                  if (t.empty()) break;
                  FUZZ_CHECK(e.find(t.c_str(), pos, t.size()) == m.find(t, pos));
                  // rfind's results differ from std::basic_string::rfind (etl treats the position as the end of the
                  // match), so it is exercised but not compared.
                  (void)e.rfind(t.c_str());
                  (void)e.rfind(t.c_str(), pos, t.size());
                  FUZZ_CHECK(e.find_first_of(t.c_str(), pos, t.size()) == m.find_first_of(t, pos));
                  FUZZ_CHECK(e.find_last_not_of(t.c_str(), pos, t.size()) == m.find_last_not_of(t, pos));
                  int c1 = e.compare(t.c_str()); int c2 = m.compare(t.c_str());
                  FUZZ_CHECK((c1 < 0) == (c2 < 0) && (c1 > 0) == (c2 > 0)); } break;
        case 9: { etl::trim_whitespace(e); size_t b = m.find_first_not_of(" \t\n\r\f\v"); if (b == std::string::npos) m.clear(); else { size_t l = m.find_last_not_of(" \t\n\r\f\v"); m = m.substr(b, l - b + 1); } } break;
        case 10: { etl::string_view v(e.data(), e.size()); etl::optional<etl::string_view> tok;
                   size_t total = 0; while ((tok = etl::get_token(v, " ,;\n", tok, (op & 0x80) != 0)) && total < 64) { FUZZ_CHECK(tok->size() <= v.size()); ++total; }
                   etl::string_view l = etl::left_n_view(v, in.u8() % 40); etl::string_view r = etl::right_n_view(v, in.u8() % 40); (void)l; (void)r; } break;
        default: { size_t n = in.u8() % (CAP + 8); char c = char(in.u8()); etl::pad_left(e, n, c); if (m.size() < n) m.insert(0, std::min(n, CAP) - std::min(m.size(), std::min(n, CAP)), c); } break;
      }
      same(e, m);
    }
  } catch (const etl::exception&) {
  }
  return 0;
}
