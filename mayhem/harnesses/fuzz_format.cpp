// etl::vformat_to: the runtime format-string parser (replacement fields, arg ids, fill/align,
// width/precision, nested {}, type specifiers) over a fixed set of typed arguments.
#include "etl/format.h"
#include "etl/string_view.h"
#include <iterator>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  typedef std::back_insert_iterator<std::string> It;
  // Exact-size heap copy so ASan sees any read past the end of the format string.
  std::vector<char> buf(data, data + size);
  int i = -42;
  long long ll = 1234567890123LL;
  double d = 3.14159;
  const char* s = "etl";
  char c = 'x';
  bool b = true;
  unsigned u = 7u;
  float f = -2.5f;
  std::string out;
  try {
    auto args = etl::make_format_args<It>(i, ll, d, s, c, b, u, f);
    etl::vformat_to(It(out), etl::string_view(buf.data(), buf.size()), etl::format_args<It>(args));
  } catch (const etl::exception&) {
  }
  return 0;
}
