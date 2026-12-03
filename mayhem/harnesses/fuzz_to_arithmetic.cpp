// etl::to_arithmetic: integer parsing in radix 2/8/10/16 for 8..64-bit types and float/double parsing.
#include "etl/to_arithmetic.h"
#include "etl/string_view.h"
#include <vector>
#include <cstdint>
#include <cstddef>

template <typename T>
static void parse_int(etl::string_view v, etl::radix::value_type r) {
  etl::to_arithmetic_result<T> res = etl::to_arithmetic<T>(v, r);
  if (res.has_value()) { volatile T x = res.value(); (void)x; } else { volatile int e = res.error(); (void)e; }
}

template <typename T>
static void parse_fp(etl::string_view v) {
  etl::to_arithmetic_result<T> res = etl::to_arithmetic<T>(v);
  if (res.has_value()) { volatile T x = res.value(); (void)x; }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return 0;
  uint8_t sel = data[0];
  std::vector<char> buf(data + 1, data + size);
  etl::string_view v(buf.data(), buf.size());
  static const etl::radix::value_type radices[4] = {etl::radix::binary, etl::radix::octal, etl::radix::decimal, etl::radix::hexadecimal};
  etl::radix::value_type r = radices[sel & 3];
  try {
    switch ((sel >> 2) % 10) {
      case 0: parse_int<int8_t>(v, r); break;
      case 1: parse_int<uint8_t>(v, r); break;
      case 2: parse_int<int16_t>(v, r); break;
      case 3: parse_int<uint16_t>(v, r); break;
      case 4: parse_int<int32_t>(v, r); break;
      case 5: parse_int<uint32_t>(v, r); break;
      case 6: parse_int<int64_t>(v, r); break;
      case 7: parse_int<uint64_t>(v, r); break;
      case 8: parse_fp<float>(v); break;
      default: parse_fp<double>(v); parse_fp<long double>(v); break;
    }
  } catch (const etl::exception&) {
  }
  return 0;
}
