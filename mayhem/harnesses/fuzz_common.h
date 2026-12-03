// Small byte consumer shared by the ETL harnesses.
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

struct Bytes {
  const uint8_t* p;
  size_t n;
  Bytes(const uint8_t* d, size_t s) : p(d), n(s) {}
  bool empty() const { return n == 0; }
  uint8_t u8() { if (!n) return 0; uint8_t v = *p++; --n; return v; }
  uint16_t u16() { return uint16_t(u8() | (uint16_t(u8()) << 8)); }
  uint32_t u32() { return uint32_t(u16() | (uint32_t(u16()) << 16)); }
  uint64_t u64() { return uint64_t(u32() | (uint64_t(u32()) << 32)); }
  size_t take(size_t want) { return want < n ? want : n; }
};

#define FUZZ_CHECK(c) do { if (!(c)) { __builtin_trap(); } } while (0)
