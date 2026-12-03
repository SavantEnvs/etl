// etl::byte_stream_reader over the input (typed reads with endian conversion, span reads, skip),
// with every value written to an etl::byte_stream_writer and read back unchanged.
#include "etl/byte_stream.h"
#include "fuzz_common.h"
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return 0;
  Bytes in(data, size);
  uint8_t flags = in.u8();
  uint8_t nops = in.u8() % 32;
  etl::endian endian = (flags & 1) ? etl::endian::little : etl::endian::big;
  std::vector<uint8_t> ops;
  for (uint8_t i = 0; i < nops && !in.empty(); ++i) ops.push_back(in.u8());
  std::vector<char> buf(in.p, in.p + in.n);
  try {
    etl::byte_stream_reader r(buf.data(), buf.size(), endian);
    std::vector<char> wbuf(buf.size() + 8);
    etl::byte_stream_writer w(wbuf.data(), wbuf.size(), endian);
    std::vector<std::pair<int, uint64_t> > vals;
    for (size_t i = 0; i < ops.size(); ++i) {
      uint8_t op = ops[i];
      switch (op % 8) {
        case 0: { etl::optional<uint8_t> v = r.read<uint8_t>(); if (!v) goto done; FUZZ_CHECK(w.write(*v)); vals.push_back(std::make_pair(0, uint64_t(*v))); } break;
        case 1: { etl::optional<uint16_t> v = r.read<uint16_t>(); if (!v) goto done; FUZZ_CHECK(w.write(*v)); vals.push_back(std::make_pair(1, uint64_t(*v))); } break;
        case 2: { etl::optional<uint32_t> v = r.read<uint32_t>(); if (!v) goto done; FUZZ_CHECK(w.write(*v)); vals.push_back(std::make_pair(2, uint64_t(*v))); } break;
        case 3: { etl::optional<int64_t> v = r.read<int64_t>(); if (!v) goto done; FUZZ_CHECK(w.write(*v)); vals.push_back(std::make_pair(3, uint64_t(*v))); } break;
        case 4: { etl::optional<double> v = r.read<double>(); if (!v) goto done; (void)*v; } break;
        case 5: { etl::optional<float> v = r.read<float>(); if (!v) goto done; (void)*v; } break;
        case 6: { etl::optional<etl::span<const char> > s = r.read<char>(size_t(op >> 3)); if (!s) goto done; volatile size_t n = s->size(); (void)n; } break;
        default: r.skip<uint16_t>(size_t(op >> 3)); break;
      }
      (void)r.available<char>();
      (void)r.used_data();
      (void)r.free_data();
    }
  done:
    {
      etl::byte_stream_reader rb(wbuf.data(), w.size_bytes(), endian);
      for (size_t i = 0; i < vals.size(); ++i) {
        uint64_t got = 0;
        switch (vals[i].first) {
          case 0: { etl::optional<uint8_t> v = rb.read<uint8_t>(); FUZZ_CHECK(v.has_value()); got = *v; } break;
          case 1: { etl::optional<uint16_t> v = rb.read<uint16_t>(); FUZZ_CHECK(v.has_value()); got = *v; } break;
          case 2: { etl::optional<uint32_t> v = rb.read<uint32_t>(); FUZZ_CHECK(v.has_value()); got = *v; } break;
          default: { etl::optional<int64_t> v = rb.read<int64_t>(); FUZZ_CHECK(v.has_value()); got = uint64_t(*v); } break;
        }
        FUZZ_CHECK(got == vals[i].second);
      }
    }
  } catch (const etl::exception&) {
  }
  return 0;
}
