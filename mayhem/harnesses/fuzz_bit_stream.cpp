// etl::bit_stream_reader over the input (read<T>(nbits) incl. nbits==0, skip, restart, both bit
// orders and endiannesses), mirrored onto an etl::bit_stream_writer and read back: the round trip
// must return every value that was read.
#include "etl/bit_stream.h"
#include "fuzz_common.h"
#include <vector>

struct Op { uint8_t type; uint8_t nbits; uint64_t value; };

template <typename T>
static bool do_read(etl::bit_stream_reader& r, uint8_t nbits, uint64_t& out) {
  etl::optional<T> v = etl::read<T>(r, nbits);
  if (!v.has_value()) return false;
  out = static_cast<uint64_t>(v.value());
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return 0;
  Bytes in(data, size);
  uint8_t flags = in.u8();
  uint8_t nops = in.u8() % 32;
  etl::bit_order order = (flags & 1) ? etl::bit_order::lsb_first : etl::bit_order::msb_first;
  etl::endian endian = (flags & 2) ? etl::endian::little : etl::endian::big;
  std::vector<uint8_t> opbytes;
  for (uint8_t i = 0; i < nops && !in.empty(); ++i) opbytes.push_back(in.u8());
  std::vector<char> buf(in.p, in.p + in.n);  // exact-size copy of the stream
  try {
    etl::bit_stream_reader r(buf.data(), buf.size(), order, endian);
    std::vector<Op> done;
    for (size_t i = 0; i < opbytes.size(); ++i) {
      uint8_t ob = opbytes[i];
      uint8_t type = ob & 3;
      uint8_t width = uint8_t(8u << type);           // 8, 16, 32, 64
      uint8_t nbits = uint8_t((ob >> 2) % (width + 1));  // 0..width
      uint64_t v = 0;
      bool ok = false;
      if ((ob >> 2) == 63) { r.skip(nbits); continue; }
      switch (type) {
        case 0: ok = do_read<uint8_t>(r, nbits, v); break;
        case 1: ok = do_read<uint16_t>(r, nbits, v); break;
        case 2: ok = do_read<uint32_t>(r, nbits, v); break;
        default: ok = do_read<uint64_t>(r, nbits, v); break;
      }
      if (!ok) break;
      Op op = {type, nbits, v};
      done.push_back(op);
    }
    (void)r.size_bytes();
    (void)r.size_bits();
    r.restart();
    (void)etl::read<bool>(r);

    std::vector<char> wbuf(buf.size() + 16, 0);
    etl::bit_stream_writer w(wbuf.data(), wbuf.size(), order, etl::bit_stream_writer::callback_type(), endian);
    for (size_t i = 0; i < done.size(); ++i) {
      const Op& op = done[i];
      bool ok = false;
      switch (op.type) {
        case 0: ok = etl::write<uint8_t>(w, uint8_t(op.value), op.nbits); break;
        case 1: ok = etl::write<uint16_t>(w, uint16_t(op.value), op.nbits); break;
        case 2: ok = etl::write<uint32_t>(w, uint32_t(op.value), op.nbits); break;
        default: ok = etl::write<uint64_t>(w, uint64_t(op.value), op.nbits); break;
      }
      FUZZ_CHECK(ok);
    }
    etl::bit_stream_reader rb(wbuf.data(), w.size_bytes(), order, endian);
    for (size_t i = 0; i < done.size(); ++i) {
      const Op& op = done[i];
      uint64_t v = 0;
      bool ok = false;
      switch (op.type) {
        case 0: ok = do_read<uint8_t>(rb, op.nbits, v); break;
        case 1: ok = do_read<uint16_t>(rb, op.nbits, v); break;
        case 2: ok = do_read<uint32_t>(rb, op.nbits, v); break;
        default: ok = do_read<uint64_t>(rb, op.nbits, v); break;
      }
      FUZZ_CHECK(ok);
      FUZZ_CHECK(v == op.value);
    }
  } catch (const etl::exception&) {
  }
  return 0;
}
