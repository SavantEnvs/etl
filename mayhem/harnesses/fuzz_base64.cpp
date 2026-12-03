// etl::base64_*_decoder (all six RFC variants) fed in chunks, then an encoder->decoder round trip.
#include "etl/base64_decoder.h"
#include "etl/base64_encoder.h"
#include "fuzz_common.h"
#include <vector>

template <typename TDec>
static void decode_chunks(const uint8_t* p, size_t n, size_t chunk) {
  TDec dec;
  size_t off = 0;
  while (off < n) {
    size_t len = chunk < n - off ? chunk : n - off;
    if (!dec.decode(p + off, len)) return;
    off += len;
  }
  dec.flush();
  size_t sum = 0;
  for (const unsigned char* it = dec.begin(); it != dec.end(); ++it) sum += *it;
  (void)sum;
}

template <typename TEnc, typename TDec>
static void round_trip(const uint8_t* p, size_t n) {
  if (n > 48) n = 48;  // encoder buffer below holds the encoding of up to 48 bytes
  TEnc enc;
  if (!enc.encode_final(p, n)) return;
  if (enc.error()) return;
  TDec dec;
  std::vector<char> text(enc.begin(), enc.end());
  if (!dec.decode_final(text.data(), text.size())) FUZZ_CHECK(false);
  FUZZ_CHECK(!dec.error());
  FUZZ_CHECK(dec.size() == n);
  FUZZ_CHECK(n == 0 || memcmp(dec.begin(), p, n) == 0);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return 0;
  uint8_t sel = data[0];
  size_t chunk = (data[1] % 32) + 1;
  std::vector<uint8_t> buf(data + 2, data + size);
  const uint8_t* p = buf.data();
  size_t n = buf.size();
  try {
    switch (sel % 6) {
      case 0: decode_chunks<etl::base64_rfc2152_decoder<16> >(p, n, chunk); break;
      case 1: decode_chunks<etl::base64_rfc3501_decoder<64> >(p, n, chunk); break;
      case 2: decode_chunks<etl::base64_rfc4648_decoder<16> >(p, n, chunk); break;
      case 3: decode_chunks<etl::base64_rfc4648_padding_decoder<64> >(p, n, chunk); break;
      case 4: decode_chunks<etl::base64_rfc4648_url_decoder<16> >(p, n, chunk); break;
      default: decode_chunks<etl::base64_rfc4648_url_padding_decoder<256> >(p, n, chunk); break;
    }
    switch ((sel >> 3) % 6) {
      case 0: round_trip<etl::base64_rfc2152_encoder<128>, etl::base64_rfc2152_decoder<128> >(p, n); break;
      case 1: round_trip<etl::base64_rfc3501_encoder<128>, etl::base64_rfc3501_decoder<128> >(p, n); break;
      case 2: round_trip<etl::base64_rfc4648_encoder<128>, etl::base64_rfc4648_decoder<128> >(p, n); break;
      case 3: round_trip<etl::base64_rfc4648_padding_encoder<128>, etl::base64_rfc4648_padding_decoder<128> >(p, n); break;
      case 4: round_trip<etl::base64_rfc4648_url_encoder<128>, etl::base64_rfc4648_url_decoder<128> >(p, n); break;
      default: round_trip<etl::base64_rfc4648_url_padding_encoder<128>, etl::base64_rfc4648_url_padding_decoder<128> >(p, n); break;
    }
  } catch (const etl::exception&) {
  }
  return 0;
}
