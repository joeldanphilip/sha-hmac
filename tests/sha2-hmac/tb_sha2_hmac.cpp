#include "VmkTbSha2Hmac.h"
#include "verilated.h"

#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

static std::vector<uint8_t> from_hex(const std::string &s) {
  std::vector<uint8_t> out;
  if (s == "-") return out;
  for (size_t i = 0; i < s.size(); i += 2)
    out.push_back(static_cast<uint8_t>(std::stoul(s.substr(i, 2), nullptr, 16)));
  return out;
}

static unsigned mode_value(const std::string &mode) {
  if (mode == "sha1") return 0U;
  if (mode == "sha224") return 1U;
  if (mode == "sha256") return 2U;
  if (mode == "sha384") return 3U;
  if (mode == "sha512") return 4U;
  if (mode == "sha512_224") return 5U;
  if (mode == "sha512_256") return 6U;
  return 99U;
}

static size_t digest_bytes(const std::string &mode) {
  if (mode == "sha1") return 20U;
  if (mode == "sha224" || mode == "sha512_224") return 28U;
  if (mode == "sha256" || mode == "sha512_256") return 32U;
  if (mode == "sha384") return 48U;
  return 64U;
}

template <size_t Words>
static void set_wide_bytes(VlWide<Words> &wide, const std::vector<uint8_t> &bytes) {
  for (size_t i = 0; i < Words; ++i) wide[i] = 0;
  for (size_t i = 0; i < bytes.size(); ++i) {
    const size_t word = Words - 1 - i / 4;
    const unsigned shift = 24U - static_cast<unsigned>((i % 4) * 8);
    wide[word] |= static_cast<WData>(bytes[i]) << shift;
  }
}

static void tick(VmkTbSha2Hmac *dut, uint64_t &cycles) {
  dut->CLK = 0;
  dut->eval();
  dut->CLK = 1;
  dut->eval();
  ++cycles;
}

static std::string digest_hex(const VmkTbSha2Hmac *dut, size_t bytes) {
  std::ostringstream os;
  os << std::hex << std::setfill('0');
  for (size_t i = 0; i < bytes; ++i) {
    const size_t word = 15 - i / 4;
    const unsigned shift = 24U - static_cast<unsigned>((i % 4) * 8);
    os << std::setw(2) << ((dut->digest[word] >> shift) & 0xffU);
  }
  return os.str();
}

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  std::ifstream vectors(argv[1]);
  if (!vectors) return 3;
  VmkTbSha2Hmac dut;
  dut.RST_N = 0;
  dut.EN_configure = 0;
  dut.EN_start = 0;
  uint64_t cycles = 0;
  for (int i = 0; i < 5; ++i) tick(&dut, cycles);
  dut.RST_N = 1;

  std::string mode, key_text, message_text, expected;
  unsigned count = 0;
  while (vectors >> mode >> key_text >> message_text >> expected) {
    const auto key = from_hex(key_text);
    const auto message = from_hex(message_text);
    const unsigned mode_bits = mode_value(mode);
    if (mode_bits == 99U) {
      std::cerr << "FAIL unknown mode " << mode << "\n";
      return 9;
    }
    const size_t output_bytes = digest_bytes(mode);

    set_wide_bytes(dut.configure_key, key);
    set_wide_bytes(dut.configure_message, message);
    dut.configure_mode = mode_bits;
    dut.configure_keyBytes = key.size();
    dut.configure_messageBytes = message.size();
    dut.EN_configure = 1;
    tick(&dut, cycles);
    dut.EN_configure = 0;

    const uint64_t start_cycle = cycles;
    dut.EN_start = 1;
    tick(&dut, cycles);
    dut.EN_start = 0;
    bool complete = false;
    for (unsigned guard = 0; guard < 1000000; ++guard) {
      tick(&dut, cycles);
      if (dut.done) { complete = true; break; }
    }
    if (!complete) {
      std::cerr << "FAIL " << mode << " timeout\n";
      return 10;
    }
    if (dut.error) {
      std::cerr << "FAIL " << mode << " unexpected error\n";
      return 11;
    }
    const std::string actual = digest_hex(&dut, output_bytes);
    if (actual != expected) {
      std::cerr << "FAIL " << mode << " key=" << key.size() << " msg=" << message.size()
                << "\nexpected " << expected << "\nactual   " << actual << "\n";
      return 12;
    }
    std::cout << "PASS " << mode << " key=" << key.size() << " msg=" << message.size()
              << " cycles=" << (cycles - start_cycle) << "\n";
    ++count;
  }
  std::cout << "vectors=" << count << "\n";
  return 0;
}
