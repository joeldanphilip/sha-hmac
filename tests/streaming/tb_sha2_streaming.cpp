#include "VmkTbSha2Streaming.h"
#include "verilated.h"

#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

static size_t digest_bytes(unsigned mode) {
  if (mode == 0) return 20U;
  if (mode == 1 || mode == 5) return 28U;
  if (mode == 2 || mode == 6) return 32U;
  if (mode == 3) return 48U;
  return 64U;
}

static void tick(VmkTbSha2Streaming *dut, uint64_t &cycles) {
  dut->CLK = 0;
  dut->eval();
  dut->CLK = 1;
  dut->eval();
  ++cycles;
}

static std::string digest_hex(const VmkTbSha2Streaming *dut, size_t bytes) {
  std::ostringstream os;
  os << std::hex << std::setfill('0');
  for (size_t i = 0; i < bytes; ++i) {
    const size_t word = 15 - i / 4;
    const unsigned shift = 24U - static_cast<unsigned>((i % 4) * 8);
    os << std::setw(2) << ((dut->digest[word] >> shift) & 0xffU);
  }
  return os.str();
}

static void send_word(VmkTbSha2Streaming *dut, uint64_t &cycles,
                      const std::vector<uint8_t> &message, size_t offset,
                      size_t count) {
  uint32_t data = 0;
  for (size_t i = 0; i < count; ++i)
    data |= static_cast<uint32_t>(message[offset + i]) << (24U - 8U * i);
  const uint8_t masks[] = {0, 8, 0xc, 0xe, 0xf};
  unsigned guard = 0;
  while (!dut->inputReady && guard++ < 100000) tick(dut, cycles);
  if (!dut->inputReady) {
    std::cerr << "FAIL inputReady timeout at offset=" << offset
              << " cycles=" << cycles << "\n";
    std::exit(20);
  }
  dut->put_data = data;
  dut->put_mask = masks[count];
  dut->EN_put = 1;
  tick(dut, cycles);
  dut->EN_put = 0;
}

static std::vector<uint8_t> from_hex(const std::string &text) {
  std::vector<uint8_t> bytes;
  if (text == "-") return bytes;
  for (size_t i = 0; i < text.size(); i += 2)
    bytes.push_back(static_cast<uint8_t>(std::stoul(text.substr(i, 2), nullptr, 16)));
  return bytes;
}

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  std::ifstream vectors(argv[1]);
  if (!vectors) return 3;
  VmkTbSha2Streaming *dut = new VmkTbSha2Streaming;
  dut->RST_N = 0;
  dut->EN_start = 0;
  dut->EN_put = 0;
  dut->EN_finish = 0;
  dut->EN_clear = 0;
  uint64_t cycles = 0;
  for (int i = 0; i < 5; ++i) tick(dut, cycles);
  dut->RST_N = 1;

  unsigned count = 0;
  unsigned mode;
  std::string messageText, expected;
  while (vectors >> mode >> messageText >> expected) {
    const auto message = from_hex(messageText);
    // start is legal from SIdle, SDone and SError; never drive it unready.
    if (!dut->RDY_start) {
      std::cerr << "FAIL mode=" << mode << " start not ready\n";
      return 13;
    }
    dut->start_mode = mode;
    dut->start_messageBytes = message.size();
    dut->EN_start = 1;
    tick(dut, cycles);
    dut->EN_start = 0;

    size_t offset = 0;
    // The upstream padder treats a partial mask as the final word.  The
    // stream therefore accepts full words until the one partial final word;
    // backpressure and zero/partial lengths are still exercised here.
    while (message.size() - offset > 4) {
      size_t take = 4;
      send_word(dut, cycles, message, offset, take);
      offset += take;
    }
    if (offset < message.size()) {
      send_word(dut, cycles, message, offset, message.size() - offset);
      offset = message.size();
    }
    dut->EN_finish = 1;
    // Keep finish asserted until the one-word skid buffer has drained.  For
    // an unaligned final word inputReady is intentionally low after the
    // word is accepted, so waiting on inputReady here would deadlock.
    for (unsigned finishGuard = 0;
         finishGuard < 8 && !dut->done && !dut->error; ++finishGuard)
      tick(dut, cycles);
    dut->EN_finish = 0;

    bool complete = false;
    for (unsigned guard = 0; guard < 3000000; ++guard) {
      tick(dut, cycles);
      if (dut->done) { complete = true; break; }
    }
    if (!complete || dut->error) {
      std::cerr << "FAIL mode=" << mode << " length=" << message.size()
                << " completion/error\n";
      return 10;
    }
    if (dut->acceptedBytes != message.size()) {
      std::cerr << "FAIL mode=" << mode << " accepted=" << dut->acceptedBytes
                << " expected=" << message.size() << "\n";
      return 11;
    }
    const std::string actual = digest_hex(dut, digest_bytes(mode));
    if (actual != expected) {
      std::cerr << "FAIL mode=" << mode << " length=" << message.size()
                << "\nexpected " << expected << "\nactual   " << actual << "\n";
      return 12;
    }
    // Alternate vectors leave via clear (SDone -> SIdle, result scrubbed);
    // the others restart directly from SDone.
    bool cleared = false;
    if (count % 2 == 1) {
      if (!dut->RDY_clear) {
        std::cerr << "FAIL mode=" << mode << " clear not ready in SDone\n";
        return 14;
      }
      dut->EN_clear = 1;
      tick(dut, cycles);
      dut->EN_clear = 0;
      tick(dut, cycles);
      bool digestZero = true;
      for (size_t i = 0; i < sizeof(dut->digest) / sizeof(dut->digest[0]); ++i)
        if (dut->digest[i] != 0) digestZero = false;
      if (dut->done || dut->error || dut->busy || dut->acceptedBytes != 0 ||
          !digestZero || dut->RDY_clear || !dut->RDY_start) {
        std::cerr << "FAIL mode=" << mode << " clear did not return to idle\n";
        return 15;
      }
      cleared = true;
    }
    std::cout << "PASS mode=" << mode << " length=" << message.size()
              << " cycles=" << cycles << (cleared ? " clear" : " restart")
              << "\n";
    ++count;
  }
  std::cout << "vectors=" << count << "\n";
  return 0;
}
