#include "VmkTbSha2Kdf.h"

#include <cstdint>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

static std::vector<uint8_t> from_hex(const std::string &text) {
  std::vector<uint8_t> bytes;
  if (text == "-") return bytes;
  for (size_t i = 0; i < text.size(); i += 2)
    bytes.push_back(static_cast<uint8_t>(std::stoul(text.substr(i, 2), nullptr, 16)));
  return bytes;
}

template <size_t Words>
static void set_bytes(VlWide<Words> &wide, const std::vector<uint8_t> &bytes) {
  for (size_t i = 0; i < Words; ++i) wide[i] = 0;
  for (size_t i = 0; i < bytes.size(); ++i) {
    const size_t word = Words - 1 - i / 4;
    const unsigned shift = 24U - static_cast<unsigned>((i % 4) * 8);
    wide[word] |= static_cast<WData>(bytes[i]) << shift;
  }
}

static void tick(VmkTbSha2Kdf *dut, uint64_t &cycles) {
  dut->CLK = 0;
  dut->eval();
  dut->CLK = 1;
  dut->eval();
  ++cycles;
}

static std::string output_hex(const VmkTbSha2Kdf *dut, size_t bytes) {
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (size_t i = 0; i < bytes; ++i) {
    const size_t word = 15 - i / 4;
    const unsigned shift = 24U - static_cast<unsigned>((i % 4) * 8);
    out << std::setw(2) << ((dut->block[word] >> shift) & 0xffU);
  }
  return out.str();
}

static void clear_actions(VmkTbSha2Kdf *dut) {
  dut->EN_startHkdf = 0;
  dut->EN_startPbkdf2 = 0;
  dut->EN_startTls12Prf = 0;
  dut->EN_next = 0;
}

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  const std::string operation = argv[1];
  VmkTbSha2Kdf dut;
  dut.RST_N = 0;
  clear_actions(&dut);
  uint64_t cycles = 0;
  for (int i = 0; i < 5; ++i) tick(&dut, cycles);
  dut.RST_N = 1;

  const auto salt = from_hex("000102030405060708090a0b0c");
  const auto ikm = from_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
  const auto info = from_hex("f0f1f2f3f4f5f6f7f8f9");
  const auto password = from_hex("70617373776f7264");
  const auto pbkdf_salt = from_hex("73616c74");
  const auto secret = from_hex(
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
      "202122232425262728292a2b2c2d2e2f");
  const auto label = from_hex("746c7331322074657374206c6162656c");
  const auto seed = from_hex("101112131415161718191a1b1c1d1e1f");

  if (operation == "hkdf") {
    set_bytes(dut.startHkdf_salt, salt);
    set_bytes(dut.startHkdf_ikm, ikm);
    set_bytes(dut.startHkdf_info, info);
    dut.startHkdf_mode = 2; // SHA-256
    dut.startHkdf_saltBytes = salt.size();
    dut.startHkdf_ikmBytes = ikm.size();
    dut.startHkdf_infoBytes = info.size();
    dut.startHkdf_outputBytes = 42;
    dut.EN_startHkdf = 1;
  } else if (operation == "pbkdf2") {
    set_bytes(dut.startPbkdf2_password, password);
    set_bytes(dut.startPbkdf2_salt, pbkdf_salt);
    dut.startPbkdf2_mode = 0; // SHA-1
    dut.startPbkdf2_passwordBytes = password.size();
    dut.startPbkdf2_saltBytes = pbkdf_salt.size();
    dut.startPbkdf2_iterations = 2;
    dut.startPbkdf2_outputBytes = 20;
    dut.EN_startPbkdf2 = 1;
  } else if (operation == "tls") {
    set_bytes(dut.startTls12Prf_secret, secret);
    set_bytes(dut.startTls12Prf_label, label);
    set_bytes(dut.startTls12Prf_seed, seed);
    dut.startTls12Prf_mode = 2; // SHA-256
    dut.startTls12Prf_secretBytes = secret.size();
    dut.startTls12Prf_labelBytes = label.size();
    dut.startTls12Prf_seedBytes = seed.size();
    dut.startTls12Prf_outputBytes = 80;
    dut.EN_startTls12Prf = 1;
  } else {
    return 3;
  }
  tick(&dut, cycles);
  clear_actions(&dut);

  const size_t expected_bytes = operation == "pbkdf2" ? 20 :
                                operation == "hkdf" ? 42 : 80;
  const std::string expected =
      operation == "hkdf" ?
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" :
      operation == "pbkdf2" ?
        "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957" :
        "bbebae9ad894e5563c346877ba368128fddd87c94631c61ecaf712d5da083ef89f8d9ba8078f0a86c9224790f739c1a0486d4cef70291b6fc6d21285028d27ac2a7e67a95975a2492d583f19464831f2";

  std::string actual;
  bool complete = false;
  for (unsigned guard = 0; guard < 2000000; ++guard) {
    tick(&dut, cycles);
    if (dut.error) {
      std::cerr << "FAIL " << operation << " entered error\n";
      return 10;
    }
    if (dut.blockReady) {
      actual += output_hex(&dut, dut.blockBytes);
      dut.EN_next = 1;
      tick(&dut, cycles);
      dut.EN_next = 0;
    }
    if (dut.done) {
      complete = true;
      break;
    }
  }
  if (!complete) {
    std::cerr << "FAIL " << operation << " timeout\n";
    return 11;
  }
  if (actual != expected) {
    std::cerr << "FAIL " << operation << "\nexpected " << expected
              << "\nactual   " << actual << "\n";
    return 12;
  }
  std::cout << "PASS SHA KDF " << operation << " bytes=" << expected_bytes
            << " cycles=" << cycles << "\n";
  return 0;
}
