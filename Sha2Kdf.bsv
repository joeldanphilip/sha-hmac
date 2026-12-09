// Standalone HMAC-based KDF sequencer.
//
// This controller sequences the existing one-engine Sha2Hmac adapter.  It is
// deliberately a block-output interface: each `next` acknowledges one
// digest-sized output block, so the derived key never needs to be buffered in
// the hardware.  Inputs are bounded at the controller boundary and all
// protocol-specific work is done as ordinary HMAC operations.
package Sha2Kdf;

import Sha2Bsv      :: *;
import Sha2Adapters :: *;

typedef enum { KIdle, KConfig, KStart, KWait, KOutput, KDone, KError }
  KdfState deriving (Bits, Eq, FShow);

typedef enum { OpHkdf, OpPbkdf2, OpTlsPrf }
  KdfOp deriving (Bits, Eq, FShow);

typedef enum { PExtract, PHkdfBlock, PPbkdfU1, PPbkdfUi,
               PTlsA, PTlsBlock }
  HmacPurpose deriving (Bits, Eq, FShow);

interface IfcSha2Kdf;
  // HKDF-Extract(salt, IKM) followed by HKDF-Expand(info, L).
  method Action startHkdf(Sha2Mode mode,
                          Bit#(2048) salt, Bit#(16) saltBytes,
                          Bit#(2048) ikm, Bit#(16) ikmBytes,
                          Bit#(2048) info, Bit#(16) infoBytes,
                          Bit#(16) outputBytes);

  // PBKDF2-HMAC(password, salt, iterations, L).
  method Action startPbkdf2(Sha2Mode mode,
                            Bit#(2048) password, Bit#(16) passwordBytes,
                            Bit#(2048) salt, Bit#(16) saltBytes,
                            Bit#(32) iterations, Bit#(16) outputBytes);

  // TLS 1.2 P_hash PRF(secret, label || seed, L).
  method Action startTls12Prf(Sha2Mode mode,
                              Bit#(2048) secret, Bit#(16) secretBytes,
                              Bit#(2048) label, Bit#(16) labelBytes,
                              Bit#(2048) seed, Bit#(16) seedBytes,
                              Bit#(16) outputBytes);

  method Bool busy;
  method Bool blockReady;
  // Acknowledge the currently available output block and advance sequencing.
  method Action next;
  method Bool done;
  method Bool error;
  method Bit#(512) block;
  method Bit#(16) blockBytes;
endinterface

Bit#(16) kdfMaxInput = 16'd256;
Bit#(16) kdfMaxOutput = 16'd16320; // 255 * SHA-512 digest bytes
Bit#(32) kdfMaxIterations = 32'd1000000;

function Bit#(8) byte2048(Bit#(2048) value, Bit#(16) index);
  Bit#(16) shift = 16'd2040 - (index * 8);
  return truncate(value >> shift);
endfunction

function Bit#(2048) putByte2048(Bit#(2048) value, Bit#(16) index,
                                Bit#(8) byteValue);
  return value | (zeroExtend(byteValue) << (16'd2040 - (index * 8)));
endfunction

function Bit#(2048) appendByte2048(Bit#(2048) value, Bit#(16) length,
                                   Bit#(8) byteValue);
  return putByte2048(value, length, byteValue);
endfunction

function Bit#(2048) appendBuffer2048(Bit#(2048) dst, Bit#(16) dstBytes,
                                     Bit#(2048) src, Bit#(16) srcBytes);
  Bit#(2048) result = dst;
  for (Integer i = 0; i < 256; i = i + 1) begin
    if (fromInteger(i) < srcBytes)
      result = putByte2048(result, dstBytes + fromInteger(i),
                           byte2048(src, fromInteger(i)));
  end
  return result;
endfunction

function Bit#(2048) appendDigest2048(Bit#(2048) dst, Bit#(16) dstBytes,
                                     Bit#(512) src, Bit#(16) srcBytes);
  Bit#(2048) result = dst;
  for (Integer i = 0; i < 64; i = i + 1) begin
    if (fromInteger(i) < srcBytes)
      result = putByte2048(result, dstBytes + fromInteger(i),
                           wideByte512(src, fromInteger(i)));
  end
  return result;
endfunction

function Bit#(2048) digestBuffer(Bit#(512) digest);
  return zeroExtend(digest) << 1536;
endfunction

function Bit#(2048) appendInt32BE(Bit#(2048) dst, Bit#(16) dstBytes,
                                  Bit#(32) value);
  Bit#(2048) result = dst;
  result = appendByte2048(result, dstBytes, value[31:24]);
  result = appendByte2048(result, dstBytes + 1, value[23:16]);
  result = appendByte2048(result, dstBytes + 2, value[15:8]);
  result = appendByte2048(result, dstBytes + 3, value[7:0]);
  return result;
endfunction

function Bit#(2048) hkdfMessage(Bit#(1) hasPrevious,
                                Bit#(512) previous,
                                Bit#(2048) info, Bit#(16) infoBytes,
                                Bit#(8) counter, Bit#(16) digestBytes);
  Bit#(2048) result = 0;
  Bit#(16) length = 0;
  if (hasPrevious == 1'b1) begin
    result = appendDigest2048(result, length, previous, digestBytes);
    length = length + digestBytes;
  end
  result = appendBuffer2048(result, length, info, infoBytes);
  length = length + infoBytes;
  result = appendByte2048(result, length, counter);
  return result;
endfunction

function Bit#(2048) pbkdf2Message(Bit#(2048) salt, Bit#(16) saltBytes,
                                  Bit#(32) blockIndex);
  return appendInt32BE(salt, saltBytes, blockIndex);
endfunction

function Bit#(2048) tlsBlockMessage(Bit#(512) a, Bit#(16) digestBytes,
                                    Bit#(2048) seed, Bit#(16) seedBytes);
  Bit#(2048) result = 0;
  result = appendDigest2048(result, 0, a, digestBytes);
  return appendBuffer2048(result, digestBytes, seed, seedBytes);
endfunction

function Bool boundedHmacInput(Bit#(16) bytes);
  return bytes <= kdfMaxInput;
endfunction

(* synthesize *)
module mkSha2Kdf(IfcSha2Kdf);
  IfcSha2Hmac hmac <- mkSha2Hmac;

  Reg#(KdfState) state <- mkReg(KIdle);
  Reg#(KdfOp) opR <- mkReg(OpHkdf);
  Reg#(HmacPurpose) purposeR <- mkReg(PExtract);
  Reg#(Sha2Mode) modeR <- mkReg(Sha256Mode);
  Reg#(Bit#(16)) digestBytesR <- mkReg(32);

  Reg#(Bit#(2048)) hmacKeyR <- mkReg(0);
  Reg#(Bit#(16)) hmacKeyBytesR <- mkReg(0);
  Reg#(Bit#(2048)) hmacMessageR <- mkReg(0);
  Reg#(Bit#(16)) hmacMessageBytesR <- mkReg(0);

  Reg#(Bit#(2048)) infoR <- mkReg(0);
  Reg#(Bit#(16)) infoBytesR <- mkReg(0);
  Reg#(Bit#(2048)) saltR <- mkReg(0);
  Reg#(Bit#(16)) saltBytesR <- mkReg(0);
  Reg#(Bit#(2048)) seedR <- mkReg(0);
  Reg#(Bit#(16)) seedBytesR <- mkReg(0);
  Reg#(Bit#(2048)) fixedKeyR <- mkReg(0);
  Reg#(Bit#(16)) fixedKeyBytesR <- mkReg(0);

  Reg#(Bit#(512)) prkR <- mkReg(0);
  Reg#(Bit#(512)) previousR <- mkReg(0);
  Reg#(Bit#(512)) uR <- mkReg(0);
  Reg#(Bit#(512)) accumulatorR <- mkReg(0);
  Reg#(Bit#(512)) aR <- mkReg(0);
  Reg#(Bit#(512)) blockR <- mkReg(0);

  Reg#(Bit#(8)) hkdfCounterR <- mkReg(1);
  Reg#(Bit#(32)) blockIndexR <- mkReg(1);
  Reg#(Bit#(32)) iterationR <- mkReg(1);
  Reg#(Bit#(32)) iterationTargetR <- mkReg(1);
  Reg#(Bit#(16)) remainingR <- mkReg(0);
  Reg#(Bit#(16)) blockBytesR <- mkReg(0);
  Reg#(Bit#(16)) outputLengthR <- mkReg(0);

  function Bit#(16) outputBlockBytes(Bit#(16) remaining);
    return (remaining < digestBytesR) ? remaining : digestBytesR;
  endfunction

  rule configureHmac (state == KConfig);
    hmac.configure(modeR, hmacKeyR, hmacMessageR,
                   hmacKeyBytesR, hmacMessageBytesR);
    state <= KStart;
  endrule

  rule startHmac (state == KStart);
    hmac.start;
    state <= KWait;
  endrule

  rule waitHmac (state == KWait);
    if (hmac.error) begin
      state <= KError;
    end else if (hmac.done) begin
      case (purposeR)
        PExtract: begin
          prkR <= hmac.digest;
          hmacKeyR <= digestBuffer(hmac.digest);
          hmacKeyBytesR <= digestBytesR;
          hmacMessageR <= hkdfMessage(0, 0, infoR, infoBytesR,
                                      8'd1, digestBytesR);
          hmacMessageBytesR <= infoBytesR + 1;
          hkdfCounterR <= 1;
          purposeR <= PHkdfBlock;
          state <= KConfig;
        end

        PHkdfBlock: begin
          blockR <= hmac.digest;
          blockBytesR <= outputBlockBytes(remainingR);
          state <= KOutput;
        end

        PPbkdfU1: begin
          uR <= hmac.digest;
          accumulatorR <= hmac.digest;
          if (iterationTargetR == 1) begin
            blockR <= hmac.digest;
            blockBytesR <= outputBlockBytes(remainingR);
            state <= KOutput;
          end else begin
            hmacKeyR <= fixedKeyR;
            hmacKeyBytesR <= fixedKeyBytesR;
            hmacMessageR <= digestBuffer(hmac.digest);
            hmacMessageBytesR <= digestBytesR;
            iterationR <= 2;
            purposeR <= PPbkdfUi;
            state <= KConfig;
          end
        end

        PPbkdfUi: begin
          Bit#(512) nextAccumulator = accumulatorR ^ hmac.digest;
          uR <= hmac.digest;
          accumulatorR <= nextAccumulator;
          if (iterationR >= iterationTargetR) begin
            blockR <= nextAccumulator;
            blockBytesR <= outputBlockBytes(remainingR);
            state <= KOutput;
          end else begin
            hmacKeyR <= fixedKeyR;
            hmacKeyBytesR <= fixedKeyBytesR;
            hmacMessageR <= digestBuffer(hmac.digest);
            hmacMessageBytesR <= digestBytesR;
            iterationR <= iterationR + 1;
            state <= KConfig;
          end
        end

        PTlsA: begin
          aR <= hmac.digest;
          hmacKeyR <= fixedKeyR;
          hmacKeyBytesR <= fixedKeyBytesR;
          hmacMessageR <= tlsBlockMessage(hmac.digest, digestBytesR,
                                          seedR, seedBytesR);
          hmacMessageBytesR <= digestBytesR + seedBytesR;
          purposeR <= PTlsBlock;
          state <= KConfig;
        end

        PTlsBlock: begin
          blockR <= hmac.digest;
          blockBytesR <= outputBlockBytes(remainingR);
          state <= KOutput;
        end
      endcase
    end
  endrule

  method Action startHkdf(Sha2Mode mode,
                          Bit#(2048) salt, Bit#(16) saltBytes,
                          Bit#(2048) ikm, Bit#(16) ikmBytes,
                          Bit#(2048) info, Bit#(16) infoBytes,
                          Bit#(16) outputBytes)
    if ((state == KIdle) || (state == KDone) || (state == KError));
    Bit#(16) digestBytes = sha2DigestBytes(mode);
    Bit#(17) infoMessageBytes = zeroExtend(infoBytes) +
                                zeroExtend(digestBytes) + 17'd1;
    Bool valid = boundedHmacInput(saltBytes) &&
                 boundedHmacInput(ikmBytes) &&
                 (infoMessageBytes <= zeroExtend(kdfMaxInput)) &&
                 (outputBytes != 0) &&
                 (outputBytes <= (16'd255 * digestBytes));
    modeR <= mode;
    digestBytesR <= digestBytes;
    infoR <= info;
    infoBytesR <= infoBytes;
    saltR <= salt;
    saltBytesR <= saltBytes;
    outputLengthR <= outputBytes;
    remainingR <= outputBytes;
    opR <= OpHkdf;
    if (valid) begin
      hmacKeyR <= salt;
      hmacKeyBytesR <= saltBytes;
      hmacMessageR <= ikm;
      hmacMessageBytesR <= ikmBytes;
      purposeR <= PExtract;
      state <= KConfig;
    end else state <= KError;
  endmethod

  method Action startPbkdf2(Sha2Mode mode,
                            Bit#(2048) password, Bit#(16) passwordBytes,
                            Bit#(2048) salt, Bit#(16) saltBytes,
                            Bit#(32) iterations, Bit#(16) outputBytes)
    if ((state == KIdle) || (state == KDone) || (state == KError));
    Bit#(16) digestBytes = sha2DigestBytes(mode);
    Bit#(17) saltMessageBytes = zeroExtend(saltBytes) + 17'd4;
    Bool valid = boundedHmacInput(passwordBytes) &&
                 (saltMessageBytes <= zeroExtend(kdfMaxInput)) &&
                 (iterations != 0) && (iterations <= kdfMaxIterations) &&
                 (outputBytes != 0) && (outputBytes <= kdfMaxOutput);
    modeR <= mode;
    digestBytesR <= digestBytes;
    saltR <= salt;
    saltBytesR <= saltBytes;
    fixedKeyR <= password;
    fixedKeyBytesR <= passwordBytes;
    iterationTargetR <= iterations;
    blockIndexR <= 1;
    outputLengthR <= outputBytes;
    remainingR <= outputBytes;
    opR <= OpPbkdf2;
    if (valid) begin
      hmacKeyR <= password;
      hmacKeyBytesR <= passwordBytes;
      hmacMessageR <= pbkdf2Message(salt, saltBytes, 1);
      hmacMessageBytesR <= saltBytes + 4;
      purposeR <= PPbkdfU1;
      state <= KConfig;
    end else state <= KError;
  endmethod

  method Action startTls12Prf(Sha2Mode mode,
                              Bit#(2048) secret, Bit#(16) secretBytes,
                              Bit#(2048) label, Bit#(16) labelBytes,
                              Bit#(2048) seed, Bit#(16) seedBytes,
                              Bit#(16) outputBytes)
    if ((state == KIdle) || (state == KDone) || (state == KError));
    Bit#(16) digestBytes = sha2DigestBytes(mode);
    Bit#(17) combinedBytesWide = zeroExtend(labelBytes) + zeroExtend(seedBytes);
    Bit#(16) combinedBytes = truncate(combinedBytesWide);
    Bit#(2048) combined = 0;
    if (combinedBytesWide <= zeroExtend(kdfMaxInput))
      combined = appendBuffer2048(label, labelBytes, seed, seedBytes);
    Bit#(17) tlsMessageBytes = combinedBytesWide + zeroExtend(digestBytes);
    Bool valid = boundedHmacInput(secretBytes) &&
                 (combinedBytesWide <= zeroExtend(kdfMaxInput)) &&
                 (tlsMessageBytes <= zeroExtend(kdfMaxInput)) &&
                 (outputBytes != 0) && (outputBytes <= kdfMaxOutput);
    modeR <= mode;
    digestBytesR <= digestBytes;
    fixedKeyR <= secret;
    fixedKeyBytesR <= secretBytes;
    seedR <= combined;
    seedBytesR <= combinedBytes;
    outputLengthR <= outputBytes;
    remainingR <= outputBytes;
    blockIndexR <= 1;
    opR <= OpTlsPrf;
    if (valid) begin
      hmacKeyR <= secret;
      hmacKeyBytesR <= secretBytes;
      hmacMessageR <= combined;
      hmacMessageBytesR <= combinedBytes;
      purposeR <= PTlsA;
      state <= KConfig;
    end else state <= KError;
  endmethod

  method Bool busy = (state != KIdle) && (state != KOutput) &&
                     (state != KDone) && (state != KError);
  method Bool blockReady = state == KOutput;

  method Action next if (state == KOutput);
    if (remainingR <= digestBytesR) begin
      remainingR <= 0;
      state <= KDone;
    end else begin
      remainingR <= remainingR - digestBytesR;
      blockIndexR <= blockIndexR + 1;
      if (opR == OpHkdf) begin
        previousR <= blockR;
        hkdfCounterR <= hkdfCounterR + 1;
        hmacKeyR <= digestBuffer(prkR);
        hmacKeyBytesR <= digestBytesR;
        hmacMessageR <= hkdfMessage(1, blockR, infoR, infoBytesR,
                                    hkdfCounterR + 1, digestBytesR);
        hmacMessageBytesR <= digestBytesR + infoBytesR + 1;
        purposeR <= PHkdfBlock;
      end else if (opR == OpPbkdf2) begin
        hmacKeyR <= fixedKeyR;
        hmacKeyBytesR <= fixedKeyBytesR;
        hmacMessageR <= pbkdf2Message(saltR, saltBytesR,
                                      blockIndexR + 1);
        hmacMessageBytesR <= saltBytesR + 4;
        iterationR <= 1;
        purposeR <= PPbkdfU1;
      end else begin
        hmacKeyR <= fixedKeyR;
        hmacKeyBytesR <= fixedKeyBytesR;
        hmacMessageR <= digestBuffer(aR);
        hmacMessageBytesR <= digestBytesR;
        purposeR <= PTlsA;
      end
      state <= KConfig;
    end
  endmethod

  method Bool done = state == KDone;
  method Bool error = state == KError;
  method Bit#(512) block = blockR;
  method Bit#(16) blockBytes = blockBytesR;
endmodule

endpackage
