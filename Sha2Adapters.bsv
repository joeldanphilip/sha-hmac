// BSV HMAC adapter for the existing E-island SHA-2 engine.
//
// Inner and outer HMAC passes are serialized through one prim_sha2_32
// instance. The 32-bit input lane is retained for SHA-384/512; those modes
// consume two 32-bit words per 64-bit message word inside the upstream
// multicycle engine.
package Sha2Adapters;

import Sha2Bsv :: *;

typedef enum { HIdle, HKeyStart, HKeyFeed, HKeyFinish, HKeyPartial, HKeyWait,
               HKeyCapture, HInnerStart, HInnerFeed, HInnerFinish, HInnerPartial,
               HInnerWait, HInnerCapture, HOuterStart, HOuterFeed,
               HOuterFinish, HOuterPartial, HOuterWait, HOuterCapture,
               HDone, HError }
  HmacState deriving (Bits, Eq, FShow);

typedef enum { DIdle, DStart, DFeed, DFinish, DPartial, DWait,
               DCapture, DDone, DError }
  DigestState deriving (Bits, Eq, FShow);

interface IfcSha2Digest;
  method Action configure(Sha2Mode mode, Bit#(2048) message,
                          Bit#(16) messageBytes);
  method Action start;
  method Bool busy;
  method Bool done;
  method Bool error;
  method Bit#(512) digest;
  method Bit#(64) cycles;
endinterface

interface IfcSha2Hmac;
  method Action configure(Sha2Mode mode, Bit#(2048) key, Bit#(2048) message,
                          Bit#(16) keyBytes, Bit#(16) messageBytes);
  method Action start;
  method Bool busy;
  method Bool done;
  method Bool error;
  method Bit#(512) digest;
  method Bit#(64) cycles;
endinterface

function Bit#(8) wideByte2048(Bit#(2048) value, Bit#(16) index);
  Bit#(16) shift = 16'd2040 - (index * 8);
  return truncate(value >> shift);
endfunction

function Bit#(8) wideByte512(Bit#(512) value, Bit#(16) index);
  Bit#(16) shift = 16'd504 - (index * 8);
  return truncate(value >> shift);
endfunction

// The upstream prim_sha2 array is packed with word 0 in the least-significant
// slice. Keep the standalone component's external digest in canonical
// big-endian byte order, top-aligned in the 512-bit result bus.
function Bit#(512) canonicalDigest(Bit#(512) raw, Sha2Mode mode);
  Bit#(512) result = 0;
  Bit#(16) words = (mode == Sha1Mode) ? 16'd5 :
                   ((mode == Sha224Mode) || (mode == Sha512_224Mode)) ? 16'd7 :
                   ((mode == Sha384Mode) || (mode == Sha512_256Mode)) ?
                     ((mode == Sha384Mode) ? 16'd6 : 16'd4) : 16'd8;
  for (Integer i = 0; i < 8; i = i + 1) begin
    if (fromInteger(i) < words) begin
      if ((mode == Sha1Mode) || (mode == Sha224Mode) || (mode == Sha256Mode)) begin
        Bit#(32) part = truncate(raw >> fromInteger(i * 64));
        if (mode == Sha1Mode)
          result = result | (zeroExtend(part) << fromInteger(352 + (4-i)*32));
        else if (mode == Sha224Mode)
          result = result | (zeroExtend(part) << fromInteger(288 + (6-i)*32));
        else
          result = result | (zeroExtend(part) << fromInteger(256 + (7-i)*32));
      end else begin
        Bit#(64) part = truncate(raw >> fromInteger(i * 64));
        if (mode == Sha384Mode && i < 6)
          result = result | (zeroExtend(part) << fromInteger(128 + (5-i)*64));
        else if (mode == Sha512_224Mode && i < 3)
          result = result | (zeroExtend(part) << fromInteger(448 - i*64));
        else if (mode == Sha512_224Mode && i == 3)
          result = result | (zeroExtend(part[63:32]) << 288);
        else if (mode == Sha512_256Mode && i < 4)
          result = result | (zeroExtend(part) << fromInteger(256 + (3-i)*64));
        else if (mode == Sha512Mode)
          result = result | (zeroExtend(part) << fromInteger((7-i)*64));
      end
    end
  end
  return result;
endfunction

(* synthesize *)
module mkSha2Digest(IfcSha2Digest);
  IfcPrimSha2_32 core <- mkPrimSha2_32;

  Reg#(DigestState) state <- mkReg(DIdle);
  Reg#(Sha2Mode) modeR <- mkReg(Sha256Mode);
  Reg#(Bit#(2048)) messageR <- mkReg(0);
  Reg#(Bit#(16)) messageBytesR <- mkReg(0);
  Reg#(Bit#(16)) feedWordR <- mkReg(0);
  Reg#(Bit#(16)) coreLengthR <- mkReg(0);
  Reg#(Bit#(64)) cycleR <- mkReg(0);
  Reg#(Bit#(512)) digestR <- mkReg(0);
  Reg#(Bool) errorR <- mkReg(False);

  function Bit#(8) messageByte(Bit#(16) index);
    return wideByte2048(messageR, index);
  endfunction

  function Bit#(32) messageWord(Bit#(16) index, Bit#(16) totalBytes);
    Bit#(32) result = 0;
    for (Integer i = 0; i < 4; i = i + 1) begin
      Bit#(16) offset = index + fromInteger(i);
      if (offset < totalBytes)
        result = result | (zeroExtend(messageByte(offset)) <<
                           fromInteger(24 - i*8));
    end
    return result;
  endfunction

  function Bit#(4) messageMask(Bit#(16) index, Bit#(16) totalBytes);
    Bit#(16) remaining = totalBytes - index;
    if (remaining >= 4) return 4'hf;
    else if (remaining == 3) return 4'he;
    else if (remaining == 2) return 4'hc;
    else if (remaining == 1) return 4'h8;
    else return 0;
  endfunction

  Bit#(1) hashStart = pack(state == DStart);
  Bit#(1) hashProcess = pack(state == DFinish || state == DPartial || state == DWait);
  Bit#(1) fifoValid = pack(state == DFeed || state == DPartial);
  Bit#(16) feedIndex = feedWordR << 2;
  Bit#(32) feedData = messageWord(feedIndex, messageBytesR);
  Bit#(4) feedMask = messageMask(feedIndex, messageBytesR);

  rule driveCore;
    core.drive(fifoValid, {feedData, feedMask}, 1'b0, 0, 1'b1,
               hashStart, 1'b0, 1'b0, sha2ModeBits(modeR), hashProcess,
               zeroExtend(coreLengthR), 0, 0);
  endrule

  rule countCycles (state != DIdle && state != DDone && state != DError);
    cycleR <= cycleR + 1;
  endrule

  rule enterFeed (state == DStart);
    if (messageBytesR == 0) state <= DFinish;
    else state <= DFeed;
  endrule

  rule acceptWord (state == DFeed && core.fifo_ready);
    if (messageBytesR - feedIndex <= 4) begin
      if (messageBytesR - feedIndex < 4) state <= DPartial;
      else begin
        feedWordR <= feedWordR + 1;
        state <= DFinish;
      end
    end else feedWordR <= feedWordR + 1;
  endrule

  rule finish (state == DFinish);
    state <= DWait;
  endrule

  rule capture (state == DPartial || state == DWait);
    if (core.hash_done) state <= DCapture;
  endrule

  rule complete (state == DCapture);
    digestR <= canonicalDigest(core.digest, modeR);
    state <= DDone;
  endrule

  method Action configure(Sha2Mode mode, Bit#(2048) message,
                          Bit#(16) messageBytes);
    if (state == DDone || state == DError) state <= DIdle;
    modeR <= mode;
    messageR <= message;
    messageBytesR <= messageBytes;
  endmethod

  method Action start;
    if (state == DIdle) begin
      if (messageBytesR > 16'd256) begin
        errorR <= True;
        state <= DError;
      end else begin
        coreLengthR <= messageBytesR << 3;
        feedWordR <= 0;
        cycleR <= 0;
        errorR <= False;
        state <= DStart;
      end
    end
  endmethod

  method Bool busy = state != DIdle && state != DDone && state != DError;
  method Bool done = state == DDone;
  method Bool error = errorR || state == DError;
  method Bit#(512) digest = digestR;
  method Bit#(64) cycles = cycleR;
endmodule

(* synthesize *)
module mkSha2Hmac(IfcSha2Hmac);
  IfcPrimSha2_32 core <- mkPrimSha2_32;

  Reg#(HmacState) state <- mkReg(HIdle);
  Reg#(Sha2Mode) modeR <- mkReg(Sha256Mode);
  Reg#(Bit#(2048)) keyR <- mkReg(0);
  Reg#(Bit#(2048)) messageR <- mkReg(0);
  Reg#(Bit#(16)) keyBytesR <- mkReg(0);
  Reg#(Bit#(16)) messageBytesR <- mkReg(0);
  Reg#(Bit#(16)) blockBytesR <- mkReg(0);
  Reg#(Bit#(16)) digestBytesR <- mkReg(0);
  Reg#(Bit#(2048)) normalizedKeyR <- mkReg(0);
  Reg#(Bit#(512)) innerDigestR <- mkReg(0);
  Reg#(Bit#(512)) digestR <- mkReg(0);
  Reg#(Bit#(16)) feedWordR <- mkReg(0);
  Reg#(Bit#(16)) coreLengthR <- mkReg(0);
  Reg#(Bit#(64)) cycleR <- mkReg(0);
  Reg#(Bool) errorR <- mkReg(False);

  Bit#(16) innerLength = blockBytesR + messageBytesR;
  Bit#(16) outerLength = blockBytesR + digestBytesR;

  function Bit#(8) normalizedByte(Bit#(16) index);
    return wideByte2048(normalizedKeyR, index);
  endfunction

  function Bit#(8) sourceByte(Bit#(2) phase, Bit#(16) index);
    Bit#(8) value = 0;
    if (phase == 0) begin
      value = wideByte2048(keyR, index);
    end else if (phase == 1) begin
      if (index < blockBytesR)
        value = normalizedByte(index) ^ 8'h36;
      else if ((index - blockBytesR) < messageBytesR)
        value = wideByte2048(messageR, index - blockBytesR);
    end else begin
      if (index < blockBytesR)
        value = normalizedByte(index) ^ 8'h5c;
      else if ((index - blockBytesR) < digestBytesR)
        value = wideByte512(innerDigestR, index - blockBytesR);
    end
    return value;
  endfunction

  function Bit#(32) sourceWord(Bit#(2) phase, Bit#(16) index,
                               Bit#(16) totalBytes);
    Bit#(32) result = 0;
    for (Integer i = 0; i < 4; i = i + 1) begin
      Bit#(16) offset = index + fromInteger(i);
      if (offset < totalBytes)
        result = result | (zeroExtend(sourceByte(phase, index + fromInteger(i))) <<
                           fromInteger(24 - i*8));
    end
    return result;
  endfunction

  function Bit#(4) sourceMask(Bit#(16) index, Bit#(16) totalBytes);
    Bit#(16) remaining = totalBytes - index;
    if (remaining >= 4) return 4'hf;
    else if (remaining == 3) return 4'he;
    else if (remaining == 2) return 4'hc;
    else if (remaining == 1) return 4'h8;
    else return 0;
  endfunction

  Bit#(1) hashStart = pack(state == HKeyStart || state == HInnerStart ||
                           state == HOuterStart);
  Bit#(1) hashProcess = pack(state == HInnerFinish || state == HOuterFinish ||
                              state == HKeyFinish || state == HKeyPartial ||
                              state == HKeyWait ||
                              state == HInnerPartial || state == HOuterPartial ||
                              state == HInnerWait || state == HOuterWait);
  Bit#(1) fifoValid = pack(state == HKeyFeed || state == HKeyPartial ||
                           state == HInnerFeed || state == HOuterFeed ||
                           state == HInnerPartial || state == HOuterPartial);
  Bit#(2) phase = (state == HKeyFeed || state == HKeyPartial) ? 0 :
                  (state == HInnerFeed || state == HInnerPartial) ? 1 :
                  (state == HOuterFeed || state == HOuterPartial) ? 2 : 0;
  Bit#(16) feedIndex = feedWordR << 2;
  Bit#(16) feedLength = (phase == 0) ? keyBytesR :
                        (phase == 1) ? innerLength : outerLength;
  Bit#(32) feedData = sourceWord(phase, feedIndex, feedLength);
  Bit#(4) feedMask = sourceMask(feedIndex, feedLength);

  rule driveCore;
    core.drive(fifoValid,
               {feedData, feedMask},
               1'b0,
               0,
               1'b1,
               hashStart,
               1'b0,
               1'b0,
               sha2ModeBits(modeR),
               hashProcess,
               zeroExtend(coreLengthR),
               0,
               0);
  endrule

  rule countCycles (state != HIdle && state != HDone && state != HError);
    cycleR <= cycleR + 1;
  endrule

  rule acceptInnerWord (state == HInnerFeed && core.fifo_ready);
    if (innerLength - feedIndex <= 4) begin
      if (innerLength - feedIndex < 4) state <= HInnerPartial;
      else begin
        feedWordR <= feedWordR + 1;
        state <= HInnerFinish;
      end
    end else feedWordR <= feedWordR + 1;
  endrule

  rule acceptKeyWord (state == HKeyFeed && core.fifo_ready);
    if (keyBytesR - feedIndex <= 4) begin
      if (keyBytesR - feedIndex < 4) state <= HKeyPartial;
      else begin
        feedWordR <= feedWordR + 1;
        state <= HKeyFinish;
      end
    end else feedWordR <= feedWordR + 1;
  endrule

  rule enterInnerFeed (state == HInnerStart);
    state <= HInnerFeed;
  endrule

  rule enterKeyFeed (state == HKeyStart);
    state <= HKeyFeed;
  endrule

  rule acceptOuterWord (state == HOuterFeed && core.fifo_ready);
    if (outerLength - feedIndex <= 4) begin
      if (outerLength - feedIndex < 4) state <= HOuterPartial;
      else begin
        feedWordR <= feedWordR + 1;
        state <= HOuterFinish;
      end
    end else feedWordR <= feedWordR + 1;
  endrule

  rule enterOuterFeed (state == HOuterStart);
    state <= HOuterFeed;
  endrule

  rule finishInner (state == HInnerFinish);
    state <= HInnerWait;
  endrule

  rule finishKey (state == HKeyFinish);
    state <= HKeyWait;
  endrule

  rule finishOuter (state == HOuterFinish);
    state <= HOuterWait;
  endrule

  rule captureInner (state == HInnerPartial || state == HInnerWait);
    if (core.hash_done) state <= HInnerCapture;
  endrule

  rule captureKey (state == HKeyPartial || state == HKeyWait);
    if (core.hash_done) state <= HKeyCapture;
  endrule

  rule captureOuter (state == HOuterPartial || state == HOuterWait);
    if (core.hash_done) state <= HOuterCapture;
  endrule

  rule startOuter (state == HInnerCapture);
    innerDigestR <= canonicalDigest(core.digest, modeR);
        coreLengthR <= outerLength << 3;
    feedWordR <= 0;
    state <= HOuterStart;
  endrule

  rule startInnerAfterKey (state == HKeyCapture);
    normalizedKeyR <= zeroExtend(canonicalDigest(core.digest, modeR)) << 1536;
    coreLengthR <= innerLength << 3;
    feedWordR <= 0;
    state <= HInnerStart;
  endrule

  rule completeOuter (state == HOuterCapture);
    digestR <= canonicalDigest(core.digest, modeR);
    state <= HDone;
  endrule

  method Action configure(Sha2Mode mode, Bit#(2048) key, Bit#(2048) message,
                          Bit#(16) keyBytes, Bit#(16) messageBytes);
    if (state == HDone || state == HError) state <= HIdle;
    Bit#(2048) normalized = 0;
    Bit#(16) keyBytes16 = keyBytes;
    modeR <= mode;
    keyR <= key;
    messageR <= message;
    keyBytesR <= keyBytes;
    messageBytesR <= messageBytes;
    blockBytesR <= sha2BlockBytes(mode);
    digestBytesR <= sha2DigestBytes(mode);
    for (Integer i = 0; i < 256; i = i + 1)
      if (fromInteger(i) < keyBytes16)
        normalized = normalized | (zeroExtend(wideByte2048(key, fromInteger(i))) <<
                                   fromInteger(2040 - i*8));
    normalizedKeyR <= normalized;
  endmethod

  method Action start;
    if (state == HIdle) begin
      if (keyBytesR > 16'd256 || messageBytesR > 16'd256) begin
        errorR <= True;
        state <= HError;
      end else begin
        coreLengthR <= (keyBytesR > blockBytesR) ? (keyBytesR << 3) :
                       (innerLength << 3);
        feedWordR <= 0;
        cycleR <= 0;
        errorR <= False;
        state <= (keyBytesR > blockBytesR) ? HKeyStart : HInnerStart;
      end
    end
  endmethod

  method Bool busy = state != HIdle && state != HDone && state != HError;
  method Bool done = state == HDone;
  method Bool error = errorR || state == HError;
  method Bit#(512) digest = digestR;
  method Bit#(64) cycles = cycleR;
endmodule
endpackage
