// Standalone byte-oriented streaming SHA interface.
//
// The legacy Sha2Adapters interfaces intentionally remain unchanged.  This
// adapter does not retain the message: it accepts one 32-bit word at a time,
// with a big-endian byte mask, and drives the existing 32-bit SHA datapath.
package Sha2Streaming;

import Sha2Bsv      :: *;
import Sha2Adapters :: *;

typedef enum { SIdle, SStart, SFeed, SFlush, SCapture, SDone, SError }
  ShaStreamState deriving (Bits, Eq, FShow);

interface IfcSha2Streaming;
  // messageBytes is the complete byte length and is fixed at admission.
  method Action start(Sha2Mode mode, Bit#(64) messageBytes);
  method Bool inputReady;
  // data[31:24] is the first byte. Legal masks are F, E, C, and 8.
  method Action put(Bit#(32) data, Bit#(4) mask);
  // Finish is accepted only after exactly messageBytes have been accepted.
  method Action finish;
  method Bool busy;
  method Bool done;
  method Bool error;
  method Bit#(512) digest;
  method Bit#(64) acceptedBytes;
  method Action clear;
endinterface

function Bool validMask(Bit#(4) mask);
  return (mask == 4'hf) || (mask == 4'he) ||
         (mask == 4'hc) || (mask == 4'h8);
endfunction

function Bit#(3) maskBytes(Bit#(4) mask);
  case (mask)
    4'hf: return 3'd4;
    4'he: return 3'd3;
    4'hc: return 3'd2;
    4'h8: return 3'd1;
    default: return 3'd0;
  endcase
endfunction

(* synthesize *)
module mkSha2Streaming(IfcSha2Streaming);
  IfcPrimSha2_32 core <- mkPrimSha2_32;

  Reg#(ShaStreamState) state <- mkReg(SIdle);
  Reg#(Sha2Mode) modeR <- mkReg(Sha256Mode);
  Reg#(Bit#(64)) messageBytesR <- mkReg(0);
  Reg#(Bit#(64)) acceptedBytesR <- mkReg(0);
  Reg#(Bit#(32)) pendingDataR <- mkReg(0);
  Reg#(Bit#(4)) pendingMaskR <- mkReg(0);
  Reg#(Bool) pendingR <- mkReg(False);
  Reg#(Bool) partialR <- mkReg(False);
  Reg#(Bool) finishR <- mkReg(False);
  Reg#(Bit#(512)) digestR <- mkReg(0);

  // The prim padder consumes a bit count.  Reject values whose byte-to-bit
  // conversion would overflow the 64-bit port before changing state.
  Bit#(1) lengthOverflow = pack((messageBytesR >> 61) != 0);
  Bit#(64) messageBits = messageBytesR << 3;

  Bit#(1) hashStart = pack(state == SStart);
  Bit#(1) fifoValid = pack(pendingR);
  Bit#(1) hashProcess = pack(state == SFlush);

  rule driveCore;
    core.drive(fifoValid,
               {pendingDataR, pendingMaskR},
               1'b0, 0,
               1'b1,
               hashStart,
               1'b0,
               1'b0,
               sha2ModeBits(modeR),
               hashProcess,
               messageBits,
               0,
               0);
  endrule

  rule leaveStart (state == SStart);
    state <= SFeed;
  endrule

  // A pending word is the only storage between the producer and the core;
  // this is what removes the old 256-byte message buffer.
  rule consumePending (state == SFeed && pendingR && core.fifo_ready);
    if (pendingMaskR != 4'hf) begin
      // The prim wrapper first latches a partial word and requires the same
      // word to be presented once more with hash_process asserted so that
      // padding is emitted.  Keep the skid entry live across that boundary.
      partialR <= True;
      finishR <= True;
      state <= SFlush;
    end else begin
      pendingR <= False;
    end
  endrule

  rule consumePartial (state == SFlush && pendingR && core.fifo_ready);
    pendingR <= False;
  endrule

  rule capture (state == SFlush && core.hash_done);
    state <= SCapture;
  endrule

  // The core's hash_done pulse and digest register update are adjacent;
  // sample the digest one cycle after the pulse, matching the legacy adapter.
  rule complete (state == SCapture);
    digestR <= canonicalDigest(core.digest, modeR);
    state <= SDone;
  endrule

  method Action start(Sha2Mode mode, Bit#(64) messageBytes)
      if (state == SIdle || state == SDone || state == SError);
    modeR <= mode;
    messageBytesR <= messageBytes;
    acceptedBytesR <= 0;
    pendingR <= False;
    partialR <= False;
    finishR <= False;
    digestR <= 0;
    if ((messageBytes >> 61) != 0) begin
      state <= SError;
    end else begin
      state <= SStart;
    end
  endmethod

  method Bool inputReady = (state == SFeed) && !pendingR && !partialR &&
                           !finishR && (acceptedBytesR < messageBytesR);

  method Action put(Bit#(32) data, Bit#(4) mask)
    if ((state == SFeed) && !pendingR && !partialR && !finishR);
    if (validMask(mask) &&
        (acceptedBytesR + zeroExtend(maskBytes(mask)) <= messageBytesR)) begin
      pendingDataR <= data;
      pendingMaskR <= mask;
      pendingR <= True;
      acceptedBytesR <= acceptedBytesR + zeroExtend(maskBytes(mask));
    end else begin
      state <= SError;
    end
  endmethod

  method Action finish if ((state == SFeed) && !pendingR && !finishR);
    if (acceptedBytesR == messageBytesR) begin
      finishR <= True;
      state <= SFlush;
    end else begin
      state <= SError;
    end
  endmethod

  method Bool busy = (state != SIdle) && (state != SDone) &&
                     (state != SError);
  method Bool done = state == SDone;
  method Bool error = state == SError;
  method Bit#(512) digest = digestR;
  method Bit#(64) acceptedBytes = acceptedBytesR;
  // DASH reuses one prim_sha2_32 instance for digest, HMAC phases and the
  // private measurement sidebands. The standalone contract previously
  // retired an instance after SDone; this integration acknowledgement returns
  // the controller to SIdle after its result has been consumed.
  method Action clear if (state == SDone || state == SError);
    state <= SIdle;
    messageBytesR <= 0;
    acceptedBytesR <= 0;
    pendingDataR <= 0;
    pendingMaskR <= 0;
    pendingR <= False;
    partialR <= False;
    finishR <= False;
    digestR <= 0;
  endmethod
endmodule

endpackage
