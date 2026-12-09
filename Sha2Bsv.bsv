// Standalone BSV-facing import of the E-island upstream 32-bit SHA-2
// wrapper. The compression implementation remains the existing
// prim_sha2_32/prim_sha2 RTL; this file adds no second SHA datapath.
package Sha2Bsv;

typedef enum { Sha1Mode, Sha224Mode, Sha256Mode, Sha384Mode, Sha512Mode,
               Sha512_224Mode, Sha512_256Mode }
  Sha2Mode deriving (Bits, Eq, FShow);

function Bit#(4) sha2ModeBits(Sha2Mode mode);
  case (mode)
    Sha1Mode: return 4'b1100;
    Sha224Mode: return 4'b1001;
    Sha256Mode: return 4'b0001;
    Sha384Mode: return 4'b0010;
    Sha512Mode: return 4'b0100;
    Sha512_224Mode: return 4'b1010;
    Sha512_256Mode: return 4'b1011;
  endcase
endfunction

function Bit#(16) sha2BlockBytes(Sha2Mode mode);
  return ((mode == Sha1Mode) || (mode == Sha224Mode) ||
          (mode == Sha256Mode)) ? 16'd64 : 16'd128;
endfunction

function Bit#(16) sha2DigestBytes(Sha2Mode mode);
  return (mode == Sha1Mode) ? 16'd20 :
         ((mode == Sha224Mode) || (mode == Sha512_224Mode)) ? 16'd28 :
         ((mode == Sha256Mode) || (mode == Sha512_256Mode)) ? 16'd32 :
         (mode == Sha384Mode) ? 16'd48 : 16'd64;
endfunction

interface IfcPrimSha2_32;
  method Action drive(Bit#(1) fifo_valid, Bit#(36) fifo_data,
                      Bit#(1) wipe_secret, Bit#(32) wipe_value,
                      Bit#(1) sha_en, Bit#(1) hash_start,
                      Bit#(1) hash_stop, Bit#(1) hash_continue,
                      Bit#(4) digest_mode, Bit#(1) hash_process,
                      Bit#(64) message_length, Bit#(512) digest_i,
                      Bit#(8) digest_we);
  method Bool fifo_ready;
  method Bool hash_done;
  method Bit#(512) digest;
  method Bool hash_running;
  method Bool idle;
endinterface

// BVI port `fifo_rdata_i` is a packed 36-bit struct in the existing upstream
// SystemVerilog module: {data[31:0], mask[3:0]}.
import "BVI" prim_sha2_32 =
  module mkPrimSha2_32(IfcPrimSha2_32);
    parameter MultimodeEn = 1;
    default_clock clk(clk_i);
    default_reset rst(rst_ni);

    method drive(fifo_rvalid_i, fifo_rdata_i,
                 wipe_secret_i, wipe_v_i,
                 sha_en_i, hash_start_i, hash_stop_i, hash_continue_i,
                 digest_mode_i, hash_process_i, message_length_i,
                 digest_i, digest_we_i)
      enable((*inhigh*) EN_drive);
    method fifo_rready_o fifo_ready;
    method hash_done_o hash_done;
    method digest_o digest;
    method hash_running_o hash_running;
    method idle_o idle;

    schedule (drive) CF (drive);
    schedule (fifo_ready, hash_done, digest, hash_running, idle)
      CF (drive, fifo_ready, hash_done, digest, hash_running, idle);
  endmodule

endpackage
