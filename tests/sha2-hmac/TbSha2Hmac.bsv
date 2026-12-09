package TbSha2Hmac;
  import Sha2Bsv      :: *;
  import Sha2Adapters :: *;

  interface IfcTbSha2Hmac;
    method Action configure(Sha2Mode mode, Bit#(2048) key, Bit#(2048) message,
                            Bit#(16) keyBytes, Bit#(16) messageBytes);
    method Action start;
    method Bool busy;
    method Bool done;
    method Bool error;
    method Bit#(512) digest;
    method Bit#(64) cycles;
  endinterface

  (* synthesize *)
  module mkTbSha2Hmac(IfcTbSha2Hmac);
    IfcSha2Hmac dut <- mkSha2Hmac;

    method configure = dut.configure;
    method start = dut.start;
    method busy = dut.busy;
    method done = dut.done;
    method error = dut.error;
    method digest = dut.digest;
    method cycles = dut.cycles;
  endmodule
endpackage
