package TbSha2Streaming;
  import Sha2Bsv      :: *;
  import Sha2Streaming :: *;

  interface IfcTbSha2Streaming;
    method Action start(Sha2Mode mode, Bit#(64) messageBytes);
    method Bool inputReady;
    method Action put(Bit#(32) data, Bit#(4) mask);
    method Action finish;
    method Bool busy;
    method Bool done;
    method Bool error;
    method Bit#(512) digest;
    method Bit#(64) acceptedBytes;
    method Action clear;
  endinterface

  (* synthesize *)
  module mkTbSha2Streaming(IfcTbSha2Streaming);
    IfcSha2Streaming dut <- mkSha2Streaming;
    method start = dut.start;
    method inputReady = dut.inputReady;
    method put = dut.put;
    method finish = dut.finish;
    method busy = dut.busy;
    method done = dut.done;
    method error = dut.error;
    method digest = dut.digest;
    method acceptedBytes = dut.acceptedBytes;
    method clear = dut.clear;
  endmodule
endpackage
