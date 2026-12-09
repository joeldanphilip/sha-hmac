package TbSha2Kdf;
  import Sha2Bsv :: *;
  import Sha2Kdf :: *;

  interface IfcTbSha2Kdf;
    method Action startHkdf(Sha2Mode mode,
                            Bit#(2048) salt, Bit#(16) saltBytes,
                            Bit#(2048) ikm, Bit#(16) ikmBytes,
                            Bit#(2048) info, Bit#(16) infoBytes,
                            Bit#(16) outputBytes);
    method Action startPbkdf2(Sha2Mode mode,
                              Bit#(2048) password, Bit#(16) passwordBytes,
                              Bit#(2048) salt, Bit#(16) saltBytes,
                              Bit#(32) iterations, Bit#(16) outputBytes);
    method Action startTls12Prf(Sha2Mode mode,
                                Bit#(2048) secret, Bit#(16) secretBytes,
                                Bit#(2048) label, Bit#(16) labelBytes,
                                Bit#(2048) seed, Bit#(16) seedBytes,
                                Bit#(16) outputBytes);
    method Bool busy;
    method Bool blockReady;
    method Action next;
    method Bool done;
    method Bool error;
    method Bit#(512) block;
    method Bit#(16) blockBytes;
  endinterface

  (* synthesize *)
  module mkTbSha2Kdf(IfcTbSha2Kdf);
    IfcSha2Kdf dut <- mkSha2Kdf;
    method startHkdf = dut.startHkdf;
    method startPbkdf2 = dut.startPbkdf2;
    method startTls12Prf = dut.startTls12Prf;
    method busy = dut.busy;
    method blockReady = dut.blockReady;
    method next = dut.next;
    method done = dut.done;
    method error = dut.error;
    method block = dut.block;
    method blockBytes = dut.blockBytes;
  endmodule
endpackage
