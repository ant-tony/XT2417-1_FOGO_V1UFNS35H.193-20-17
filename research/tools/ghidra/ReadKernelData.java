// Read initialized integer values from the analyzed kernel image.
//@category KernelAnalysis

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;

public class ReadKernelData extends GhidraScript {
    @Override
    protected void run() throws Exception {
        for (String a : getScriptArgs()) {
            Address addr = currentProgram.getAddressFactory()
                    .getDefaultAddressSpace().getAddress(a);
            StringBuilder bytes = new StringBuilder();
            for (int i = 0; i < 8; i++) {
                bytes.append(String.format("%02x", getByte(addr.add(i)) & 0xff));
            }
            println(String.format(
                    "DATA %s int32=0x%08x (%d) int64=0x%016x bytes_le=%s",
                    addr, getInt(addr), getInt(addr), getLong(addr), bytes));
        }
    }
}
