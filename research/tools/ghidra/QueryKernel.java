// Query selected kernel functions and their direct calls from a headless Ghidra project.
//@category KernelAnalysis

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import java.util.LinkedHashSet;
import java.util.Set;

public class QueryKernel extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] names = getScriptArgs();
        SymbolTable symbols = currentProgram.getSymbolTable();
        FunctionManager functions = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();

        for (String name : names) {
            boolean verbose = name.startsWith("+");
            if (verbose) {
                name = name.substring(1);
            }
            if (name.startsWith("@")) {
                Address target = currentProgram.getAddressFactory()
                        .getDefaultAddressSpace().getAddress(name.substring(1));
                println("=== REFERENCES TO " + target + " ===");
                ReferenceManager refs = currentProgram.getReferenceManager();
                ReferenceIterator ri = refs.getReferencesTo(target);
                int n = 0;
                while (ri.hasNext()) {
                    Reference r = ri.next();
                    n++;
                    Function f = functions.getFunctionContaining(r.getFromAddress());
                    println("REF from=" + r.getFromAddress() +
                            " type=" + r.getReferenceType() +
                            " func=" + (f == null ? "(none)" : f.getName() + "@" + f.getEntryPoint()));
                }
                println("REFERENCE_COUNT " + n);
                continue;
            }
            if (name.startsWith("~")) {
                String needle = name.substring(1).toLowerCase();
                println("=== CONTAINS '" + needle + "' ===");
                SymbolIterator all = symbols.getAllSymbols(true);
                int matches = 0;
                while (all.hasNext()) {
                    Symbol s = all.next();
                    String lower = s.getName().toLowerCase();
                    if (!lower.contains(needle)) {
                        continue;
                    }
                    matches++;
                    if (matches <= 200) {
                        println("MATCH " + s.getName() + " @" + s.getAddress() +
                                " type=" + s.getSymbolType());
                    }
                }
                println("MATCH_COUNT " + matches);
                continue;
            }
            println("=== " + name + " ===");
            SymbolIterator it = symbols.getSymbols(name);
            boolean found = false;
            while (it.hasNext()) {
                Symbol sym = it.next();
                found = true;
                Address a = sym.getAddress();
                println("SYMBOL " + name + " address=" + a +
                        " offset=" + String.format("0x%x", a.getOffset()) +
                        " type=" + sym.getSymbolType() +
                        " primary=" + sym.isPrimary() +
                        " source=" + sym.getSource());
                Function f = functions.getFunctionAt(a);
                if (f == null) {
                    f = functions.getFunctionContaining(a);
                }
                if (f == null) {
                    println("  (not inside a defined function)");
                    continue;
                }
                println("FUNCTION entry=" + f.getEntryPoint() +
                        " body=" + f.getBody().getMinAddress() + ".." +
                        f.getBody().getMaxAddress() +
                        " name=" + f.getName());
                InstructionIterator insns = listing.getInstructions(f.getBody(), true);
                int count = 0;
                while (insns.hasNext()) {
                    Instruction ins = insns.next();
                    count++;
                    Address from = ins.getAddress();
                    if (ins.getFlowType().isCall()) {
                        Address[] flows = ins.getFlows();
                        StringBuilder dest = new StringBuilder();
                        if (flows != null) {
                            for (Address d : flows) {
                                Symbol[] ds = symbols.getSymbols(d);
                                dest.append(" -> ").append(d);
                                if (ds.length > 0) {
                                    dest.append(" <").append(ds[0].getName()).append(">");
                                }
                            }
                        }
                        println(String.format(
                                "CALL addr=0x%x low21=0x%x ret=0x%x low21ret=0x%x raw=%s%s",
                                from.getOffset(), from.getOffset() & 0x1fffffL,
                                from.getOffset() + ins.getLength(),
                                (from.getOffset() + ins.getLength()) & 0x1fffffL,
                                ins.toString(), dest));
                    }
                    if (count <= 24 || verbose || ins.toString().contains("x21")) {
                        println(String.format("  INSN 0x%x %s", from.getOffset(), ins.toString()));
                    }
                }
                println("INSTRUCTION_COUNT " + count);
            }
            if (!found) {
                println("NOT_FOUND " + name);
            }
        }
    }
}
