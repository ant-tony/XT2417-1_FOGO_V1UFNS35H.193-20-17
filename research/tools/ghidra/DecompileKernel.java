// Decompile selected functions from the headless project copy.
//@category KernelAnalysis

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

public class DecompileKernel extends GhidraScript {
    @Override
    protected void run() throws Exception {
        SymbolTable symbols = currentProgram.getSymbolTable();
        FunctionManager functions = currentProgram.getFunctionManager();
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        if (!decompiler.openProgram(currentProgram)) {
            println("ERROR: decompiler openProgram failed");
            return;
        }
        try {
            for (String name : getScriptArgs()) {
                println("=== DECOMPILE " + name + " ===");
                SymbolIterator it = symbols.getSymbols(name);
                while (it.hasNext()) {
                    Symbol s = it.next();
                    if (!s.getSymbolType().toString().equals("Function")) {
                        continue;
                    }
                    Function f = functions.getFunctionAt(s.getAddress());
                    if (f == null) {
                        continue;
                    }
                    DecompileResults r = decompiler.decompileFunction(f, 120, monitor);
                    println("--- " + f.getName() + " @ " + f.getEntryPoint() + " ---");
                    if (r.decompileCompleted() && r.getDecompiledFunction() != null) {
                        println(r.getDecompiledFunction().getC());
                    } else {
                        println("DECOMPILE_ERROR " + r.getErrorMessage());
                    }
                }
                println("NOT_FOUND " + name);
            }
        } finally {
            decompiler.dispose();
        }
    }
}
