// Export static candidates, flow edges, references, and C-like decompiler results.
// @category LLMulator
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.io.BufferedWriter;
import java.util.*;

public class GenesisExport extends GhidraScript {
    private final Gson gson = new GsonBuilder().serializeNulls().create();
    private Map<String, Object> row() { return new LinkedHashMap<>(); }
    private void emit(BufferedWriter out, Map<String, Object> row) throws Exception {
        out.write(gson.toJson(row)); out.newLine();
    }
    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        Path dir = Paths.get(args[0]);
        int limit = Integer.parseInt(args[1]), seconds = Integer.parseInt(args[2]);
        Listing listing = currentProgram.getListing();
        long end = currentProgram.getMemory().getBlock(toAddr(0x200)).getEnd().getOffset();
        int instructions = 0, functions = 0, attempted = 0;
        try (BufferedWriter out = Files.newBufferedWriter(dir.resolve("instructions.jsonl"), StandardCharsets.UTF_8)) {
            InstructionIterator it = listing.getInstructions(true);
            while (it.hasNext()) {
                monitor.checkCancelled();
                Instruction i = it.next();
                long pc = i.getAddress().getOffset();
                if (pc < 0x200 || pc > end) continue;
                Map<String, Object> r = row();
                r.put("address", pc);
                r.put("bytes", HexFormat.of().formatHex(i.getBytes()));
                r.put("text", i.toString());
                r.put("flow_type", i.getFlowType().toString());
                r.put("computed", i.getFlowType().isComputed());
                List<Long> flows = new ArrayList<>();
                for (Address a : i.getFlows()) flows.add(a.getOffset());
                r.put("flows", flows);
                r.put("fallthrough", i.getFallThrough() == null ? null : i.getFallThrough().getOffset());
                List<Map<String, Object>> references = new ArrayList<>();
                for (Reference ref : i.getReferencesFrom()) {
                    Map<String, Object> rr = row();
                    rr.put("target", ref.getToAddress().getOffset());
                    rr.put("type", ref.getReferenceType().toString());
                    references.add(rr);
                }
                r.put("references", references);
                emit(out, r);
                instructions++;
            }
        }
        DecompInterface decompiler = new DecompInterface();
        try (BufferedWriter out = Files.newBufferedWriter(dir.resolve("functions.jsonl"), StandardCharsets.UTF_8)) {
            if (limit > 0 && !decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("Could not open decompiler program");
            }
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext()) {
                monitor.checkCancelled();
                Function f = it.next();
                long pc = f.getEntryPoint().getOffset();
                if (pc < 0x200 || pc > end) continue;
                Map<String, Object> r = row();
                r.put("address", pc);
                r.put("name", f.getName());
                r.put("body_bytes", f.getBody().getNumAddresses());
                if (attempted < limit) {
                    attempted++;
                    DecompileResults result = decompiler.decompileFunction(f, seconds, monitor);
                    if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                        r.put("status", "decompiled");
                        r.put("pseudocode", result.getDecompiledFunction().getC());
                    } else {
                        r.put("status", "failed");
                        r.put("error", result.getErrorMessage());
                    }
                } else r.put("status", "not_attempted");
                emit(out, r);
                functions++;
            }
        } finally { decompiler.dispose(); }
        Map<String, Object> meta = row();
        meta.put("language", currentProgram.getLanguageID().getIdAsString());
        meta.put("ghidra_version", Application.getApplicationVersion());
        meta.put("instructions", instructions);
        meta.put("functions", functions);
        meta.put("attempted_decompilations", attempted);
        meta.put("complete", true); // export completed, not full analysis or decompilation
        Files.writeString(dir.resolve("export.json"), gson.toJson(meta), StandardCharsets.UTF_8);
    }
}
