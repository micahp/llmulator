// Seed flat Genesis cartridge analysis from the hardware vector table.
// @category LLMulator
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.util.LinkedHashMap;
import java.util.Map;

public class GenesisSeed extends GhidraScript {
    @Override public void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        MemoryBlock rom = memory.getBlock(toAddr(0));
        if (rom == null || rom.getStart().getOffset() != 0 || rom.getSize() < 514) {
            throw new IllegalStateException("Expected flat cartridge at address zero");
        }
        long end = rom.getEnd().getOffset();
        memory.split(rom, toAddr(0x200));
        MemoryBlock header = memory.getBlock(toAddr(0));
        header.setName("VECTORS_HEADER");
        header.setWrite(false);
        header.setExecute(false);
        MemoryBlock payload = memory.getBlock(toAddr(0x200));
        payload.setName("CARTRIDGE_PAYLOAD");
        payload.setWrite(false);
        payload.setExecute(true);
        map("Z80_WINDOW", 0xa00000L, 0x10000);
        map("IO_CONTROL", 0xa10000L, 0x100);
        map("Z80_BUS_RESET", 0xa11100L, 0x102);
        map("VDP_PORTS", 0xc00000L, 0x20);
        map("WORK_RAM", 0xff0000L, 0x10000);
        // 68000 absolute-short accesses can be sign-extended by Ghidra's 32-bit language.
        // This is an annotation alias, not an independent physical RAM or emulated device.
        map("WORK_RAM_SIGN_EXTENDED_ALIAS", 0xffff0000L, 0x10000);
        Map<Long, String> entries = new LinkedHashMap<>();
        for (int i = 1; i < 64; i++) {
            long target = Integer.toUnsignedLong(memory.getInt(toAddr(4L * i)));
            if (target >= 0x200 && target <= end && (target & 1) == 0) {
                entries.putIfAbsent(target, i == 1 ? "reset_entry" : "vector_" + i);
            }
        }
        if (!entries.containsValue("reset_entry")) throw new IllegalStateException("Invalid reset vector");
        for (Map.Entry<Long, String> entry : entries.entrySet()) {
            monitor.checkCancelled();
            Address addr = toAddr(entry.getKey());
            if (getInstructionAt(addr) == null) disassemble(addr);
            if (getInstructionAt(addr) != null) {
                addEntryPoint(addr);
                if (getFunctionAt(addr) == null) createFunction(addr, entry.getValue());
            }
        }
        println("Genesis vector candidates: " + entries.size());
    }

    private void map(String name, long start, long size) throws Exception {
        MemoryBlock block = currentProgram.getMemory().createUninitializedBlock(name, toAddr(start), size, false);
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(false);
        if (!name.contains("RAM")) block.setVolatile(true);
    }
}
