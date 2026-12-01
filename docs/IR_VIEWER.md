# IR Viewer — 0.3.2

Use **Open view → IR Viewer**, **View → IR Viewer**, or **Show IR Viewer** in the command palette. Compare also includes an IR tab. The viewer requests the selected function from the typed `getIntermediateRepresentation` API and independently fetches original assembly. No external command string is exposed.

| Provider | Actual representation |
| --- | --- |
| radare2 | ESIL instructions, from the existing validated provider |
| Full Ghidra | Instruction P-code and High P-code from the retained Program |
| Rizin | Unsupported; Rizin IL is not implemented |

Select Function/Current instruction scope, Instruction/High level, block grouping and search. Rows retain machine address, assembly, raw IR, opcode, inputs/output, address space, exact offset, size and real basic-block metadata where present. A field absent from the engine stays unknown. ESIL remains verbatim. Varnode offsets and 64-bit addresses remain hexadecimal strings; P-code and ESIL are never described as LLVM IR.

Instruction P-code remains available if High P-code fails; the actual High error is displayed. Empty results are not filled with guessed operations. Block grouping uses only provided block metadata. Assembly joins use exact numeric address plus compatible address-space identity. Same offsets in different spaces are not merged. Search covers the actual assembly/IR/varnode metadata; current-instruction filtering uses the same address-space rules.

Rows are virtualized. Inactive tabs do not eagerly request IR. Session/function/request generations discard old responses. Copy exports the displayed representation; JSON export retains the structured IR and real metadata through Main's save dialog. Click a row to locate its machine address in ordinary Disassembly/CFG or the corresponding comparison context.

The existing shared IR union keeps language-specific data instead of inventing an artificial common semantic instruction set. Future representations require an actual provider and typed format; VEX, AIL and SIR are not implemented here.

Unit tests cover varnode formatting/widths, address precision/space separation, actual-data joins, verbatim ESIL, missing High retention, search and instruction scope. Real tests validate radare2 ESIL and both Ghidra levels; Electron opens both levels and checks Rizin Unsupported. No GUI performance claim is derived from in-process cache measurements.
