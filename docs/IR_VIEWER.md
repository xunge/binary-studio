# IR Viewer — 0.3.3

Use **Open view → IR Viewer**, **View → IR Viewer**, or **Show IR Viewer** in the command palette. Compare also includes an IR tab. The viewer requests the selected function from the typed `getIntermediateRepresentation` API and independently fetches original assembly. No external command string is exposed.

| Provider | Actual representation |
| --- | --- |
| radare2 | ESIL instructions, from the existing validated provider |
| Full Ghidra | Instruction P-code and High P-code from the retained Program |
| angr | Real lifted VEX and simplified Clinic `cc_graph` AIL, with independent stages |
| Rizin | Unsupported; Rizin IL is not implemented |

Select Function/Block/Current instruction scope (Block is available for paged angr IR), Instruction/High level, block grouping and search. Rows retain machine address, assembly, raw IR, opcode, inputs/output, address space, exact offset, size and real basic-block metadata where present. A field absent from the engine stays unknown. ESIL remains verbatim. Varnode offsets and 64-bit addresses remain hexadecimal strings; P-code and ESIL are never described as LLVM IR.

Instruction P-code remains available if High P-code fails; the actual High error is displayed. Empty results are not filled with guessed operations. Block grouping uses only provided block metadata. Assembly joins use exact numeric address plus compatible address-space identity. Same offsets in different spaces are not merged. Search covers the actual assembly/IR/varnode metadata; current-instruction filtering uses the same address-space rules.

Rows are virtualized. Inactive tabs do not eagerly request IR. Session/function/request generations discard old responses. Copy exports the displayed representation; JSON export retains the structured IR and real metadata through Main's save dialog. Click a row to locate its machine address in ordinary Disassembly/CFG or the corresponding comparison context.

The existing shared IR union keeps language-specific data instead of inventing an artificial common semantic instruction set. VEX and AIL now have real providers. Future SIR/VEX variants require an actual provider and typed format; SIR and LLVM IR are not implemented here.

Unit tests cover varnode formatting/widths, address precision/space separation, actual-data joins, verbatim ESIL, missing High retention, search and instruction scope. Real tests validate radare2 ESIL and both Ghidra levels; Electron opens both levels and checks Rizin Unsupported. No GUI performance claim is derived from in-process cache measurements.

## True backend pagination and actual stages

For angr the viewer calls `getIRPage(sessionId, functionAddress, language, cursor?, limit?)`. VEX comes from Block.vex/IRSB statements, next and jumpkind. Only actual IMark associations create instruction targets. AIL comes from the actual successful Decompiler Clinic `cc_graph`; it is simplified Clinic output, not raw unoptimized AIL or final region-simplified AIL. Missing instruction tags remain unmapped. AIL failure leaves VEX/CFG/listing available.

The backend authenticates cursor binding to session/revision/function/language/stage, and rejects stale or foreign cursors. It does not serialize the entire function first. Limits apply to statement count, expression nodes/text, blocks and the complete encoded response including envelope/warnings. A single oversized statement is explicitly truncated with metadata and Partial/IRTruncated warnings while its backend object is preserved; the cursor still advances. The viewer retains at most eight pages, indicates unread continuation/retained subset, supports raw or structured text, search, copy and Main-dialog JSON export. Export is the actual retained subset, never a claim that the entire function IR was fetched.

Native Python code-point offsets from supported angr codegen positions are converted to UTF-16, preserving exclusive ends and genuine instruction tags. Missing mappings do not produce fake annotations. Controlled astral-Unicode, IMark, AIL-expression and giant-statement tests supplement real ELF/PE/Mach-O results. A real controlled Thumb decoder checks mode-bearing addresses against byte addresses, but complete ARM32 format support is unverified.

Different IR languages, compatible-version mismatches and different analysis stages are Not Comparable. Raw representation comparison within a compatible type is descriptive; no unified imaginary semantic instruction set or correctness score exists. See [ANGR_ENGINE.md](ANGR_ENGINE.md), [ANGR_WORKER_PROTOCOL.md](ANGR_WORKER_PROTOCOL.md) and [TEST_REPORT.md](TEST_REPORT.md).
