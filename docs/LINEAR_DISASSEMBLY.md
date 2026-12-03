# Linear disassembly

Disassembly offers Function Mode and Linear Mode. Linear Mode browses virtual addresses in bounded 512-byte pages, independently of function ownership. Enter a hexadecimal address or use Previous/Next. The table uses virtual scrolling, existing assembly formatting and operand highlight colors; context actions select an address, open Hex or Xrefs, or decompile the identified owning function. Memory Map navigation can open the same address through the workbench address navigation.

## Evidence and capabilities

`LinearDisassemblyService` combines real `getLinearDisassembly`, `getHexData`, segments, strings and function metadata. It never executes the binary or defines code. Rizin/radare2 decode executable, file-backed bytes. Their results are **decoded-code candidates**, not evidence that analysis has defined code at every address. Ghidra/angr expose **defined-code** only: their existing listing/CFG instruction APIs do not promise arbitrary-address re-decoding. Unsupported capabilities show bytes with a warning.

Rows distinguish defined-code, decoded-code, data, strings, undefined executable bytes, zero-fill and unmapped addresses. Non-executable mappings never undergo arbitrary decoding. Instruction results outside the requested page, address space or executable file-backed run are excluded. Data bytes do not become trustworthy instructions merely because the engine can decode them. Function entry/end annotations and owning-function addresses come from actual engine metadata. The range end is exclusive.

On x86, arbitrary address starts and starts beyond gaps are explicitly uncertain. Only known function entries, engine-defined instructions or boundaries reached contiguously from a known boundary become reusable boundaries. Prior observations are bounded and scoped to the session analysis revision. Previous pages use byte ranges, with uncertainty retained whenever a trustworthy boundary cannot be recovered; they do not claim to reconstruct instruction boundaries by decoding arbitrary preceding bytes.

## Bounds and cancellation

`LinearApi.getLinearPage(sessionId,address,{byteLength,direction,requestId})` accepts 1–4096 bytes; the UI requests 512. Each instruction request asks for at most 500 rows, with at most 32 native queries per page. Reaching this budget shows remaining undecoded bytes and a warning. Address arithmetic uses BigInt, including the final 64-bit address. Pages do not preload all functions or decompile anything.

`cancelLinearPage(sessionId,requestId)` cancels that request. The renderer and IPC both implement latest request wins. Abort checks between metadata, byte reads and native batches prevent follow-up work and stale results. Native queries already running finish under their existing engine timeout; cancellation does not kill a shared analysis session. Session ownership, trusted renderer validation, strict address/options validation and response ownership checks remain enforced. A changed analysis revision rejects the pending result.

## Validation

Unit tests cover input limits, real-response composition, code/data distinction, strings, function annotations, zero-fill, unsupported/defined-only capability paths, cancellation, unsafe x86 gaps, and upper address boundaries. Real integration tests load existing ELF, PE and Mach-O fixtures through Rizin, compare decoded instruction bytes with actual virtual-memory bytes, inspect function boundaries, page forward/backward and verify unmapped ranges. Real Ghidra and angr tests also verify that their defined-only instruction rows match actual file bytes. These tests perform static analysis only.

Known limitations: linear pages intentionally do not force analysis of undefined executable bytes in Ghidra/angr; instruction definitions and data definitions beyond existing engine metadata are not exposed. User-defined code/data editing is out of scope. Native cancellation is cooperative at query boundaries. Arbitrary-address ARM/Thumb decoding retains engine mode information where provided; the page does not infer a missing instruction mode.


## Workbench navigation

Function Mode remains the default and retains the existing instruction table. Linear Mode is available from its adjacent toggle, Open view, and the command palette. Navigating to a virtual address outside known function bodies clears the old function assembly, CFG, call graph and decompiler selection before opening Linear Mode. Explicit Hex/Xrefs actions preserve their destination. Search results identified as file offsets open Hex in File Offset mode and do not update virtual-address history. Hex page reads suppress stale responses when the mode, address or session changes.

The application subscribes to menu commands and logs before asynchronous engine checks. Opening waits for saved-engine settings, while slow engine detection continues independently. This avoids losing early view commands or overwriting the chosen engine after a file has opened.

The dedicated `scripts/check-stage-b-window.mts` acceptance run uses a real generated ELF with an appended unmapped overlay. It drives Function/Linear controls, unmapped address navigation, native global-search results, Hex offset mode, task display, C indexing/cancellation and IR controls through Electron's actual renderer and Main handlers.
