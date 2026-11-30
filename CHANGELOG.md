# Changelog

## 0.2.1 — 2026-11-30

- Added a Binary Overview with streamed file hashes, entropy, format metadata, real section/segment tables, counts and reported protection attributes.
- Added Memory Map search and navigation plus a segment-range navigation band.
- Added Hex Data Inspector for signed/unsigned integers, floats, ASCII, UTF-8 and selectable byte order while preserving exact 64-bit values.
- Cached the Rizin global function call graph per session and indexed caller/callee adjacency.
- Optimized basic block instruction assignment and expanded CFG edge normalization for switch, multiple, indirect and unknown edges.
- Fixed file-boundary reads and virtual address mapping to distinguish file-backed, zero-fill and unmapped bytes.
- Parsed rz-ghidra offset annotations into hexadecimal pseudocode-to-assembly mappings.
- Restricted IPC to trusted application windows, scoped sessions to their owner, released sessions on window close, and allowed only HTTPS external links.
- Captured the renderer WebContents ID before the BrowserWindow `closed` event destroys it, preventing a main-process exception during session cleanup.
- Fixed initial auto-analysis to honor the selected analysis mode and aligned app identity/build metadata.
