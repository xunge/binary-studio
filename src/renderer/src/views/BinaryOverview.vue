<script setup lang="ts">
import type { BinaryOverview } from '../../../shared/types'
defineProps<{ overview: BinaryOverview | null; loading: boolean; error: string }>()
const emit = defineEmits<{ navigate: [address: string] }>()
function bytes(value: string): string {
  try {
    const amount = Number(BigInt(value))
    if (!Number.isFinite(amount)) return 'Unknown'
    const units = ['B', 'KB', 'MB', 'GB', 'TB']
    let size = amount,
      unit = 0
    while (size >= 1024 && unit < units.length - 1) {
      size /= 1024
      unit++
    }
    return `${size.toFixed(unit ? 2 : 0)} ${units[unit]}`
  } catch {
    return 'Unknown'
  }
}
</script>
<template>
  <div class="overview">
    <div v-if="loading" class="state">Loading binary metadata…</div>
    <div v-else-if="error" class="state error">{{ error }}</div>
    <template v-else-if="overview">
      <header>
        <div>
          <small>BINARY OVERVIEW</small>
          <h1>{{ overview.info.name }}</h1>
          <code>{{ overview.info.path }}</code>
        </div>
        <button @click="emit('navigate', overview.info.entry)">
          Go to entry {{ overview.info.entry }}
        </button>
      </header>
      <section class="summary">
        <div>
          <label>Format</label><b>{{ overview.info.format }}</b>
        </div>
        <div>
          <label>Architecture</label
          ><b
            >{{ overview.info.arch }} · {{ overview.info.bits || 'Unknown' }} bit ·
            {{ overview.info.endian || 'Unknown endian' }}</b
          >
        </div>
        <div>
          <label>File size</label><b>{{ bytes(overview.info.size) }}</b>
        </div>
        <div>
          <label>Base address</label><b>{{ overview.info.base || 'Unknown' }}</b>
        </div>
        <div>
          <label>Functions</label><b>{{ overview.counts.functions.toLocaleString() }}</b>
        </div>
        <div>
          <label>Strings</label><b>{{ overview.counts.strings.toLocaleString() }}</b>
        </div>
        <div>
          <label>Symbols</label><b>{{ overview.counts.symbols.toLocaleString() }}</b>
        </div>
        <div>
          <label>Imports / Exports</label
          ><b>{{ overview.counts.imports }} / {{ overview.counts.exports }}</b>
        </div>
      </section>
      <section class="panel">
        <h2>Cryptographic hashes</h2>
        <dl>
          <dt>MD5</dt>
          <dd>{{ overview.hashes.md5 }}</dd>
          <dt>SHA1</dt>
          <dd>{{ overview.hashes.sha1 }}</dd>
          <dt>SHA256</dt>
          <dd>{{ overview.hashes.sha256 }}</dd>
        </dl>
      </section>
      <section class="panel">
        <h2>Layout and entropy</h2>
        <div class="metric">
          File entropy <b>{{ overview.entropy.file?.toFixed(4) ?? 'Unknown' }} bits/byte</b>
        </div>
        <div class="segment-list">
          <div v-for="segment in overview.segments" :key="segment.name" class="segment">
            <span>{{ segment.name }}</span><code>{{ segment.address }}</code
            ><span>{{ bytes(segment.fileSize) }} / {{ bytes(segment.virtualSize) }}</span>
            <div class="bar">
              <i
                :style="{
                  width: `${Math.max(2, Math.min(100, overview.entropy.sections.find((item) => item.name === segment.name)?.value ? (overview.entropy.sections.find((item) => item.name === segment.name)!.value! / 8) * 100 : 2))}%`
                }"
              />
            </div>
            <b>{{
              overview.entropy.sections
                .find((item) => item.name === segment.name)
                ?.value?.toFixed(3) ?? 'Unknown'
            }}</b>
          </div>
        </div>
        <p>{{ overview.sections.length }} sections · {{ overview.segments.length }} segments</p>
      </section>
      <section class="panel">
        <h2>{{ overview.info.engineId === 'ghidra' ? 'Ghidra Memory Blocks' : 'Sections' }}</h2>
        <div class="section-head">
          <span>NAME</span><span>VIRTUAL ADDRESS</span><span>FILE OFFSET</span><span>SIZE</span
          ><span>PERMISSIONS</span><span>ENTROPY</span>
        </div>
        <div
          v-for="section in overview.sections"
          :key="`${section.name}:${section.address}`"
          class="section-row"
        >
          <span>{{ section.name }}</span><code>{{ section.address }}</code
          ><code>{{ section.source === 'ghidra-memory-block' ? 'Unknown' : section.offset }}</code
          ><span>{{ bytes(section.size) }}</span
          ><span>{{ section.permissions || 'Unknown' }}</span
          ><span>{{
            overview.entropy.sections
              .find((item) => item.name === section.name)
              ?.value?.toFixed(3) ?? 'Unknown'
          }}</span>
        </div>
      </section>
      <section class="panel">
        <h2>Security attributes</h2>
        <div class="security">
          <span
            >NX <b>{{ overview.protections.nx }}</b></span
          ><span
            >PIE <b>{{ overview.protections.pie }}</b></span
          ><span
            >Canary <b>{{ overview.protections.canary }}</b></span
          ><span
            >RELRO <b>{{ overview.protections.relro }}</b></span
          >
        </div>
      </section>
      <footer>
        {{
          overview.info.engineId === 'ghidra'
            ? 'Ghidra'
            : overview.info.engineId === 'radare2'
              ? 'radare2'
              : 'Rizin'
        }}
        {{ overview.info.engineVersion }} ·
        {{
          overview.info.engineId === 'ghidra'
            ? 'native decompiler'
            : overview.info.engineId === 'radare2'
              ? 'r2ghidra'
              : 'rz-ghidra'
        }}
        {{ overview.info.decompilerAvailable ? 'available' : 'unavailable' }} · Entry
        {{ overview.info.entry }}
      </footer>
    </template>
    <div v-else class="state">Overview unavailable</div>
  </div>
</template>
<style scoped>
.overview {
  height: 100%;
  overflow: auto;
  padding: 18px 22px;
  background: var(--bs-canvas);
  color: var(--bs-text);
  font:
    11px Inter,
    system-ui,
    sans-serif;
}
.overview header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  border-bottom: 1px solid #2b303a;
  padding-bottom: 16px;
}
.overview small,
.overview label {
  color: #7f8999;
  font-size: 9px;
  letter-spacing: 0.1em;
}
.overview h1 {
  font-size: 18px;
  margin: 6px 0;
}
.overview code,
.overview dd,
.segment code {
  color: #a9b7ca;
  font:
    10px ui-monospace,
    monospace;
}
.overview header button {
  background: #252a33;
  border: 1px solid #3c4552;
  color: #d7dce5;
  padding: 7px 10px;
}
.summary {
  display: grid;
  grid-template-columns: repeat(4, minmax(130px, 1fr));
  gap: 1px;
  background: #2b303a;
  margin: 14px 0;
}
.summary > div {
  background: #191c23;
  padding: 11px;
  display: grid;
  gap: 7px;
}
.summary b {
  font-size: 11px;
  font-weight: 500;
}
.panel {
  border: 1px solid #2b303a;
  background: #191c23;
  margin: 10px 0;
  padding: 12px;
}
.panel h2 {
  font-size: 10px;
  color: #aeb7c5;
  letter-spacing: 0.08em;
  margin: 0 0 12px;
}
.panel dl {
  display: grid;
  grid-template-columns: 62px 1fr;
  gap: 8px;
  margin: 0;
}
.panel dt {
  color: #7e8998;
}
.panel dd {
  margin: 0;
  word-break: break-all;
}
.metric {
  display: flex;
  justify-content: space-between;
  color: #8792a1;
}
.metric b,
.segment b {
  color: #cad4e2;
  font-weight: 500;
}
.segment-list {
  margin-top: 10px;
}
.segment {
  display: grid;
  grid-template-columns: 110px 110px 120px minmax(60px, 1fr) 48px;
  gap: 8px;
  align-items: center;
  padding: 6px 0;
  border-top: 1px solid #262b34;
}
.bar {
  height: 4px;
  background: #242a32;
}
.bar i {
  display: block;
  height: 100%;
  background: #bd704c;
}
.section-head,
.section-row {
  display: grid;
  grid-template-columns: minmax(100px, 1fr) 110px 110px 80px 90px 60px;
  gap: 8px;
  padding: 6px 0;
  border-top: 1px solid #262b34;
}
.section-head {
  color: #788391;
  font-size: 8px;
  letter-spacing: 0.06em;
}
.section-row {
  color: #aeb8c6;
}
.section-row code {
  font:
    9px ui-monospace,
    monospace;
  color: #93a2b7;
}
.overview p,
.overview footer {
  color: #778291;
}
.security {
  display: flex;
  gap: 30px;
}
.security span {
  color: #828d9b;
}
.security b {
  color: #ccd4df;
  font-weight: 500;
  margin-left: 5px;
}
.state {
  padding: 20px;
  color: #8792a1;
}
.error {
  color: #e19a86;
}
.overview footer {
  padding: 8px 2px;
}
</style>
