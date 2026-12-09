<script setup lang="ts">
import { computed, onMounted, ref, shallowRef } from 'vue'
import {
  defaultEngineSettings,
  builtinEngines,
  type EngineId,
  type EngineInfo,
  type EngineSettings
} from '../../../shared/engines'
const emit = defineEmits<{ close: []; changed: [] }>()
const engines = shallowRef<EngineInfo[]>([])
const settings = ref<EngineSettings>()
const catalog = computed<EngineInfo[]>(() =>
  builtinEngines.map(
    (entry) =>
      engines.value.find((engine) => engine.id === entry.id) ?? {
        id: entry.id,
        name: entry.name,
        version: 'Unknown',
        executablePath: '',
        available: false,
        enabled: settings.value?.engines[entry.id].enabled ?? false,
        architectures: [],
        formats: [],
        status: undefined,
        javaVersion: undefined,
        javaPath: undefined,
        capabilities: {
          disassembly: false,
          linearDisassembly: false,
          cfg: false,
          decompiler: false,
          ir: false
        },
        decompiler: null,
        diagnostic: 'Run Detect to inspect this engine.',
        projectUrl: entry.projectUrl
      }
  )
)
const cfgOptions = [
  'normalize',
  'data_references',
  'resolve_indirect_jumps',
  'force_complete_scan',
  'function_prologues',
  'start_at_entry'
] as const
const busy = ref(false)
const error = ref('')
const message = ref('')
async function detect(): Promise<void> {
  busy.value = true
  error.value = ''
  try {
    engines.value = await window.analysis.detectEngines()
  } catch (cause) {
    error.value = String(cause)
  } finally {
    busy.value = false
  }
}
async function save(): Promise<void> {
  if (!settings.value) return
  busy.value = true
  error.value = ''
  try {
    settings.value = await window.analysis.saveEngineSettings(
      JSON.parse(JSON.stringify(settings.value))
    )
    message.value = 'Settings saved. Existing sessions retain their engine process.'
    await detect()
    emit('changed')
  } catch (cause) {
    error.value = String(cause)
  } finally {
    busy.value = false
  }
}
async function browse(
  id: EngineId,
  field: 'executablePath' | 'pythonPath' = 'executablePath'
): Promise<void> {
  const path = await window.analysis.browseEngineExecutable()
  if (path && settings.value) settings.value.engines[id][field] = path
}
function reset(id: EngineId): void {
  if (settings.value) settings.value.engines[id] = defaultEngineSettings().engines[id]
}
onMounted(async () => {
  try {
    settings.value = await window.analysis.getEngineSettings()
    await detect()
  } catch (cause) {
    error.value = String(cause)
  }
})
</script>
<template>
  <div class="engine-settings-backdrop" @click.self="emit('close')">
    <section class="engine-settings" role="dialog" aria-label="Analysis Engines" aria-modal="true">
      <header>
        <strong>Settings · Analysis Engines</strong><button @click="emit('close')">Close</button>
      </header>
      <p v-if="error" role="alert">{{ error }}</p>
      <p v-if="message">{{ message }}</p>
      <template v-if="settings">
        <label
          >Default engine
          <select v-model="settings.defaultEngine">
            <option
              v-for="engine in catalog"
              :key="engine.id"
              :value="engine.id"
              :disabled="!settings.engines[engine.id].enabled"
            >
              {{ engine.name }}
            </option>
          </select></label
        >
        <article v-for="engine in catalog" :key="engine.id">
          <header>
            <strong>{{ engine.name }} · {{ engine.version }}</strong
            ><span>{{ engine.available ? 'Installed' : 'Unavailable' }}</span
            ><label
              ><input v-model="settings.engines[engine.id].enabled" type="checkbox" />
              Enabled</label
            >
          </header>
          <label v-if="engine.id !== 'angr'"
            >{{ engine.id === 'ghidra' ? 'Headless executable (optional)' : 'Executable' }}
            <input
              v-model="settings.engines[engine.id].executablePath"
              :placeholder="
                engine.id === 'ghidra'
                  ? 'Auto detect support/analyzeHeadless from installation / PATH'
                  : engine.executablePath || 'Auto detect from PATH / Homebrew'
              "
            /><button :disabled="busy" @click="browse(engine.id)">Browse</button></label
          >
          <label
            >Analysis timeout (ms)
            <input
              v-model.number="settings.engines[engine.id].timeoutMs"
              type="number"
              min="1000"
              max="1800000"
          /></label>
          <template v-if="engine.id === 'angr'">
            <label
              >Python interpreter
              <input
                v-model="settings.engines.angr.pythonPath"
                placeholder="Auto detect configured venv / BINARY_STUDIO_ANGR_PYTHON / PATH"
              />
              <button :disabled="busy" @click="browse('angr', 'pythonPath')">Browse</button>
            </label>
            <p>Detected interpreter: {{ engine.executablePath || 'Unavailable' }}</p>
            <p>
              Python {{ engine.pythonVersion || 'Unknown' }} ·
              {{ engine.pythonArchitecture || 'Unknown architecture' }}
            </p>
            <div class="capabilities">
              <span v-for="(version, dependency) in engine.dependencies" :key="dependency"
                >{{ dependency }}: {{ version || 'Unknown' }}</span
              >
            </div>
            <p>
              Use an existing Python environment with angr installed. Detection checks real imports
              and capabilities; saving does not install dependencies.
            </p>
            <label
              >Worker memory budget (MiB)
              <input
                v-model.number="settings.engines.angr.maxWorkerMemory"
                type="number"
                min="256"
                max="16384"
              />
            </label>
            <label
              >Maximum response (bytes)
              <input
                v-model.number="settings.engines.angr.maxResponseBytes"
                type="number"
                min="65536"
                max="33554432"
              />
            </label>
            <label
              >Concurrent tasks
              <input
                v-model.number="settings.engines.angr.maxConcurrentTasks"
                type="number"
                min="1"
                max="4"
              />
            </label>
            <fieldset v-if="settings.engines.angr.cfgFastOptions">
              <legend>CFGFast options (Fast analysis)</legend>
              <label v-for="field in cfgOptions" :key="field"
                ><input v-model="settings.engines.angr.cfgFastOptions[field]" type="checkbox" />{{
                  field
                }}</label
              >
            </fieldset>
            <template v-if="settings.engines.angr.decompilerOptions">
              <label
                >Decompiler optimization preset
                <select v-model="settings.engines.angr.decompilerOptions.optimizationPreset">
                  <option value="default">Default</option>
                  <option value="fast">Fast</option>
                </select>
              </label>
              <label
                >Maximum function size for decompilation (bytes)
                <input
                  v-model.number="settings.engines.angr.decompilerOptions.maxFunctionBytes"
                  type="number"
                  min="64"
                  max="16777216"
                />
              </label>
            </template>
          </template>
          <template v-if="engine.id === 'ghidra'">
            <label
              >Backend
              <select v-model="settings.engines.ghidra.ghidraBackend" aria-label="Ghidra backend">
                <option value="headless">Headless</option>
                <option value="auto">
                  Auto (prefer verified Resident within resource budgets)
                </option>
                <option value="resident">Resident Worker (PyGhidra)</option>
              </select>
            </label>
            <template
              v-if="
                ['resident', 'auto'].includes(settings.engines.ghidra.ghidraBackend ?? 'headless')
              "
            >
              <label
                >Python interpreter
                <input
                  v-model="settings.engines.ghidra.pythonPath"
                  placeholder="BINARY_STUDIO_PYGHIDRA_PYTHON / ~/.binary-studio/engines/pyghidra/bin/python"
                />
                <button :disabled="busy" @click="browse('ghidra', 'pythonPath')">Browse</button>
              </label>
              <label
                >JVM memory limit (MiB)
                <input
                  v-model.number="settings.engines.ghidra.jvmMemoryLimit"
                  type="number"
                  min="256"
                  max="8192"
                />
              </label>
              <label
                >Worker process tree memory budget (MiB)
                <input
                  v-model.number="settings.engines.ghidra.maxWorkerMemory"
                  type="number"
                  min="256"
                  max="8192"
                />
              </label>
              <p>
                Uses an existing PyGhidra environment. Startup verifies real JVM and native
                decompiler capabilities. Backend changes apply to new sessions.
              </p>
            </template>
            <label
              >Ghidra installation directory
              <input
                v-model="settings.engines.ghidra.installDirectory"
                placeholder="Directory containing support/analyzeHeadless"
            /></label>
            <label
              >Java home
              <input
                v-model="settings.engines.ghidra.javaHome"
                placeholder="JDK home (auto-detect by default)"
            /></label>
            <p>Java: {{ engine.javaVersion || 'Unknown' }} · {{ engine.javaPath || 'Unknown' }}</p>
          </template>
          <template v-if="engine.id === 'ghidra' || engine.id === 'angr'">
            <label
              v-for="field in [
                'startupTimeoutMs',
                'analysisTimeoutMs',
                'queryTimeoutMs',
                'decompileTimeoutMs'
              ] as const"
              :key="field"
              >{{ field }}
              <input
                v-model.number="settings.engines[engine.id][field]"
                type="number"
                min="1000"
                max="1800000"
            /></label>
          </template>
          <p>{{ engine.status || (engine.available ? 'Available' : 'Not Installed') }}</p>
          <p>
            Architectures:
            {{ engine.architectures.join(', ') || 'Unknown · detected for each binary' }} · Formats:
            {{ engine.formats.join(', ') || 'Unknown · detected for each binary' }}
          </p>
          <div class="capabilities">
            <span v-for="(supported, capability) in engine.capabilities" :key="capability"
              >{{ capability }}: {{ supported ? 'Available' : 'Unavailable' }}</span
            >
          </div>
          <p>Decompiler: {{ engine.decompiler || 'Unavailable' }} · {{ engine.diagnostic }}</p>
          <p v-if="!engine.available">
            Install the external engine, then Detect.
            <a :href="engine.projectUrl" target="_blank">Official project</a>
          </p>
          <button :disabled="busy" @click="reset(engine.id)">Reset</button>
        </article>
        <footer>
          <button :disabled="busy" @click="detect">Detect</button
          ><button :disabled="busy" @click="save">Save &amp; Test Connection</button
          ><span v-if="busy">Checking engines…</span>
        </footer>
      </template>
    </section>
  </div>
</template>
<style scoped>
.engine-settings-backdrop {
  position: fixed;
  inset: 0;
  z-index: 10000;
  background: #0009;
  display: grid;
  place-items: center;
}
.engine-settings {
  width: min(850px, 90vw);
  max-height: 90vh;
  overflow: auto;
  background: #191d25;
  border: 1px solid #444b59;
  padding: 16px;
  color: #cbd2de;
  font: 12px system-ui;
}
.engine-settings header {
  display: flex;
  align-items: center;
  gap: 16px;
  justify-content: space-between;
}
.engine-settings article {
  border-top: 1px solid #343a45;
  padding: 14px 0;
}
.engine-settings label {
  display: flex;
  gap: 8px;
  align-items: center;
  margin: 8px 0;
}
.engine-settings input:not([type='checkbox']) {
  flex: 1;
  min-width: 80px;
}
.engine-settings input,
.engine-settings select,
.engine-settings button {
  background: #252b36;
  color: inherit;
  border: 1px solid #485164;
  padding: 5px 8px;
}
.engine-settings footer,
.capabilities {
  display: flex;
  gap: 12px;
  flex-wrap: wrap;
}
.engine-settings a {
  color: #7aafff;
}
.engine-settings [role='alert'] {
  color: #ff8f8f;
}
</style>
