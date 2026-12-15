<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, useId, watch } from 'vue'
import { MAX_NGINX_BYTES, type NginxCandidate, type NginxResult } from './syntax'
import ProxyPreview from './ProxyPreview.vue'

const props = defineProps<{ disabled: boolean }>()
const emit = defineEmits<{ apply: [candidate: NginxCandidate] }>()
const id = useId()
const section = ref<HTMLDetailsElement>()
const editor = ref<HTMLTextAreaElement>()
const file = ref<HTMLInputElement>()
const format = ref<'auto' | 'nginx' | 'pingora'>('auto')
const formats = [
  { value: 'auto', label: '自动识别' },
  { value: 'nginx', label: 'Nginx' },
  { value: 'pingora', label: 'Pingora YAML' },
]
const source = ref('')
const filename = ref('')
const busy = ref(false)
const blocked = computed(() => busy.value || props.disabled)
const parsed = shallowRef<NginxResult>()
const detected = ref('')
const failure = ref('')
const selected = ref(0)
const candidates = computed(() => parsed.value?.candidates ?? [])
const current = computed(() => candidates.value[selected.value])
const diagnostics = computed(() => [
  ...(parsed.value?.diagnostics ?? []), ...(current.value?.diagnostics ?? []),
].sort((a, b) => a.line - b.line))
const invalid = computed(() => diagnostics.value.some(item => item.level === 'error'))
const choices = computed(() => candidates.value.map((route, value) => {
  const { host, path, listen_port } = route.config
  const error = route.diagnostics.some(item => item.level === 'error')
  const label = (error ? '待修正 · ' : '') + '第 ' + route.line + ' 行 · ' + (host || '待选域名')
    + (listen_port ? ':' + listen_port : '') + (path || '/')
  return { value, label }
}))
const size = computed(() => source.value.length > MAX_NGINX_BYTES
  ? Infinity : new TextEncoder().encode(source.value).length)
const maxSize = MAX_NGINX_BYTES / 1024
const large = computed(() => size.value > MAX_NGINX_BYTES)
const sizeHint = '配置不能超过 ' + maxSize + ' KiB'
const privateKey = /-----BEGIN [^-\r\n]*PRIVATE KEY-----/i
const keyHint = '配置包含私钥，请移除私钥后再导入。入口证书请在「域名与证书」中管理。'
let disposed = false
onBeforeUnmount(() => { disposed = true })

// 编辑原文或切换格式后立即撤下旧预览，防止应用上一次解析的路由。
function resetPreview() {
  parsed.value = undefined
  failure.value = ''
  selected.value = 0
}
watch([source, format], resetPreview, { flush: 'sync' })

async function parse() {
  if (blocked.value || !source.value.trim() || large.value) return
  resetPreview()
  if (privateKey.test(source.value)) {
    failure.value = keyHint
    return
  }
  busy.value = true
  const raw = source.value
  const mode = format.value
  try {
    const yaml = mode === 'nginx' ? undefined : await import('./pingora')
    const pingora = yaml && (mode === 'pingora' || yaml.looksLikePingora(raw))
    const result = pingora ? yaml.parsePingora(raw) : (await import('./index')).parseNginx(raw)
    if (disposed || raw !== source.value || mode !== format.value) return
    detected.value = pingora ? 'Pingora YAML' : 'Nginx'
    selected.value = Math.max(0, result.candidates.findIndex(route => !route.diagnostics.some(d => d.level === 'error')))
    parsed.value = result
  } catch {
    failure.value = '解析失败，请核对格式，或刷新页面后重试。'
  } finally {
    busy.value = false
  }
}

async function chooseFile(event: Event) {
  const input = event.target as HTMLInputElement
  const config = input.files?.[0]
  input.value = ''
  if (!config || blocked.value) return
  resetPreview()
  busy.value = true
  try {
    if (config.size > MAX_NGINX_BYTES) {
      failure.value = sizeHint
      return
    }
    const text = new TextDecoder('utf-8', { fatal: true }).decode(await config.arrayBuffer())
    if (disposed) return
    if (!text.trim()) {
      failure.value = '文件为空，请选择包含路由配置的文本文件。'
      return
    }
    if (privateKey.test(text)) {
      failure.value = keyHint
      return
    }
    source.value = text.replace(/\r\n?/g, '\n')
    filename.value = config.name
  } catch {
    failure.value = '无法读取配置，请检查文件权限和 UTF-8 编码。'
    return
  } finally {
    busy.value = false
  }
  await parse()
}

function selectLine(line: number) {
  const field = editor.value
  if (!field || blocked.value) return
  const rows = field.value.split('\n')
  const index = Math.min(Math.max(0, line - 1), rows.length - 1)
  const offset = rows.slice(0, index).reduce((sum, row) => sum + row.length + 1, 0)
  field.focus()
  field.setSelectionRange(offset, offset + rows[index].length)
  field.scrollTop = Math.max(0, (index - 2) * parseFloat(getComputedStyle(field).lineHeight))
}

function apply() {
  if (blocked.value || !current.value || invalid.value) return
  if (section.value) {
    section.value.open = false
    section.value.querySelector('summary')?.focus()
  }
  emit('apply', current.value)
}
</script>

<template>
  <details ref="section" class="proxy-import">
    <summary>导入配置 <span>Nginx / Pingora YAML</span></summary>
    <div class="panel" :aria-busy="busy">
      <p :id="id + '-hint'">配置仅在浏览器中解析，最大 {{ maxSize }} KiB。请勿粘贴私钥，入口证书在「域名与证书」中管理。</p>
      <div class="tools">
        <label :for="id + '-format'">配置格式</label>
        <a-select :id="id + '-format'" v-model:value="format" :options="formats" :disabled="blocked" />
        <input ref="file" type="file" hidden accept=".conf,.yaml,.yml" :disabled="blocked" @change="chooseFile" />
        <a-button :disabled="blocked" @click="file?.click()">选择本地文件</a-button>
      </div>
      <div class="tools">
        <label :for="id + '-source'">配置原文</label>
        <span v-if="filename">{{ filename }}</span>
        <a-button v-if="source" type="link" size="small" :disabled="blocked" @click="source = ''; filename = ''">清空</a-button>
      </div>
      <textarea :id="id + '-source'" ref="editor" v-model="source" :disabled="blocked" :aria-describedby="id + '-hint'"
        rows="6" spellcheck="false" autocomplete="off" autocapitalize="off" wrap="off"
        placeholder="粘贴 Nginx 配置或 Pingora YAML 路由" @input="filename = ''" />
      <div class="tools">
        <a-button :disabled="blocked || !source.trim() || large" :loading="busy" @click="parse">解析并预览</a-button>
        <span v-if="parsed" role="status">{{ detected }} · {{ candidates.length }} 条路由</span>
      </div>
      <p v-if="failure || large" role="alert" class="error">{{ failure || sizeHint }}</p>
      <template v-if="parsed">
        <template v-if="choices.length > 1">
          <label :for="id + '-route'">选择要填入的路由</label>
          <a-select :id="id + '-route'" v-model:value="selected" :options="choices" :disabled="blocked"
            show-search option-filter-prop="label" />
        </template>
        <ProxyPreview v-if="current" :candidate="current" />
        <p v-else class="error">未找到可导入的路由，请检查格式和上游配置。</p>
        <ul v-if="diagnostics.length" class="diagnostics" aria-label="需核对的配置行">
          <li v-for="(issue, index) in diagnostics" :key="index" :class="issue.level">
            <button type="button" :disabled="blocked" @click="selectLine(issue.line)">第 {{ issue.line }} 行</button>
            <span>{{ issue.level === 'error' ? '无法应用' : '请核对' }} · {{ issue.message }}</span>
          </li>
        </ul>
        <template v-if="current">
          <p v-if="invalid" class="error">请先修正错误，或选择其他路由。</p>
          <p v-else>只填入所选路由。请核对域名和提供端（服务器直连或客户端），确认后再保存。</p>
          <a-button type="primary" class="apply" :disabled="blocked || invalid" @click="apply">应用到表单</a-button>
        </template>
      </template>
    </div>
  </details>
</template>

<style scoped>
.proxy-import { margin-bottom: 16px; border: 1px solid var(--console-border); border-radius: 8px; }
summary { padding: 12px; cursor: pointer; font-weight: 600; color: var(--console-link); }
summary span { font-size: 13px; margin-left: 8px; font-weight: 400; color: var(--console-muted); }
.panel { display: grid; grid-template-columns: minmax(0, 1fr); gap: 10px; padding: 0 12px 12px; }
.panel p, .tools span { font-size: 13px; color: var(--console-muted); margin: 0; overflow-wrap: anywhere; }
.tools { display: flex; align-items: center; flex-wrap: wrap; gap: 6px 10px; }
.tools :deep(.ant-select) { min-width: 148px; flex: 1; }
.tools :deep(.ant-btn-link) { margin-left: auto; }
textarea { background: var(--console-surface-muted); border: 1px solid var(--console-control-border); border-radius: 6px;
  padding: 10px; width: 100%; resize: vertical; color: var(--console-text); font: 13px/20px monospace; }
textarea:focus-visible { outline: 2px solid var(--console-focus); }
.diagnostics { padding: 8px 10px; background: var(--console-surface-muted); margin: 0; max-height: 200px; overflow: auto; }
.diagnostics li { display: flex; gap: 8px; color: var(--console-warning); overflow-wrap: anywhere; font-size: 13px; }
.diagnostics li + li { margin-top: 8px; }
.diagnostics button { padding: 0; border: 0; background: none; color: inherit; text-decoration: underline;
  cursor: pointer; flex: none; align-self: flex-start; font: inherit; }
.panel .error { color: var(--console-danger); }
.apply { justify-self: start; }
</style>
