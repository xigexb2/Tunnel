<!-- 原生客户端的扩展草稿由表单和文件共同编辑，服务端版本与设备回执单独维护。 -->
<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef, watch } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, api, type Client } from '../../api'
import type { ConfigurationFilters } from '../../history/configuration/api'
import ExtensionForm from './ExtensionForm.vue'
import ExtensionTransfer from './ExtensionTransfer.vue'
import { formatOptions, readFile, signature, type Format } from './codec'
import type { ExtensionProfile } from './model'
import { useExtensionDraft } from './useExtensionDraft'

type Snapshot = { revision: string; profile: ExtensionProfile; applied_revision: string; applied: boolean }
const props = defineProps<{ device: Client; canConfigure: boolean; canReadHistory: boolean; active: boolean }>()
const emit = defineEmits<{ saving: [value: boolean]; dirty: [value: boolean]; history: [filters: ConfigurationFilters] }>()
const modes = [{ label: '表单配置', value: 'form' }, { label: '配置文件', value: 'file' }]
const request = new AbortController()
const path = '/clients/' + encodeURIComponent(props.device.id) + '/runtime-extensions'
const {
  mode, format, draft, initial, contents, changed, error, notice, transfer, clearFeedback,
  update, reset, current, switchMode, convert, check, preview, applyImport,
} = useExtensionDraft()
const saved = shallowRef<Snapshot>()
const busy = ref(false)
const reading = ref(false)
const editing = ref(false)
const loading = computed(() => busy.value || reading.value)
const picker = ref<HTMLInputElement>()
const confirm = ref<'discard' | 'clear'>()
const conflict = ref(false)
const refreshError = ref('')
const paused = computed(() => loading.value || !!transfer.value || editing.value || !!confirm.value)
const progress = computed(() => {
  const snapshot = saved.value
  if (!snapshot || snapshot.revision === '0') return { text: '尚未下发', color: undefined }
  if (snapshot.applied_revision !== snapshot.revision) return { text: '等待客户端确认', color: 'orange' }
  if (snapshot.applied) return { text: '已生效', color: 'green' }
  if (!props.device.online) return { text: '客户端离线，等待确认', color: 'orange' }
  return { text: '客户端未生效', color: 'red' }
})
const canSave = computed(() => props.canConfigure && !!saved.value && !conflict.value && changed.value && !loading.value)
watch(changed, value => emit('dirty', value), { immediate: true })
watch(() => props.canConfigure, allowed => {
  if (!allowed) {
    editing.value = false
    confirm.value = undefined
    transfer.value = undefined
    if (saved.value) reset(saved.value.profile)
  }
})

let refreshTimer: ReturnType<typeof setInterval> | undefined
let refreshing = false
let generation = 0

function applySnapshot(snapshot: Snapshot) {
  saved.value = snapshot
  reset(snapshot.profile)
  conflict.value = false
  refreshError.value = ''
}

async function load() {
  if (loading.value) return
  generation++
  clearFeedback()
  busy.value = true
  try {
    applySnapshot(await api<Snapshot>(path, 'GET', undefined, request.signal))
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取扩展配置失败'
  } finally { busy.value = false }
}

/** 迟到的轮询不能覆盖保存结果、打开的表单、文件预览或尚未提交的文本。 */
async function refreshProgress() {
  const snapshot = saved.value
  if (!snapshot || document.visibilityState !== 'visible' || !props.active || paused.value || refreshing || conflict.value) return
  const version = generation
  refreshing = true
  try {
    const latest = await api<Snapshot>(path, 'GET', undefined, request.signal)
    if (version !== generation || paused.value || request.signal.aborted || !props.active) return
    refreshError.value = ''
    if (latest.revision === snapshot.revision) saved.value = latest
    else if (changed.value) conflict.value = true
    else applySnapshot(latest)
  } catch (reason) {
    if (version === generation && !request.signal.aborted) {
      refreshError.value = reason instanceof Error ? reason.message : '加载客户端确认结果失败'
    }
  } finally { refreshing = false }
}

/** 文件在浏览器中解析，取消选择、校验失败和关闭预览均不影响当前草稿。 */
async function selectFile() {
  const input = picker.value
  const file = input?.files?.[0]
  if (input) input.value = ''
  if (!file || paused.value || !props.canConfigure) return
  // 已保存配置可能因历史版本或客户端拒绝而暂时无法通过当前校验。
  // 这时仍允许导入一份完整文件，并只提供替换草稿的路径。
  const base = current() ?? { plugins: [], virtual_networks: [] }
  reading.value = true
  try {
    const incoming = await readFile(file)
    if (!request.signal.aborted && props.canConfigure && props.active) transfer.value = { base, incoming }
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '导入失败，请检查配置文件。'
  } finally { reading.value = false }
}

function acceptImport(profile: ExtensionProfile, target: Format) {
  if (props.canConfigure && transfer.value?.incoming) applyImport(profile, target)
}

/** 保存前重新使用当前编辑模式的值。停用全部扩展需二次确认。 */
async function save(confirmed = false) {
  const snapshot = saved.value
  if (!canSave.value || !snapshot || paused.value) return
  const profile = current()
  if (!profile) return
  if (signature(profile) === initial.value) {
    update(profile)
    notice.value = '与已保存配置一致，无需重复下发。'
    return
  }
  if (!confirmed && !profile.plugins.length && !profile.virtual_networks.length) {
    confirm.value = 'clear'
    return
  }
  generation++
  busy.value = true
  emit('saving', true)
  try {
    const result = await api<Snapshot>(path, 'PUT', {
      expected_revision: snapshot.revision, profile,
    }, request.signal)
    if (request.signal.aborted) return
    applySnapshot(result)
    message.success('扩展配置已保存')
  } catch (reason) {
    if (request.signal.aborted) return
    if (reason instanceof ApiError && reason.status === 409) conflict.value = true
    else error.value = reason instanceof Error ? reason.message : '保存扩展配置失败'
  } finally {
    busy.value = false
    emit('saving', false)
  }
}

function confirmAction() {
  const action = confirm.value
  confirm.value = undefined
  if (action === 'clear') void save(true)
  else if (action === 'discard' && saved.value) {
    if (conflict.value) void load()
    else reset(saved.value.profile)
  }
}

onMounted(() => {
  void load()
  refreshTimer = setInterval(() => void refreshProgress(), 4_000)
})
onUnmounted(() => {
  clearInterval(refreshTimer)
  request.abort()
})
</script>

<template>
  <section aria-label="客户端插件与虚拟网络" class="extensions">
    <a-spin :spinning="busy">
      <template v-if="saved">
        <header class="row">
          <div class="group revisions">
            <a-tag :color="progress.color">{{ progress.text }}</a-tag>
            <span>已保存版本 {{ saved.revision }}</span>
            <span v-if="saved.applied_revision !== '0'">客户端确认版本 {{ saved.applied_revision }}</span>
          </div>
          <a-button v-if="canReadHistory" type="link" size="small" :disabled="paused"
            @click="emit('history', { kind: 'device_runtime', device: device.id })">配置记录</a-button>
        </header>
        <a-alert v-if="conflict" type="warning" show-icon
          message="已有更新版本。当前草稿已保留，请先导出草稿，再加载最新配置并合并修改。">
          <template #action>
            <a-button size="small" :disabled="paused" @click="confirm = 'discard'">加载最新配置</a-button>
          </template>
        </a-alert>
        <a-alert v-if="refreshError" type="warning" :message="refreshError" show-icon />
        <div class="row tools">
          <a-radio-group :value="mode" :options="modes" option-type="button" aria-label="配置方式"
            :disabled="paused" @change="switchMode($event.target.value)" />
          <div class="group">
            <input ref="picker" type="file" hidden accept=".json,.yaml,.yml" aria-label="选择扩展配置文件" @change="selectFile" />
            <a-button v-if="canConfigure" :disabled="paused" :loading="reading" @click="picker?.click()">导入文件</a-button>
            <a-button :disabled="paused" @click="preview">预览与导出</a-button>
          </div>
        </div>
        <ExtensionForm v-if="mode === 'form'" :model-value="draft" :readonly="!canConfigure" :disabled="loading"
          @update:model-value="update($event)" @editing="editing = $event" />
        <div v-else class="file">
          <div class="row">
            <a-radio-group :value="format" :options="formatOptions" :disabled="paused" size="small"
              option-type="button" aria-label="文件格式" @change="convert($event.target.value)" />
            <a-button v-if="canConfigure" size="small" :disabled="paused" @click="convert(format)">格式化</a-button>
          </div>
          <p>编辑整份扩展配置，省略的列表会被清空。切换格式或返回表单时按字段转换，不保留注释。</p>
          <textarea v-model="contents" :readonly="!canConfigure || paused" rows="15" wrap="off" spellcheck="false"
            :aria-label="'扩展配置 ' + format.toUpperCase()" :aria-invalid="!!error" @input="clearFeedback" />
        </div>
      </template>
      <a-alert v-if="error" type="error" :message="error" role="alert" show-icon />
      <a-alert v-else-if="notice" type="success" :message="notice" role="status" show-icon />
      <footer v-if="saved" class="row">
        <span>{{ changed ? '草稿尚未保存' : canConfigure ? '保存后由客户端确认生效' : '仅查看，可复制或下载配置' }}</span>
        <div class="group">
          <a-button v-if="changed && !conflict" :disabled="paused" @click="confirm = 'discard'">撤销更改</a-button>
          <a-button :disabled="paused" @click="check">校验</a-button>
          <a-button v-if="canConfigure" type="primary" :loading="busy" :disabled="!canSave || paused" @click="save()">保存配置</a-button>
        </div>
      </footer>
      <a-button v-else-if="!busy" @click="load">重新加载</a-button>
    </a-spin>
    <ExtensionTransfer v-if="transfer" :base="transfer.base" :incoming="transfer.incoming" :format="format"
      :can-apply="canConfigure && !loading" @apply="acceptImport" @close="transfer = undefined" />
    <a-modal v-if="confirm" open :title="confirm === 'clear' ? '停用全部扩展' : '放弃当前草稿'"
      :ok-text="confirm === 'clear' ? '保存并停用' : '放弃草稿'" :ok-button-props="{ danger: true }"
      @cancel="confirm = undefined" @ok="confirmAction">
      {{ confirm === 'clear' ? '客户端应用后将停止所有插件和虚拟网络，依赖它们的连接会中断。'
        : '将重新载入已保存的配置，当前未保存的修改会丢失。' }}
    </a-modal>
  </section>
</template>

<style scoped>
.extensions { min-width: 0; overflow-wrap: anywhere; }
.row, .group { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.row { justify-content: space-between; }
.revisions, footer, p { font-size: 13px; color: var(--console-muted); }
.tools { margin-block: 18px; }
footer { margin-top: 18px; padding-top: 14px; border-top: 1px solid var(--console-border); }
.extensions :deep(.ant-alert) { margin-top: 12px; }
.extensions :deep(.ant-tag) { margin: 0; }
.file { display: grid; grid-template-columns: minmax(0, 1fr); gap: 10px; }
p { margin: 0; }
textarea { width: 100%; padding: 12px; font: 13px/1.6 monospace; tab-size: 2; color: var(--console-text);
  background: var(--console-surface-muted); border: 1px solid var(--console-control-border); border-radius: 6px;
  min-height: 160px; max-height: 54dvh; resize: vertical; }
textarea[aria-invalid="true"] { border-color: var(--console-danger); }
</style>
