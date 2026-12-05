<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef } from 'vue'
import { Modal, TabPane as ATabPane, Tabs as ATabs, message } from 'ant-design-vue'
import { ApiError } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { targetHost, validPort } from '../operations/mapping-editor/mapping-target'
import { loadTargetPresets, saveTargetPresets, type TargetPresets } from './api'

const props = defineProps<{ canManage: boolean }>()
type PresetKind = 'addresses' | 'ports'
type PresetRow = { label: string; value: string | number }
type Draft = { kind: PresetKind; original?: PresetRow; label: string; host: string; port: string }
const sections = { addresses: '目的地址', ports: '服务端口' }
const tab = ref<PresetKind>('addresses')
const presets = shallowRef<TargetPresets>()
const editor = ref<Draft>()
const busy = ref(false)
const conflict = ref(false)
const error = ref('')
const formError = ref('')
const keyword = ref('')
const lifetime = new AbortController()
const { signal } = lifetime

const editorDirty = computed(() => {
  const draft = editor.value
  if (!draft) return false
  const original = draft.original ?? { label: '', value: '' }
  const input = draft.kind === 'addresses' ? draft.host.trim() : draft.port.trim()
  const value = draft.kind === 'ports' && /^\d+$/.test(input) ? Number(input) : input
  return draft.label.trim() !== original.label || presetValueKey(value) !== presetValueKey(original.value)
})

function presetValueKey(value: string | number) {
  if (typeof value !== 'string') return value
  if (!value.includes(':')) return value.toLowerCase()
  const address = value.replace(/^\[(.+)\]$/, '$1')
  try {
    return new URL('http://[' + address + ']').hostname
  } catch {
    return value
  }
}

function rowsFor(kind: PresetKind, snapshot: TargetPresets | undefined = presets.value): PresetRow[] {
  if (!snapshot) return []
  return kind === 'addresses'
    ? snapshot.addresses.map(({ label, host }) => ({ label, value: host }))
    : snapshot.ports.map(({ label, port }) => ({ label, value: port }))
}

const { page, pageSize, total, visibleRows, setPage } = useListPage(() => rowsFor(tab.value)
  .filter(row => matchesKeyword(keyword.value, row.label, String(row.value))), () => [keyword.value, tab.value])

function edit(original?: PresetRow) {
  if (!props.canManage || !presets.value || busy.value) return
  editor.value = {
    kind: tab.value, original, label: original?.label ?? '',
    host: typeof original?.value === 'string' ? original.value : '',
    port: typeof original?.value === 'number' ? String(original.value) : '',
  }
  formError.value = ''
  conflict.value = false
}

const sameRow = (left: PresetRow, right: PresetRow) => left.value === right.value && left.label === right.label

async function refresh(keepDraft = false) {
  if (busy.value) return
  busy.value = true
  const feedback = keepDraft ? formError : error
  feedback.value = ''
  try {
    const snapshot = await loadTargetPresets(signal)
    signal.throwIfAborted()
    presets.value = snapshot
    const draft = keepDraft ? editor.value : undefined
    const original = draft?.original
    if (draft && original && !rowsFor(draft.kind, snapshot).some(row => sameRow(row, original))) {
      formError.value = '这条常用目标已被修改或删除。当前输入仍保留，请关闭后按最新列表重新编辑。'
      return
    }
    conflict.value = false
  } catch (reason) {
    if (!signal.aborted) feedback.value = reason instanceof Error ? reason.message : '加载常用目标失败'
  } finally {
    busy.value = false
  }
}

function changedRows(snapshot: TargetPresets, kind: PresetKind, original?: PresetRow, updated?: PresetRow) {
  const rows = rowsFor(kind, snapshot)
  if (updated && rows.some(row => row.value === updated.value && (!original || !sameRow(row, original)))) {
    throw new Error(`此${sections[kind]}已存在`)
  }
  const index = original ? rows.findIndex(row => sameRow(row, original)) : rows.length
  if (index < 0) throw new Error('常用目标已变化，请刷新列表')
  rows.splice(index, original ? 1 : 0, ...(updated ? [updated] : []))
  return kind === 'addresses'
    ? { ...snapshot, addresses: rows.map(row => ({ label: row.label, host: String(row.value) })) }
    : { ...snapshot, ports: rows.map(row => ({ label: row.label, port: Number(row.value) })) }
}

async function save() {
  const draft = editor.value
  const snapshot = presets.value
  if (!draft || !snapshot || !props.canManage || busy.value || conflict.value || !editorDirty.value) return
  formError.value = ''
  busy.value = true
  try {
    const label = draft.label.trim()
    if (!label) throw new Error('请填写名称')
    if (Array.from(label).length > 60 || /\p{Cc}/u.test(label)) throw new Error('名称最多 60 个字符，且不能包含控制字符')
    const portText = draft.port.trim()
    if (draft.kind === 'addresses' && !draft.host.trim()) throw new Error('请填写目的地址')
    if (draft.kind === 'ports' && !portText) throw new Error('请填写服务端口')
    const port = /^\d+$/.test(portText) ? Number(portText) : undefined
    const value = draft.kind === 'addresses' ? targetHost(draft.host).toLowerCase() : port
    if (typeof value !== 'string' && !validPort(value)) throw new Error('端口须为 1 至 65535 的整数')
    const replacement = changedRows(snapshot, draft.kind, draft.original, { label, value })
    const saved = await saveTargetPresets(replacement, signal)
    signal.throwIfAborted()
    presets.value = saved
    editor.value = undefined
    message.success('常用目标已保存')
  } catch (reason) {
    if (signal.aborted) return
    conflict.value = reason instanceof ApiError && reason.status === 409
    formError.value = conflict.value ? '列表已更新。请加载最新列表后重试，当前输入已保留。'
      : reason instanceof Error ? reason.message : '保存常用目标失败'
  } finally {
    busy.value = false
  }
}

function remove(kind: PresetKind, row: PresetRow) {
  const snapshot = presets.value
  if (!props.canManage || !snapshot || busy.value) return
  Modal.confirm({
    title: `删除「${row.label}」？`, content: `${sections[kind]}  ${row.value}`,
    okText: '删除', cancelText: '取消', okType: 'danger', autoFocusButton: 'cancel', centered: true, maskClosable: false,
    async onOk() {
      if (busy.value || !props.canManage) return
      busy.value = true
      error.value = ''
      try {
        const saved = await saveTargetPresets(changedRows(snapshot, kind, row), signal)
        signal.throwIfAborted()
        presets.value = saved
        message.success('常用目标已删除')
      } catch (reason) {
        if (!signal.aborted) error.value = reason instanceof Error ? reason.message : '删除常用目标失败'
      } finally {
        busy.value = false
      }
    },
  })
}

onMounted(() => void refresh())
onUnmounted(() => lifetime.abort())
</script>

<template>
  <section class="table-panel" aria-label="常用目标" :aria-busy="busy">
    <a-alert v-if="error" class="preset-alert" type="error" show-icon :message="error" />
    <a-tabs v-model:active-key="tab" @change="keyword = ''">
      <a-tab-pane v-for="(section, key) in sections" :key="key" :tab="section">
        <div v-if="tab === key" class="preset-content">
          <div class="tools">
            <a-input-search v-model:value="keyword" :aria-label="`搜索${section}`" :placeholder="`搜索名称或${section}`" allow-clear />
            <a-button :loading="busy" @click="refresh()">刷新</a-button>
            <a-button v-if="canManage" type="primary" :disabled="busy || !presets" @click="edit()">添加{{ section }}</a-button>
          </div>
          <business-table :data="visibleRows" :loading="busy" custom-selection
            :row-config="{ keyField: 'value' }" :empty-text="`暂无${section}`" :first-row="(page - 1) * pageSize">
            <vxe-column field="label" title="名称" min-width="136" class-name="wrap-table-cell" />
            <vxe-column field="value" :title="section" min-width="140" class-name="wrap-table-cell" />
            <vxe-column v-if="canManage" title="操作" width="126">
              <template #default="{ row }">
                <a-button type="link" size="small" :disabled="busy" @click="edit(row)">编辑</a-button>
                <a-button type="link" size="small" danger :disabled="busy" @click="remove(key, row)">删除</a-button>
              </template>
            </vxe-column>
          </business-table>
          <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
        </div>
      </a-tab-pane>
    </a-tabs>
    <BusinessDrawer v-if="editor && canManage" modal :width="520" :title="`${editor.original ? '编辑' : '添加'}${sections[editor.kind]}`"
      :busy="busy" :dirty="editorDirty" @close="editor = undefined">
      <a-alert v-if="formError" class="preset-alert" type="error" show-icon :message="formError">
        <template v-if="conflict" #action><a-button size="small" :disabled="busy" @click="refresh(true)">加载最新列表</a-button></template>
      </a-alert>
      <a-form layout="vertical" @submit.prevent="save">
        <a-form-item label="名称" html-for="preset-label" required>
          <a-input id="preset-label" v-model:value="editor.label" :maxlength="120" :disabled="busy" />
        </a-form-item>
        <a-form-item v-if="editor.kind === 'addresses'" label="目的地址" html-for="preset-address" required>
          <a-input id="preset-address" v-model:value="editor.host" :maxlength="253" :disabled="busy" placeholder="127.0.0.1 或 app.internal" />
        </a-form-item>
        <a-form-item v-else label="服务端口" html-for="preset-port" required>
          <a-input id="preset-port" v-model:value="editor.port" inputmode="numeric" :disabled="busy" />
        </a-form-item>
        <button type="submit" hidden />
      </a-form>
      <template #footer="{ requestClose }">
        <a-button :disabled="busy" @click="requestClose">取消</a-button>
        <a-button type="primary" :disabled="busy || conflict || !editorDirty" :loading="busy" @click="save">保存</a-button>
      </template>
    </BusinessDrawer>
  </section>
</template>

<style scoped>
.preset-alert { margin-block-end: 12px; }
.preset-content { min-inline-size: 0; }
</style>
