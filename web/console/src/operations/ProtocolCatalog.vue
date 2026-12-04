<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, shallowRef } from 'vue'
import { Modal, Switch, message } from 'ant-design-vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { clearProtocolLabel, protocolCatalog, saveProtocolLabel, type ProtocolEntry, type ProtocolLabel } from './protocol-api'

const props = defineProps<{ canMaintain: boolean }>()
const keyword = ref('')
const ingress = ref<string>()
const status = ref<string>()
const entries = shallowRef<ProtocolEntry[]>()
const busy = ref(false)
const error = ref('')
const editing = shallowRef<ProtocolEntry>()
const draft = reactive<ProtocolLabel>({ label: '', enabled: true })
const saving = ref(false)
const formError = ref('')
const lifetime = new AbortController()
const { signal } = lifetime
const businessWebProtocols = new Set(['http', 'https', 'ws', 'wss', 'http3'])

const ingresses = computed(() => [...new Set(entries.value?.flatMap(row => row.ingresses.map(item => item.name)))]
  .map(value => ({ value, label: value })))
const statuses = [{ value: 'configured', label: '已配置' }, { value: 'unconfigured', label: '未配置' }]
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => (entries.value ?? []).filter(row =>
  ((!ingress.value && !status.value) || row.ingresses.some(item => (!ingress.value || ingress.value === item.name)
    && (!status.value || item.enabled === (status.value === 'configured'))))
  && matchesKeyword(keyword.value, row.name, row.display_name, row.description,
    ...row.ingresses.flatMap(item => [item.name, item.enabled ? '已配置' : '未配置']))),
  () => [keyword.value, ingress.value, status.value])

async function refresh() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    entries.value = (await protocolCatalog(signal)).filter(row => !businessWebProtocols.has(row.id))
  } catch (reason) {
    if (!signal.aborted) error.value = reason instanceof Error ? reason.message : '读取协议目录失败'
  } finally {
    busy.value = false
  }
}

function edit(entry: ProtocolEntry) {
  if (!props.canMaintain || busy.value) return
  editing.value = entry
  draft.label = entry.label_override?.label ?? ''
  draft.enabled = entry.label_override?.enabled ?? true
  formError.value = ''
}

async function applyLabel(clear = false) {
  const entry = editing.value
  if (!props.canMaintain || !entry || saving.value) return
  const label = draft.label.trim()
  if (!clear && (!label || Array.from(label).length > 60 || /\p{Cc}/u.test(label))) {
    formError.value = label ? '显示名称最多 60 个字符，且不能包含控制字符。' : '请填写显示名称。'
    return
  }
  saving.value = true
  formError.value = ''
  try {
    let updated: ProtocolLabel | null = null
    if (clear) await clearProtocolLabel(entry.id, signal)
    else updated = await saveProtocolLabel(entry.id, { label, enabled: draft.enabled }, signal)
    signal.throwIfAborted()
    entries.value = entries.value?.map(row => row.id === entry.id ? {
      ...row, label_override: updated, display_name: updated?.enabled ? updated.label : row.name,
    } : row)
    editing.value = undefined
    message.success(clear ? '已恢复内置名称' : '协议显示名称已保存')
  } catch (reason) {
    if (!signal.aborted) formError.value = reason instanceof Error ? reason.message : '保存协议显示名称失败'
  } finally {
    saving.value = false
  }
}

function confirmRestore() {
  const entry = editing.value
  if (!props.canMaintain || !entry?.label_override || saving.value) return
  Modal.confirm({
    title: `恢复「${entry.name}」的内置名称？`,
    content: '保存的自定义显示名称将被移除。',
    centered: true, autoFocusButton: 'cancel', maskClosable: false,
    okText: '恢复内置名称', cancelText: '取消', okType: 'danger',
    onOk: () => editing.value?.id === entry.id ? applyLabel(true) : undefined,
  })
}

onMounted(refresh)
onUnmounted(() => lifetime.abort())
</script>

<template>
  <section class="table-panel" :aria-busy="busy">
    <div class="catalog-toolbar">
      <p>查看穿透协议及入口状态。Web 反向代理在「穿透映射 → 路由穿透」配置。</p>
      <a-button :loading="busy" @click="refresh">刷新</a-button>
    </div>
    <div class="tools">
      <a-input-search v-model:value="keyword" aria-label="搜索协议" placeholder="搜索协议、入口或适用场景" allow-clear />
      <a-select v-model:value="ingress" aria-label="按入口筛选协议" placeholder="全部入口" :options="ingresses" allow-clear />
      <a-select v-model:value="status" aria-label="按配置状态筛选协议" placeholder="全部状态" :options="statuses" allow-clear />
    </div>
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <a-spin v-if="busy && !entries" aria-label="加载协议目录" />
    <business-table v-else-if="entries" :data="visibleRows" stripe :row-config="{ keyField: 'id' }" empty-text="暂无协议" :first-row="((page) - 1) * (pageSize)">
      <vxe-column title="协议" min-width="140">
        <template #default="{ row }">
          <span>{{ row.display_name ?? row.name }}</span>
          <span v-if="row.label_override?.enabled" class="builtin-name">内置名称 {{ row.name }}</span>
        </template>
      </vxe-column>
      <vxe-column title="入口状态" min-width="235">
        <template #default="{ row }">
          <div class="catalog-ingresses">
            <a-tag v-for="entry in row.ingresses" :key="entry.name" :color="entry.enabled ? 'green' : undefined">
              {{ entry.name }} · {{ entry.enabled ? '已配置' : '未配置' }}
            </a-tag>
          </div>
        </template>
      </vxe-column>
      <vxe-column field="description" title="适用场景" min-width="240" />
      <vxe-column v-if="canMaintain" title="操作" width="126">
        <template #default="{ row }">
          <a-button type="link" size="small" :disabled="busy" @click="edit(row)">修改名称</a-button>
        </template>
      </vxe-column>
    </business-table>

    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <a-modal :open="Boolean(editing)" :title="`${editing?.name ?? ''} · 显示名称`" :confirm-loading="saving"
      :closable="!saving" :keyboard="!saving" :mask-closable="false" @cancel="!saving && (editing = undefined)">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-form :model="draft" layout="vertical" @finish="applyLabel()">
        <a-form-item label="显示名称" html-for="protocol-display-name" required>
          <a-input id="protocol-display-name" v-model:value="draft.label" :maxlength="120" :disabled="saving"
            placeholder="输入 1 至 60 个字符" />
        </a-form-item>
        <a-form-item label="使用自定义名称" html-for="protocol-label-enabled">
          <Switch id="protocol-label-enabled" v-model:checked="draft.enabled" :disabled="saving" aria-label="使用自定义名称" />
        </a-form-item>
      </a-form>
      <template #footer>
        <a-button v-if="editing?.label_override" :disabled="saving" @click="confirmRestore">恢复内置名称</a-button>
        <a-button :disabled="saving" @click="editing = undefined">取消</a-button>
        <a-button type="primary" :loading="saving" @click="applyLabel()">保存</a-button>
      </template>
    </a-modal>
  </section>
</template>

<style scoped>
.catalog-toolbar { display: flex; align-items: baseline; justify-content: space-between; gap: 16px; margin-bottom: 12px; }
.catalog-toolbar p { margin: 0; color: var(--console-muted); }
.catalog-ingresses { display: flex; flex-wrap: wrap; gap: 6px; padding-block: 4px; }
.catalog-ingresses .ant-tag { margin: 0; }
.builtin-name { display: block; color: var(--console-muted); }
.ant-alert { margin-bottom: 12px; }
</style>
