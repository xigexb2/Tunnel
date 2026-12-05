<script setup lang="ts">
import { formatDuration } from '../display/quantities'
import { computed, onMounted, onUnmounted, reactive, ref, shallowRef } from 'vue'
import { Tabs as ATabs, TabPane as ATabPane, message } from 'ant-design-vue'
import { when } from '../notifications/api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import { useCompactContent } from '../layout/useCompactContent'
import LogSettingsForm from './LogSettingsForm.vue'
import ListPagination from '../lists/ListPagination.vue'
import RecordTime from '../lists/RecordTime.vue'
import {
  clearSystemLogs, getSystemLogs, logLevels, saveLogSettings, type LogLevel, type LogSettings, type SystemLogFilter, type SystemLogRow,
} from './log-api'
import './records.css'

const props = defineProps<{ canManage: boolean }>()
const compact = useCompactContent()
const ranges = [
  { value: 3600, label: '近 1 小时' }, { value: 21_600, label: '近 6 小时' },
  { value: 86_400, label: '近 24 小时' }, { value: 604_800, label: '近 7 天' },
  { value: 2_592_000, label: '近 30 天' }, { value: 0, label: '自定义时间' },
]
const tones = { debug: 'info', info: 'ok', warn: 'warn', error: 'danger' }
const components = new Map([
  ['server', '服务端'], ['gateway', '网关'], ['management', '管理接口'], ['storage', '数据存储'],
  ['notifications', '通知'], ['session', '会话'], ['logging', '日志'],
])
const initialFilters = () => ({ range: 3600, from: '', to: '', level: undefined as LogLevel | undefined, component: '', keyword: '' })
const draft = reactive(initialFilters())
const applied = shallowRef(initialFilters())
const result = ref<Awaited<ReturnType<typeof getSystemLogs>>>()
const details = ref<SystemLogRow>()
const busy = ref(false)
const saving = ref(false)
const clearing = ref(false)
const runtimeSettings = ref<LogSettings>()
const settingsDirty = ref(false)
const active = ref<SystemLogFilter>({})
const page = ref(1)
const pageSize = ref(10)
const error = ref('')
const settingsError = ref('')
const notice = ref('')
const clearTarget = ref<{ filter: SystemLogFilter; total: number }>()
const lifetime = new AbortController()
let request: AbortController | undefined

const hasFilter = computed(() => Object.values(active.value).some(value => value !== undefined))
const canClear = computed(() => props.canManage && hasFilter.value && (result.value?.total ?? 0) > 0 && !busy.value && !error.value)

function levelLabel(level: LogLevel) {
  return logLevels.find(option => option.value === level)?.label ?? '未知级别'
}

function componentLabel(component: string) {
  return components.get(component) ?? '未知组件'
}

async function copyLog() {
  const content = details.value?.message
  if (content == null) return
  try {
    await navigator.clipboard.writeText(content)
    message.success('已复制日志内容')
  } catch {
    message.error('复制失败，可以选中日志内容并手动复制。')
  }
}

async function load(filter: SystemLogFilter, nextPage = 1, size = pageSize.value) {
  request?.abort()
  const controller = new AbortController()
  request = controller
  busy.value = true
  error.value = ''
  try {
    const data = await getSystemLogs(filter, nextPage, size, controller.signal)
    if (controller.signal.aborted) return
    const lastPage = Math.max(1, Math.ceil(data.total / data.page_size))
    if (data.page > lastPage) {
      await load(filter, lastPage, size)
      return
    }
    active.value = filter
    result.value = data
    page.value = data.page
    pageSize.value = data.page_size
  } catch (reason) {
    if (!controller.signal.aborted) {
      error.value = reason instanceof Error ? reason.message : '无法读取系统日志'
      result.value = undefined
    }
  } finally {
    if (request === controller) busy.value = false
  }
}

function resolveFilter(selected: ReturnType<typeof initialFilters>): SystemLogFilter | undefined {
  const now = Math.floor(Date.now() / 1000)
  const custom = selected.range === 0
  const from = custom ? (selected.from ? Math.floor(Date.parse(selected.from) / 1000) : undefined) : now - selected.range
  const to = custom && selected.to ? Math.floor(Date.parse(selected.to) / 1000) : now
  if (custom) {
    if (from === undefined && !selected.to) error.value = '请至少选择开始时间或结束时间。'
    else if (!Number.isFinite(to) || to < 0) error.value = '请重新选择有效的结束时间。'
    else if (from !== undefined && (!Number.isFinite(from) || from < 0)) error.value = '请重新选择有效的开始时间。'
    else if (from !== undefined && from > to) error.value = '开始时间须早于或等于结束时间。'
    else error.value = ''
    if (error.value) return
  }
  const component = selected.component.trim()
  const componentCode = [...components].find(([, label]) => label === component)?.[0] ?? component
  const keyword = selected.keyword.trim()
  const bytes = new TextEncoder()
  if (bytes.encode(componentCode).length > 64) {
    error.value = '组件筛选最多 64 字节，请缩短组件名称。'
    return
  }
  if (bytes.encode(keyword).length > 160) {
    error.value = '搜索关键词最多 160 字节，请缩短关键词。'
    return
  }
  return { from, to, level: selected.level, component: componentCode || undefined, keyword: keyword || undefined }
}

function search() {
  if (saving.value || clearing.value) return
  const selected = { ...draft }
  const filter = resolveFilter(selected)
  if (!filter) return
  applied.value = selected
  notice.value = ''
  void load(filter)
}

function refresh() {
  if (saving.value || clearing.value) return
  const filter = resolveFilter(applied.value)
  if (filter) void load(filter, page.value)
}

function reset() {
  Object.assign(draft, initialFilters())
  search()
}

function changePage(nextPage: number, size: number) {
  void load(active.value, size === pageSize.value ? nextPage : 1, size)
}

async function save(settings: LogSettings) {
  if (!props.canManage || saving.value) return
  saving.value = true
  settingsError.value = ''
  notice.value = ''
  try {
    const saved = await saveLogSettings(settings, lifetime.signal)
    if (lifetime.signal.aborted) return
    runtimeSettings.value = saved
    if (result.value) result.value = { ...result.value, settings: saved }
    notice.value = '日志配置已应用'
    await load(active.value, page.value)
  } catch (reason) {
    if (!lifetime.signal.aborted) settingsError.value = reason instanceof Error ? reason.message : '无法保存日志配置'
  } finally {
    saving.value = false
  }
}

function openSettings() {
  if (!result.value) return
  settingsDirty.value = false
  settingsError.value = ''
  notice.value = ''
  runtimeSettings.value = result.value.settings
}

function confirmClear() {
  if (canClear.value && result.value) clearTarget.value = { filter: { ...active.value }, total: result.value.total }
}

async function clear() {
  const target = clearTarget.value
  if (!target || !props.canManage || clearing.value) return
  clearing.value = true
  error.value = ''
  try {
    const { deleted } = await clearSystemLogs(target.filter, lifetime.signal)
    clearTarget.value = undefined
    notice.value = '已清理 ' + deleted.toLocaleString('zh-CN') + ' 条系统日志'
    await load(target.filter)
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法清理系统日志'
  } finally {
    clearing.value = false
  }
}

onMounted(search)
onUnmounted(() => {
  request?.abort()
  lifetime.abort()
})
</script>

<template>
  <section class="monitor-records" aria-labelledby="monitor-system-logs">
    <header class="monitor-records__header">
      <div>
        <h2 id="monitor-system-logs">系统日志</h2>
        <p>按时间、级别和组件查找当前网关进程的日志</p>
      </div>
      <div v-if="result" class="log-stats" aria-label="日志缓冲区统计">
        <span>已保留 {{ result.stats.stored }} / {{ result.stats.capacity }}</span>
        <span>已写入 {{ result.stats.written }}</span>
        <span :class="{ 'log-stats__dropped': result.stats.dropped > 0 }">已丢弃 {{ result.stats.dropped }}</span>
      </div>
    </header>
    <form @submit.prevent="search">
      <div class="monitor-records__filters">
        <label>时间范围 <a-select v-model:value="draft.range" aria-label="日志时间范围" :options="ranges" /></label>
        <template v-if="draft.range === 0">
          <label>开始时间 <a-input v-model:value="draft.from" type="datetime-local" /></label>
          <label>结束时间 <a-input v-model:value="draft.to" type="datetime-local" /></label>
        </template>
        <label>级别 <a-select v-model:value="draft.level" aria-label="日志级别" :options="logLevels" allow-clear placeholder="全部级别" /></label>
        <label>组件 <a-input v-model:value="draft.component" :maxlength="64" allow-clear placeholder="输入组件名称或标识" /></label>
        <label>关键词 <a-input v-model:value="draft.keyword" :maxlength="160" allow-clear placeholder="搜索组件、级别或日志内容" /></label>
      </div>
      <p v-if="draft.range === 0" class="monitor-records__text">至少选择一个时间，结束时间留空时使用当前时间。</p>
      <div class="monitor-records__actions">
        <a-button type="primary" html-type="submit" :disabled="saving || clearing" :loading="busy">搜索</a-button>
        <a-button :disabled="saving || clearing" :loading="busy" @click="refresh">刷新</a-button>
        <a-button :disabled="busy || saving || clearing" @click="reset">重置</a-button>
        <a-button v-if="canManage && result" @click="openSettings">运行时配置</a-button>
        <a-button v-if="canManage" danger :disabled="!canClear" @click="confirmClear">清理当前筛选结果</a-button>
      </div>
    </form>
    <a-alert v-if="error" class="monitor-records__notice" :message="error" type="error" show-icon />
    <a-alert v-if="notice" class="monitor-records__notice" :message="notice" type="success" show-icon />
    <div class="monitor-records__surface" :aria-busy="busy">
      <business-table custom-selection :data="result?.items ?? []" :loading="busy" :row-config="{ keyField: 'id' }"
        :empty-text="error ? '日志读取失败' : '没有符合筛选条件的日志'" :first-row="((page) - 1) * (pageSize)">
        <vxe-column field="message" title="日志" :min-width="compact ? 116 : 230">
          <template #default="{ row }">
            <span class="monitor-records__preview">{{ row.message }}</span>
            <div v-if="compact" class="monitor-records__row-meta">
              <RecordTime :seconds="row.occurred_at" />
              <span class="monitor-records__badge" :data-tone="tones[(row as SystemLogRow).level]">{{ levelLabel(row.level) }}</span>
            </div>
          </template>
        </vxe-column>
        <vxe-column v-if="!compact" title="时间" width="144">
          <template #default="{ row }"><RecordTime :seconds="row.occurred_at" /></template>
        </vxe-column>
        <vxe-column v-if="!compact" title="级别" width="80">
          <template #default="{ row }"><span class="monitor-records__badge" :data-tone="tones[(row as SystemLogRow).level]">{{ levelLabel(row.level) }}</span></template>
        </vxe-column>
        <vxe-column v-if="!compact" field="component" title="组件" min-width="138">
          <template #default="{ row }"><span class="monitor-records__text">{{ componentLabel(row.component) }}</span></template>
        </vxe-column>
        <vxe-column title="操作" width="72" fixed="right">
          <template #default="{ row }"><a-button type="link" @click="details = row">详情</a-button></template>
        </vxe-column>
      </business-table>
      <ListPagination :page="page" :page-size="pageSize" :total="result?.total ?? 0" :disabled="busy || clearing || saving" @change="changePage" />
    </div>
    <BusinessDrawer v-if="details" modal title="日志详情" :description="componentLabel(details.component)" @close="details = undefined">
      <template #summary>
        <div class="monitor-records__summary">
          <span>{{ when(details.occurred_at) }}</span>
          <span class="monitor-records__badge" :data-tone="tones[details.level]">{{ levelLabel(details.level) }}</span>
          <span v-if="details.component">组件标识 <code>{{ details.component }}</code></span>
        </div>
      </template>
      <pre class="monitor-records__message">{{ details.message }}</pre>
      <template #footer>
        <a-button @click="copyLog">复制日志</a-button>
        <a-button type="primary" @click="details = undefined">关闭</a-button>
      </template>
    </BusinessDrawer>
    <BusinessDrawer v-if="canManage && runtimeSettings" title="运行时日志配置" :width="620" :busy="saving"
      :dirty="settingsDirty" @close="runtimeSettings = undefined">
      <template #summary>
        <div class="log-stats">
          <span v-if="result">已保留 {{ result.stats.stored }} / {{ result.stats.capacity }}</span>
          <span>当前保留 {{ formatDuration(runtimeSettings.retention_hours * 3_600_000) }}</span>
        </div>
      </template>
      <a-alert v-if="settingsError" class="monitor-records__notice" :message="settingsError" type="error" show-icon />
      <a-alert v-if="notice" class="monitor-records__notice" :message="notice" type="success" show-icon />
      <a-tabs>
        <a-tab-pane key="settings" tab="采样与保留">
          <LogSettingsForm v-model:dirty="settingsDirty" :settings="runtimeSettings" :busy="saving" @apply="save" />
        </a-tab-pane>
      </a-tabs>
    </BusinessDrawer>
    <a-modal v-if="canManage && clearTarget" :open="true" centered title="清理系统日志" ok-text="确认清理" cancel-text="取消"
      :ok-button-props="{ danger: true }" :confirm-loading="clearing" :mask-closable="false"
      :keyboard="!clearing" :closable="!clearing" :cancel-button-props="{ disabled: clearing }"
      @ok="clear" @cancel="!clearing && (clearTarget = undefined)">
      <p>将永久清理符合当前筛选条件的系统日志，当前共 {{ clearTarget.total }} 条。</p>
      <a-alert v-if="error" :message="error" type="error" show-icon />
    </a-modal>
  </section>
</template>

<style scoped>
.log-stats { display: flex; flex-wrap: wrap; gap: 6px; color: var(--console-muted); }
.log-stats span { padding: 3px 8px; border-radius: 6px; background: var(--console-surface-muted); font-size: 12px; }
.log-stats__dropped { color: var(--console-warning); }
</style>
