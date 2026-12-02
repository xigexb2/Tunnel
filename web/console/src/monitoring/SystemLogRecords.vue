<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { when } from '../notifications/api'
import LogSettingsForm from './LogSettingsForm.vue'
import ListPagination from '../lists/ListPagination.vue'
import {
  clearSystemLogs, getSystemLogs, logLevels, saveLogSettings, type LogLevel, type LogSettings, type SystemLogFilter,
} from './log-api'
import './records.css'

const props = defineProps<{ canManage: boolean }>()
const ranges = [
  { value: 3600, label: '近 1 小时' }, { value: 21_600, label: '近 6 小时' },
  { value: 86_400, label: '近 24 小时' }, { value: 604_800, label: '近 7 天' },
  { value: 2_592_000, label: '近 30 天' }, { value: 0, label: '自定义时间' },
]
const tones = { debug: 'info', info: 'ok', warn: 'warn', error: 'danger' }
const initialFilters = () => ({ range: 3600, from: '', to: '', level: undefined as LogLevel | undefined, component: '', keyword: '' })
const draft = reactive(initialFilters())
const result = ref<Awaited<ReturnType<typeof getSystemLogs>>>()
const busy = ref(false)
const saving = ref(false)
const clearing = ref(false)
const settingsOpen = ref(false)
const active = ref<SystemLogFilter>({})
const page = ref(1)
const pageSize = ref(10)
const error = ref('')
const notice = ref('')
const clearTarget = ref<{ filter: SystemLogFilter; total: number }>()
const lifetime = new AbortController()
let request: AbortController | undefined

const hasFilter = computed(() => Object.values(active.value).some(value => value !== undefined))
const canClear = computed(() => props.canManage && hasFilter.value && (result.value?.total ?? 0) > 0 && !busy.value && !error.value)

function levelLabel(level: LogLevel) {
  return logLevels.find(option => option.value === level)?.label ?? level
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

function search() {
  if (saving.value || clearing.value) return
  const now = Math.floor(Date.now() / 1000)
  const custom = draft.range === 0
  const from = custom ? (draft.from ? Math.floor(Date.parse(draft.from) / 1000) : undefined) : now - draft.range
  const to = custom && draft.to ? Math.floor(Date.parse(draft.to) / 1000) : now
  if (custom && (from === undefined && !draft.to || !Number.isFinite(to)
    || from !== undefined && (!Number.isFinite(from) || from > to))) {
    error.value = '请选择有效的时间范围。'
    return
  }
  notice.value = ''
  void load({ from, to, level: draft.level, component: draft.component.trim() || undefined, keyword: draft.keyword.trim() || undefined })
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
  error.value = ''
  notice.value = ''
  try {
    const saved = await saveLogSettings(settings, lifetime.signal)
    if (result.value) result.value = { ...result.value, settings: saved }
    notice.value = '日志配置已应用'
    await load(active.value, page.value)
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法保存日志配置'
  } finally {
    saving.value = false
  }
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
    <a-button v-if="canManage && result" class="settings-toggle" :aria-expanded="settingsOpen"
      @click="settingsOpen = !settingsOpen">{{ settingsOpen ? '收起运行时配置' : '运行时配置' }}</a-button>
    <LogSettingsForm v-if="canManage && result && settingsOpen" :settings="result.settings" :busy="saving" @apply="save" />
    <form @submit.prevent="search">
      <div class="monitor-records__filters">
        <label>时间范围 <a-select v-model:value="draft.range" aria-label="日志时间范围" :options="ranges" /></label>
        <template v-if="draft.range === 0">
          <label>开始时间 <a-input v-model:value="draft.from" type="datetime-local" /></label>
          <label>结束时间 <a-input v-model:value="draft.to" type="datetime-local" /></label>
        </template>
        <label>级别 <a-select v-model:value="draft.level" aria-label="日志级别" :options="logLevels" allow-clear placeholder="全部级别" /></label>
        <label>组件 <a-input v-model:value="draft.component" :maxlength="64" allow-clear placeholder="输入组件名称" /></label>
        <label>关键词 <a-input v-model:value="draft.keyword" :maxlength="160" allow-clear placeholder="搜索组件、级别或日志内容" /></label>
      </div>
      <div class="monitor-records__actions">
        <a-button type="primary" html-type="submit" :disabled="saving || clearing" :loading="busy">搜索</a-button>
        <a-button :disabled="busy || saving || clearing" @click="reset">重置</a-button>
        <a-button v-if="canManage" danger :disabled="!canClear" @click="confirmClear">清理当前筛选结果</a-button>
      </div>
    </form>
    <a-alert v-if="error" class="monitor-records__notice" :message="error" type="error" show-icon />
    <a-alert v-if="notice" class="monitor-records__notice" :message="notice" type="success" show-icon />
    <div class="monitor-records__surface" :aria-busy="busy">
      <table v-if="result?.items.length" class="monitor-records__table" aria-label="系统日志记录" role="table">
        <colgroup><col width="155"><col width="75"><col width="150"><col></colgroup>
        <thead role="rowgroup"><tr role="row"><th scope="col">时间</th><th scope="col">级别</th><th scope="col">组件</th><th scope="col">日志详情</th></tr></thead>
        <tbody role="rowgroup">
          <tr v-for="row in result.items" :key="row.id" role="row">
            <td role="cell" data-label="时间">{{ when(row.occurred_at) }}</td>
            <td role="cell" data-label="级别"><div><span class="monitor-records__badge" :data-tone="tones[row.level]">{{ levelLabel(row.level) }}</span></div></td>
            <td role="cell" data-label="组件">{{ row.component }}</td>
            <td role="cell" data-label="日志详情"><span class="log-message">{{ row.message }}</span></td>
          </tr>
        </tbody>
      </table>
      <div v-else class="monitor-records__empty" role="status">{{ busy ? '正在读取系统日志…' : error ? '日志读取失败' : '没有符合筛选条件的日志' }}</div>
      <ListPagination :page="page" :page-size="pageSize" :total="result?.total ?? 0" :disabled="busy || clearing || saving" @change="changePage" />
    </div>
    <a-modal v-if="canManage && clearTarget" :open="true" title="清理系统日志" ok-text="确认清理"
      :ok-button-props="{ danger: true }" :confirm-loading="clearing" :mask-closable="!clearing"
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
.settings-toggle { margin-block-end: 12px; }
.log-message { white-space: pre-wrap; }
</style>
