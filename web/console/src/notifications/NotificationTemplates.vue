<script setup lang="ts">
import { computed, defineAsyncComponent, onUnmounted, ref, shallowRef, useId, watch } from 'vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { useConsole } from '../store'
import { ApiError } from '../api'
import { channels, notificationChannelLabel, type Channel } from './api'
import { channelTemplates, templatePhaseLabel, templatePhaseLabels, type ChannelTemplate, type ChannelTemplateCatalog, type TemplatePhase } from './templates/api'
import { templateEventLabel, templateFormatLabels, templateFormats, templateStateLabel } from './templates/presentation'

const state = useConsole()
const TemplateEditor = defineAsyncComponent(() => import('./templates/TemplateEditor.vue'))
const filterId = useId()
const canManage = computed(() => state.can('notifications.manage'))
const channelList = shallowRef<Channel[]>([])
const channelId = ref<string>()
const selectedChannel = computed(() => channelList.value.find(channel => channel.id === channelId.value))
const channelOptions = computed(() => channelList.value.map(channel => ({
  value: channel.id,
  label: [channel.name, notificationChannelLabel(channel.kind), templateFormatLabels[templateFormats[channel.kind]]].filter(Boolean).join(' · '),
})))
const catalog = shallowRef<ChannelTemplateCatalog>()
const editing = shallowRef<ChannelTemplate>()
const loading = ref(false)
const error = ref('')
const keyword = ref('')
const eventType = ref<string>()
const phase = ref<TemplatePhase>()
const events = computed(() => [...new Set(catalog.value?.items.map(row => row.event_type))]
  .map(value => ({ value, label: templateEventLabel(value) })))
const phases = Object.entries(templatePhaseLabels).map(([value, label]) => ({ value, label }))
const groups = computed(() => {
  const matched = new Map<string, ChannelTemplate[]>()
  for (const row of catalog.value?.items ?? []) {
    if ((eventType.value && row.event_type !== eventType.value) || (phase.value && row.phase !== phase.value)) continue
    if (!matchesKeyword(keyword.value, row.event_type, templateEventLabel(row.event_type), row.phase,
      templatePhaseLabel(row.phase), templateStateLabel(row), row.title, row.body)) continue
    const rows = matched.get(row.event_type)
    if (rows) rows.push(row)
    else matched.set(row.event_type, [row])
  }
  return [...matched].map(([event, rows]) => ({ event, rows }))
})
const { page, pageSize, visibleRows, total, setPage } = useListPage(
  () => groups.value,
  () => [keyword.value, eventType.value, phase.value, channelId.value],
)
let request: AbortController | undefined

async function load(refreshChannels = false) {
  if (!canManage.value) return
  request?.abort()
  const controller = new AbortController()
  request = controller
  const { signal } = controller
  loading.value = true
  error.value = ''
  try {
    if (refreshChannels) {
      const result = await channels(signal)
      if (signal.aborted) return
      const previous = selectedChannel.value
      channelList.value = result.channels
      if (!selectedChannel.value) setChannel(result.channels[0]?.id)
      else if (previous?.kind !== selectedChannel.value.kind) setChannel(selectedChannel.value.id)
    }
    if (channelId.value) {
      const result = await channelTemplates(channelId.value, signal)
      if (!signal.aborted) catalog.value = result
    }
  } catch (reason) {
    if (!signal.aborted) error.value = reason instanceof ApiError ? reason.message : '无法读取通知模板'
  } finally {
    if (request === controller) {
      request = undefined
      loading.value = false
    }
  }
}

function setChannel(id: string | undefined) {
  editing.value = undefined
  channelId.value = id
  catalog.value = undefined
}

function selectChannel(id: string) {
  if (channelId.value === id) return
  setChannel(id)
  void load()
}

function updateTemplate(sourceChannelId: string, updated: ChannelTemplate) {
  const current = catalog.value
  if (!current || !editing.value || sourceChannelId !== channelId.value) return
  const items = current.items.map(row => row.event_type === updated.event_type && row.phase === updated.phase ? updated : row)
  catalog.value = { ...current, items }
  if (request) void load(true)
}

watch(canManage, allowed => {
  if (allowed) void load(true)
  else {
    request?.abort()
    channelList.value = []
    setChannel(undefined)
  }
}, { immediate: true })
onUnmounted(() => request?.abort())
</script>

<template>
  <a-alert v-if="!canManage" type="info" message="当前账号无通知模板管理权限" show-icon />
  <section v-else class="table-panel template-panel" aria-label="通知模板" :aria-busy="loading">
    <a-alert v-if="error" class="template-error" :message="error" type="error" show-icon />
    <div class="template-channel-bar">
      <label :for="filterId + '-channel'">通知渠道</label>
      <div class="template-channel-controls">
        <a-select :id="filterId + '-channel'" :value="channelId" :options="channelOptions" placeholder="选择通知渠道"
          show-search option-filter-prop="label" @update:value="selectChannel" />
        <a-button :loading="loading" @click="load(true)">刷新</a-button>
      </div>
    </div>
    <div v-if="selectedChannel" class="template-toolbar">
      <div class="template-search">
        <label :for="filterId + '-keyword'">搜索通知模板</label>
        <a-input-search :id="filterId + '-keyword'" v-model:value="keyword" placeholder="搜索场景、标题、正文" allow-clear />
      </div>
      <div>
        <label :for="filterId + '-event'">通知场景</label>
        <a-select :id="filterId + '-event'" v-model:value="eventType" placeholder="全部场景" :options="events" allow-clear />
      </div>
      <div>
        <label :for="filterId + '-phase'">通知阶段</label>
        <a-select :id="filterId + '-phase'" v-model:value="phase" placeholder="全部阶段" :options="phases" allow-clear />
      </div>
    </div>
    <a-spin :spinning="loading">
      <ul v-if="visibleRows.length" class="template-grid" aria-label="通知场景">
        <li v-for="group in visibleRows" :key="group.event" class="template-card">
          <h2>{{ templateEventLabel(group.event) }}</h2>
          <button v-for="row in group.rows" :key="row.phase" class="template-item" type="button" :disabled="loading"
            :aria-label="'预览' + templateEventLabel(group.event) + ' · ' + templatePhaseLabel(row.phase)"
            @click="editing = row">
            <span class="template-phase" :data-phase="row.phase">{{ templatePhaseLabel(row.phase) }}</span>
            <span class="template-item-content">
              <span class="template-item-title">{{ row.title }}</span>
              <span class="template-item-origin">{{ templateStateLabel(row) }}</span>
            </span>
            <span class="template-item-arrow" aria-hidden="true">›</span>
          </button>
        </li>
      </ul>
      <a-empty v-else-if="!loading && !error" class="template-empty"
        :description="selectedChannel ? '没有符合条件的模板' : '请先在通知渠道添加渠道'" />
      <div v-else class="template-loading" />
    </a-spin>
    <ListPagination v-if="total" :page="page" :page-size="pageSize" :total="total" :disabled="loading" @change="setPage" />
    <TemplateEditor v-if="editing && selectedChannel && catalog" :key="selectedChannel.id"
      :channel="selectedChannel" :template="editing"
      :catalog="catalog" @close="editing = undefined" @updated="updateTemplate" />
  </section>
</template>

<style scoped>
.template-channel-bar {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 8px;
  padding: 16px;
  margin-block-end: 16px;
  border: 1px solid var(--console-border);
  border-radius: 10px;
  background: var(--console-surface-muted);
}
.template-channel-bar label { font-weight: 650; }
.template-channel-controls { display: flex; min-inline-size: 0; gap: 10px; flex-wrap: wrap; }
.template-channel-controls :deep(.ant-select) { flex: 1 1 280px; max-width: 440px; min-width: 0; }
.template-toolbar {
  display: grid;
  grid-template-columns: minmax(175px, 1.45fr) repeat(2, minmax(110px, 1fr));
  align-items: end;
  gap: 12px;
  margin-block-end: 16px;
}
.template-toolbar > * { min-inline-size: 0; }
.template-toolbar label { display: block; margin-block-end: 6px; color: var(--console-muted); }
.template-toolbar :deep(.ant-select) { inline-size: 100%; }
.template-error { margin-block-end: 16px; }
.template-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(300px, 100%), 1fr));
  gap: 12px;
  list-style: none;
  margin: 0;
  padding: 0;
}
.template-card {
  min-inline-size: 0;
  padding: 12px 14px;
  border: 1px solid var(--console-border);
  border-radius: 10px;
  background: var(--console-surface);
}
.template-card h2 { margin: 0 0 8px; font-size: 15px; font-weight: 650; }
.template-item {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto;
  align-items: center;
  gap: 10px;
  inline-size: 100%;
  min-block-size: 54px;
  padding: 8px;
  border: 0;
  border-radius: 6px;
  background: transparent;
  color: var(--console-text);
  text-align: start;
  cursor: pointer;
}
.template-item + .template-item { margin-block-start: 2px; }
.template-item:hover { background: var(--console-surface-muted); }
.template-item:focus-visible { outline: 2px solid var(--console-link); outline-offset: -2px; }
.template-item:disabled { cursor: default; opacity: .6; }
.template-phase {
  min-inline-size: 40px;
  padding: 2px 6px;
  border: 1px solid color-mix(in srgb, var(--phase-color) 24%, var(--console-border));
  border-radius: 5px;
  background: color-mix(in srgb, var(--phase-color) 12%, var(--console-surface));
  color: var(--console-text);
  font-size: 12px;
  text-align: center;
}
.template-phase[data-phase='fault'] { --phase-color: #c88735; }
.template-phase[data-phase='recovery'] { --phase-color: #43a67e; }
.template-phase[data-phase='test'] { --phase-color: #5889d3; }
.template-item-content { display: grid; gap: 3px; overflow-wrap: anywhere; }
.template-item-origin { color: var(--console-muted); font-size: 12px; }
.template-item-arrow { color: var(--console-muted); font-size: 22px; line-height: 1; }
.template-empty, .template-loading { min-block-size: 100px; }
@media (max-width: 640px) {
  .template-toolbar { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .template-search { grid-column: 1 / -1; }
  .template-channel-controls :deep(.ant-select) { flex-basis: 140px; }
}
</style>
