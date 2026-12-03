<script setup lang="ts">
import { computed, onUnmounted, ref, shallowRef, useId, watch } from 'vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { useConsole } from '../store'
import { channels, notificationChannelLabel, type Channel } from './api'
import TemplateEditor from './templates/TemplateEditor.vue'
import { channelTemplates, templatePhaseLabel, templatePhaseLabels, type ChannelTemplate, type ChannelTemplateCatalog, type TemplatePhase } from './templates/api'
import { templateEventLabel, templateFormatLabels, templateFormats, templateStateLabel } from './templates/presentation'

const state = useConsole()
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
const { page, pageSize, visibleRows, total, setPage } = useListPage(
  () => (catalog.value?.items ?? []).filter(row =>
    (!eventType.value || row.event_type === eventType.value) && (!phase.value || row.phase === phase.value)
    && matchesKeyword(keyword.value, row.event_type, templateEventLabel(row.event_type), row.phase,
      templatePhaseLabel(row.phase), templateStateLabel(row), row.title, row.body)),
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
      channelList.value = result.channels
      if (!selectedChannel.value) {
        channelId.value = result.channels[0]?.id
        catalog.value = undefined
      }
    }
    if (channelId.value) {
      const result = await channelTemplates(channelId.value, signal)
      if (!signal.aborted) catalog.value = result
    }
  } catch (reason) {
    if (!signal.aborted) error.value = reason instanceof Error ? reason.message : '无法读取通知模板'
  } finally {
    if (request === controller) {
      request = undefined
      loading.value = false
    }
  }
}

function selectChannel(id: string) {
  if (channelId.value === id) return
  editing.value = undefined
  channelId.value = id
  catalog.value = undefined
  void load()
}

function updateTemplate(updated: ChannelTemplate) {
  const current = catalog.value
  if (!current) return
  const items = current.items.map(row => row.event_type === updated.event_type && row.phase === updated.phase ? updated : row)
  catalog.value = { ...current, items }
}

watch(canManage, allowed => {
  if (allowed) void load(true)
  else {
    request?.abort()
    channelList.value = []
    channelId.value = undefined
    catalog.value = undefined
    editing.value = undefined
  }
}, { immediate: true })
onUnmounted(() => request?.abort())
</script>

<template>
  <a-alert v-if="!canManage" type="info" message="当前账号无通知模板管理权限" show-icon />
  <section v-else class="table-panel template-panel" aria-label="通知模板" :aria-busy="loading">
    <a-alert v-if="error" class="template-error" :message="error" type="error" show-icon />
    <div class="template-toolbar">
      <div class="template-channel">
        <label :for="filterId + '-channel'">通知渠道</label>
        <a-select :id="filterId + '-channel'" :value="channelId" :options="channelOptions" placeholder="选择通知渠道"
          show-search option-filter-prop="label" @update:value="selectChannel" />
      </div>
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
      <a-button :loading="loading" @click="load(true)">刷新</a-button>
    </div>
    <business-table :data="visibleRows" :loading="loading" :first-row="(page - 1) * pageSize"
      :empty-text="error && !catalog ? '模板读取失败' : !selectedChannel ? '请先在通知渠道添加渠道' : '没有符合条件的模板'">
      <vxe-column title="通知场景" min-width="160" class-name="wrap-table-cell">
        <template #default="{ row }">{{ templateEventLabel(row.event_type) }}</template>
      </vxe-column>
      <vxe-column title="阶段" width="90">
        <template #default="{ row }">{{ templatePhaseLabel(row.phase) }}</template>
      </vxe-column>
      <vxe-column title="状态" width="100">
        <template #default="{ row }">{{ templateStateLabel(row as ChannelTemplate) }}</template>
      </vxe-column>
      <vxe-column title="标题" field="title" min-width="180" class-name="wrap-table-cell" />
      <vxe-column title="操作" width="84" fixed="right">
        <template #default="{ row }">
          <a-button type="link" :disabled="loading"
            :aria-label="'编辑' + templateEventLabel(row.event_type) + ' · ' + templatePhaseLabel(row.phase)"
            @click="editing = row">编辑</a-button>
        </template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" :disabled="loading" @change="setPage" />
    <TemplateEditor v-if="editing && selectedChannel && catalog" :channel="selectedChannel" :template="editing"
      :catalog="catalog" @close="editing = undefined" @updated="updateTemplate" />
  </section>
</template>

<style scoped>
.template-toolbar {
  display: grid;
  grid-template-columns: minmax(150px, 1fr) minmax(175px, 1.4fr) repeat(2, minmax(105px, 0.8fr)) auto;
  align-items: end;
  gap: 12px;
  margin-block-end: 16px;
}
.template-toolbar > * { min-inline-size: 0; }
.template-toolbar label { display: block; margin-block-end: 6px; color: var(--console-muted); }
.template-toolbar :deep(.ant-select) { inline-size: 100%; }
.template-error { margin-block-end: 16px; }

@media (max-width: 1100px) {
  .template-toolbar { grid-template-columns: repeat(2, minmax(0, 1fr)) auto; }
  .template-search { grid-column: 2 / -1; }
}

@media (max-width: 420px) {
  .template-toolbar { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .template-channel, .template-search { grid-column: 1 / -1; }
  .template-toolbar .ant-btn { justify-self: start; }
}
</style>
