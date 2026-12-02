<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef, watch } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError } from '../../api'
import ListPagination from '../../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../../lists/useListPage'
import { channelLabels, eventLabels, type Channel, type EventKind } from '../api'
import TemplateContentEditor from './TemplateContentEditor.vue'
import {
  channelTemplates, previewTemplate, resetTemplate, saveTemplate, templatePhaseLabels,
  type ChannelTemplate, type ChannelTemplateCatalog, type TemplateContent, type TemplatePhase,
} from './api'

const props = defineProps<{ channel: Channel }>()
const emit = defineEmits<{ close: [] }>()
const catalog = shallowRef<ChannelTemplateCatalog>()
const keyword = ref('')
const eventType = ref<string>()
const phase = ref<TemplatePhase>()
const editing = shallowRef<ChannelTemplate>()
const draft = ref<TemplateContent>({ title: '', body: '' })
const preview = shallowRef<TemplateContent>()
const action = ref<'load' | 'review' | 'preview' | 'save' | 'reset'>()
const confirmation = ref<'reset' | 'discard'>()
const conflict = ref(false)
const error = ref('')
const lifetime = new AbortController()

const labelForEvent = (value: string) => eventLabels[value as EventKind | 'channel_test'] ?? value
const stateLabel = (row: ChannelTemplate) => row.customized ? '自定义' : row.built_in ? '渠道预置' : '空模板'
const eventOptions = computed(() => [...new Set((catalog.value?.items ?? []).map(row => row.event_type))]
  .map(value => ({ value, label: labelForEvent(value) })))
const phaseOptions = Object.entries(templatePhaseLabels).map(([value, label]) => ({ value, label }))

const { page, pageSize, visibleRows, total, setPage } = useListPage(
  () => (catalog.value?.items ?? []).filter(row =>
    (!eventType.value || row.event_type === eventType.value) && (!phase.value || row.phase === phase.value)
    && matchesKeyword(keyword.value, row.event_type, labelForEvent(row.event_type), row.phase,
      templatePhaseLabels[row.phase], stateLabel(row), row.title, row.body)),
  () => [keyword.value, eventType.value, phase.value],
)

const encoder = new TextEncoder()
const canSubmit = computed(() => {
  const limits = catalog.value?.limits
  const { title, body } = draft.value
  return Boolean(limits && title.trim() && !/[\r\n]/.test(title)
    && encoder.encode(title).length <= limits.title_bytes
    && encoder.encode(body).length <= limits.body_bytes)
})
const dirty = computed(() => editing.value
  && (draft.value.title !== editing.value.title || draft.value.body !== editing.value.body))

watch(draft, () => { preview.value = undefined })

function edit(row: ChannelTemplate) {
  conflict.value = false
  editing.value = row
  draft.value = { title: row.title, body: row.body }
  preview.value = undefined
  confirmation.value = undefined
  error.value = ''
}

function showList() {
  conflict.value = false
  editing.value = undefined
  preview.value = undefined
  confirmation.value = undefined
  error.value = ''
}

function closeOrBack() {
  if (action.value === 'save' || action.value === 'reset') return
  if (editing.value) {
    if (action.value) return
    if (dirty.value) confirmation.value = 'discard'
    else showList()
  } else {
    emit('close')
  }
}

async function load() {
  if (action.value) return
  action.value = 'load'
  error.value = ''
  try {
    catalog.value = await channelTemplates(props.channel.id, lifetime.signal)
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法加载渠道模板'
  } finally {
    action.value = undefined
  }
}

function updateRow(updated: ChannelTemplate) {
  const current = catalog.value
  if (!current) return
  const items = current.items.map(row => row.event_type === updated.event_type && row.phase === updated.phase ? updated : row)
  catalog.value = { ...current, items }
}

async function reviewLatest() {
  const current = editing.value
  if (!current || action.value) return
  action.value = 'review'
  try {
    const latest = await channelTemplates(props.channel.id, lifetime.signal)
    if (lifetime.signal.aborted) return
    const row = latest.items.find(item => item.event_type === current.event_type && item.phase === current.phase)
    if (!row) throw new Error('当前渠道已不提供这一场景的模板。')
    catalog.value = latest
    editing.value = row
    conflict.value = false
    error.value = ''
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法读取最新模板'
  } finally {
    action.value = undefined
  }
}

async function apply(next: 'preview' | 'save' | 'reset') {
  const row = editing.value
  if (!row || action.value || (conflict.value && next !== 'preview') || (next !== 'reset' && !canSubmit.value)) return
  action.value = next
  error.value = ''
  preview.value = undefined
  const content = { ...draft.value }
  try {
    if (next === 'preview') {
      preview.value = await previewTemplate(props.channel.id, row, content, lifetime.signal)
    } else {
      const updated = next === 'save'
        ? await saveTemplate(props.channel.id, row, content, lifetime.signal)
        : await resetTemplate(props.channel.id, row, lifetime.signal)
      if (lifetime.signal.aborted) return
      updateRow(updated)
      edit(updated)
      message.success(next === 'save' ? '模板已保存' : '已恢复渠道默认模板')
    }
  } catch (reason) {
    if (lifetime.signal.aborted) return
    if (reason instanceof ApiError && reason.status === 409) {
      conflict.value = true
      error.value = '模板已被其他操作更新，当前草稿已保留。'
    } else {
      error.value = reason instanceof Error ? reason.message : '模板操作失败'
    }
  } finally {
    action.value = undefined
    confirmation.value = undefined
  }
}

onMounted(load)
onUnmounted(() => lifetime.abort())
</script>

<template>
  <a-modal :open="true" :title="'通知模板 · ' + channel.name" :width="740"
    :mask-closable="false" :keyboard="action !== 'save' && action !== 'reset'"
    :closable="action !== 'save' && action !== 'reset'" @cancel="closeOrBack">
    <a-alert v-if="error" type="error" show-icon :message="error" class="template-feedback" />
    <a-spin v-if="action === 'load'" />
    <a-button v-else-if="!catalog" @click="load">重新加载</a-button>
    <section v-else-if="!editing" aria-label="渠道模板列表">
      <p class="template-channel-kind">{{ channelLabels[catalog.kind] }}</p>
      <div class="template-filters">
        <a-input-search v-model:value="keyword" aria-label="搜索通知模板" placeholder="搜索场景、标题、正文" allow-clear :maxlength="150" />
        <a-select v-model:value="eventType" aria-label="通知场景" placeholder="全部场景" :options="eventOptions" allow-clear />
        <a-select v-model:value="phase" aria-label="通知阶段" placeholder="全部阶段" :options="phaseOptions" allow-clear />
      </div>
      <ul v-if="visibleRows.length" class="template-rows">
        <li v-for="row in visibleRows" :key="row.event_type + '/' + row.phase">
          <div class="template-row-content">
            <strong>{{ labelForEvent(row.event_type) }}</strong>
            <div class="template-row-meta">{{ templatePhaseLabels[row.phase] }} · {{ stateLabel(row) }}</div>
            <p v-if="row.title">{{ row.title }}</p>
          </div>
          <a-button :aria-label="'编辑' + labelForEvent(row.event_type) + ' · ' + templatePhaseLabels[row.phase]" @click="edit(row)">编辑</a-button>
        </li>
      </ul>
      <p v-else class="template-empty">没有符合条件的模板。</p>
      <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    </section>
    <section v-else aria-label="编辑通知模板">
      <h2 class="template-edit-heading">{{ labelForEvent(editing.event_type) }} · {{ templatePhaseLabels[editing.phase] }}</h2>
      <a-button v-if="conflict" class="template-feedback" :loading="action === 'review'"
        @click="reviewLatest">加载当前版本并保留草稿</a-button>
      <details v-if="!conflict && editing && dirty" class="template-current">
        <summary>查看当前已保存版本</summary>
        <p>{{ editing.title || '空标题' }}</p>
        <pre>{{ editing.body || '空正文' }}</pre>
      </details>
      <TemplateContentEditor v-model="draft" :variables="catalog.variables" :limits="catalog.limits" :busy="Boolean(action)" />
      <div v-if="preview" class="template-preview" aria-live="polite">
        <h3>预览示例</h3>
        <p class="template-preview-title">{{ preview.title }}</p>
        <pre>{{ preview.body }}</pre>
      </div>
      <div v-if="confirmation" class="template-confirmation" role="alert">
        <span>{{ confirmation === 'reset' ? '恢复默认将移除此场景的自定义内容。' : '当前修改尚未保存。' }}</span>
        <a-button size="small" :disabled="Boolean(action)" @click="confirmation = undefined">取消</a-button>
        <a-button v-if="confirmation === 'reset'" size="small" danger :loading="action === 'reset'" @click="apply('reset')">确认恢复</a-button>
        <a-button v-else size="small" danger @click="showList">舍弃修改</a-button>
      </div>
    </section>
    <template #footer>
      <div class="template-footer">
        <a-button :disabled="Boolean(editing && action)" @click="closeOrBack">{{ editing ? '返回列表' : '关闭' }}</a-button>
        <template v-if="editing">
          <a-button v-if="editing.customized" :disabled="conflict || Boolean(action || confirmation)" @click="confirmation = 'reset'">恢复默认</a-button>
          <a-button :loading="action === 'preview'" :disabled="!canSubmit || Boolean(action || confirmation)" @click="apply('preview')">预览</a-button>
          <a-button type="primary" :loading="action === 'save'" :disabled="!canSubmit || !dirty || conflict || Boolean(action || confirmation)" @click="apply('save')">保存</a-button>
        </template>
      </div>
    </template>
  </a-modal>
</template>

<style scoped>
.template-feedback { margin-block-end: 12px; }
.template-channel-kind { color: var(--console-muted); margin-block: 0 10px; }
.template-filters { display: grid; grid-template-columns: minmax(0, 2fr) repeat(2, minmax(0, 1fr)); gap: 8px; }
.template-rows { display: grid; gap: 6px; list-style: none; padding: 0; margin-block: 12px 0; }
.template-rows li {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  padding: 8px 10px;
  border: 1px solid var(--console-border);
  border-radius: 8px;
}
.template-row-content { min-width: 0; overflow-wrap: anywhere; }
.template-row-content p { margin: 4px 0 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.template-row-meta, .template-empty { color: var(--console-muted); }
.template-row-meta { font-size: 12px; }
.template-empty { padding-block: 18px 8px; text-align: center; }
.template-edit-heading { font-size: 16px; margin-block: 0 10px; overflow-wrap: anywhere; }
.template-preview { margin-block-start: 14px; background: var(--console-surface-muted); border-radius: 8px; padding: 12px; }
.template-preview h3 { font-size: 13px; color: var(--console-muted); margin-block: 0 8px; }
.template-preview-title { font-weight: 600; overflow-wrap: anywhere; }
.template-current { margin-block-end: 10px; color: var(--console-muted); }
.template-current p { overflow-wrap: anywhere; }
.template-preview pre, .template-current pre { margin: 0; font-family: inherit; white-space: pre-wrap; overflow-wrap: anywhere; }
.template-confirmation { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-block-start: 12px; color: var(--console-warning); }
.template-footer { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 6px; }
.template-footer :deep(.ant-btn + .ant-btn) { margin-inline-start: 0; }
@media (max-width: 767px) {
  .template-filters { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .template-filters :deep(.ant-input-search) { grid-column: 1 / -1; }
  .template-rows :deep(.ant-btn), .template-footer :deep(.ant-btn) { min-height: 40px; }
}
</style>
