<script setup lang="ts">
import { computed, onUnmounted, ref, shallowRef, watch } from 'vue'
import { message, Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import { ApiError } from '../../api'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { channelLabels, type Channel } from '../api'
import TemplateContentEditor from './TemplateContentEditor.vue'
import {
  channelTemplates, previewTemplate, resetTemplate, saveTemplate, templatePhaseLabels,
  type ChannelTemplate, type ChannelTemplateCatalog, type TemplateContent, type TemplateFormat,
} from './api'
import { templateEventLabel, templateFormatLabels, templateFormats, templateStateLabel } from './presentation'

const props = defineProps<{ channel: Channel; template: ChannelTemplate; catalog: ChannelTemplateCatalog }>()
const emit = defineEmits<{ close: []; updated: [template: ChannelTemplate] }>()
const catalog = shallowRef(props.catalog)
const tab = ref('content')
const editing = shallowRef(props.template)
const draft = ref<TemplateContent>({ title: editing.value.title, body: editing.value.body })
const preview = shallowRef<TemplateContent & { format: TemplateFormat }>()
const action = ref<'review' | 'preview' | 'save' | 'reset'>()
const confirmation = ref<'reset' | 'discard'>()
const conflict = ref(false)
const error = ref('')
const lifetime = new AbortController()
const format = computed(() => catalog.value.format ?? templateFormats[props.channel.kind])

const encoder = new TextEncoder()
const canSubmit = computed(() => {
  const limits = catalog.value.limits
  const { title, body } = draft.value
  return Boolean(title.trim() && !/[\r\n]/.test(title)
    && encoder.encode(title).length <= limits.title_bytes
    && encoder.encode(body).length <= limits.body_bytes)
})
const dirty = computed(() => draft.value.title !== editing.value.title || draft.value.body !== editing.value.body)

watch(draft, () => { preview.value = undefined })

function close() {
  if (action.value) return
  if (dirty.value) confirmation.value = 'discard'
  else emit('close')
}

async function reviewLatest() {
  const current = editing.value
  if (action.value) return
  action.value = 'review'
  try {
    const latest = await channelTemplates(props.channel.id, lifetime.signal)
    if (lifetime.signal.aborted) return
    const row = latest.items.find(item => item.event_type === current.event_type && item.phase === current.phase)
    if (!row) throw new Error('当前渠道已不提供这一场景的模板。')
    catalog.value = latest
    editing.value = row
    emit('updated', row)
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
  if (action.value || (conflict.value && next !== 'preview') || (next !== 'reset' && !canSubmit.value)) return
  action.value = next
  error.value = ''
  preview.value = undefined
  const content = { ...draft.value }
  try {
    if (next === 'preview') {
      const result = await previewTemplate(props.channel.id, row, content, lifetime.signal)
      if (!lifetime.signal.aborted) {
        preview.value = result
        tab.value = 'preview'
      }
    } else {
      const updated = next === 'save'
        ? await saveTemplate(props.channel.id, row, content, lifetime.signal)
        : await resetTemplate(props.channel.id, row, lifetime.signal)
      if (lifetime.signal.aborted) return
      editing.value = updated
      tab.value = 'content'
      draft.value = { title: updated.title, body: updated.body }
      emit('updated', updated)
      confirmation.value = undefined
      message.success(next === 'save' ? '模板已保存' : '已恢复渠道默认模板')
    }
  } catch (reason) {
    if (lifetime.signal.aborted) return
    if (reason instanceof ApiError && reason.status === 409) {
      conflict.value = true
      confirmation.value = undefined
      error.value = '模板已被其他操作更新，当前草稿已保留。'
    } else {
      error.value = reason instanceof Error ? reason.message : '模板操作失败'
    }
  } finally {
    action.value = undefined
  }
}

function confirmReset() {
  error.value = ''
  confirmation.value = 'reset'
}

function cancelConfirmation() {
  if (action.value) return
  if (confirmation.value === 'reset') error.value = ''
  confirmation.value = undefined
}

onUnmounted(() => lifetime.abort())
</script>

<template>
  <BusinessDrawer :title="templateEventLabel(editing.event_type)" :description="channel.name"
    :width="780" :busy="Boolean(action || confirmation)" :dirty="false" @close="close">
    <template #summary>
      <div class="template-summary">
        <span>{{ channelLabels[channel.kind] }}</span>
        <a-tag>{{ templatePhaseLabels[editing.phase] }}</a-tag>
        <a-tag>{{ templateFormatLabels[format] }}</a-tag>
        <span>{{ templateStateLabel(editing) }}</span>
      </div>
    </template>
    <a-alert v-if="error && confirmation !== 'reset'" type="error" show-icon :message="error" class="template-feedback" />
    <section aria-label="编辑通知模板">
      <a-button v-if="conflict" class="template-feedback" :loading="action === 'review'"
        @click="reviewLatest">加载当前版本并保留草稿</a-button>
      <a-tabs v-model:active-key="tab">
        <a-tab-pane key="content" tab="模板内容">
          <details v-if="!conflict && dirty" class="template-current">
            <summary>查看当前已保存版本</summary>
            <p>{{ editing.title || '空标题' }}</p>
            <pre>{{ editing.body || '空正文' }}</pre>
          </details>
          <TemplateContentEditor v-model="draft" :format="format" :variables="catalog.variables"
            :limits="catalog.limits" :busy="Boolean(action)" />
        </a-tab-pane>
        <a-tab-pane v-if="editing.default_content" key="default" tab="渠道默认">
          <div class="template-preview">
            <p class="template-preview-title">{{ editing.default_content.title }}</p>
            <pre><code>{{ editing.default_content.body }}</code></pre>
          </div>
        </a-tab-pane>
        <a-tab-pane key="preview" tab="消息预览">
          <div v-if="preview" class="template-preview" aria-live="polite">
            <p class="template-preview-title">{{ preview.title }}</p>
            <p class="template-preview-format">{{ templateFormatLabels[preview.format ?? format] }} 正文</p>
            <pre><code>{{ preview.body }}</code></pre>
          </div>
          <p v-else class="template-empty">填写模板后，点击「预览」生成示例消息。</p>
        </a-tab-pane>
      </a-tabs>
    </section>
    <template #footer>
      <a-button :disabled="Boolean(action)" @click="close">关闭</a-button>
      <a-button v-if="editing.customized" :disabled="conflict || Boolean(action || confirmation)" @click="confirmReset">恢复默认</a-button>
      <a-button :loading="action === 'preview'" :disabled="!canSubmit || Boolean(action || confirmation)" @click="apply('preview')">预览</a-button>
      <a-button type="primary" :loading="action === 'save'" :disabled="!canSubmit || !dirty || conflict || Boolean(action || confirmation)" @click="apply('save')">保存</a-button>
    </template>
  </BusinessDrawer>
  <a-modal :open="Boolean(confirmation)" centered :title="confirmation === 'reset' ? '恢复默认模板？' : '舍弃未保存的修改？'"
    :ok-text="confirmation === 'reset' ? '恢复默认' : '舍弃修改'" :cancel-text="confirmation === 'reset' ? '取消' : '继续编辑'"
    :ok-button-props="{ danger: true }" :confirm-loading="action === 'reset'" :cancel-button-props="{ disabled: Boolean(action) }"
    :mask-closable="false" :keyboard="!action" :closable="!action"
    @ok="confirmation === 'reset' ? apply('reset') : emit('close')" @cancel="cancelConfirmation">
    <p>{{ confirmation === 'reset' ? '恢复默认将移除此场景的自定义内容。' : '当前修改尚未保存。' }}</p>
    <a-alert v-if="error && confirmation === 'reset'" type="error" show-icon :message="error" />
  </a-modal>
</template>

<style scoped>
.template-feedback { margin-block-end: 16px; }
.template-summary { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; }
.template-empty { padding-block: 18px 8px; text-align: center; color: var(--console-muted); }
.template-preview { background: var(--console-surface-muted); border-radius: 8px; padding: 16px; }
.template-preview-title { font-weight: 600; overflow-wrap: anywhere; }
.template-preview-format { color: var(--console-muted); font-size: 12px; margin-block-end: 8px; }
.template-current { margin-block-end: 16px; color: var(--console-muted); }
.template-current p { overflow-wrap: anywhere; }
.template-preview pre, .template-current pre { margin: 0; font-family: inherit; white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
