<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef, watch } from 'vue'
import { message, Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import { ApiError } from '../../api'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { channelLabels, type Channel } from '../api'
import RenderedMessage from './RenderedMessage.vue'
import TemplateContentEditor from './TemplateContentEditor.vue'
import {
  channelTemplates, previewTemplate, resetTemplate, saveTemplate, templatePhaseLabels,
  type ChannelTemplate, type ChannelTemplateCatalog, type TemplateContent, type TemplateFormat,
} from './api'
import { templateEventLabel, templateFormatLabels, templateFormats, templateStateLabel } from './presentation'

const props = defineProps<{ channel: Channel; template: ChannelTemplate; catalog: ChannelTemplateCatalog }>()
const emit = defineEmits<{ close: []; updated: [channelId: string, template: ChannelTemplate] }>()
const catalog = shallowRef(props.catalog)
const tab = ref('preview')
const editing = shallowRef(props.template)
const draft = ref<TemplateContent>({ title: editing.value.title, body: editing.value.body })
const preview = shallowRef<TemplateContent & { format: TemplateFormat }>()
const defaultPreview = shallowRef<TemplateContent & { format: TemplateFormat }>()
const action = ref<'review' | 'preview' | 'default' | 'save' | 'reset'>()
const confirmation = ref<'reset' | 'discard'>()
const conflict = ref(false)
const error = ref('')
const lifetime = new AbortController()
const format = computed(() => catalog.value.format ?? templateFormats[props.channel.kind])

const encoder = new TextEncoder()
const validation = computed(() => {
  const limits = catalog.value.limits
  const { title, body } = draft.value
  if (!title.trim()) return '请输入通知标题'
  if (/[\p{Cc}\u2028-\u202e\u2066-\u2069]/u.test(title)) return '请输入单行纯文本标题'
  if (encoder.encode(title).length > limits.title_bytes) return `标题不能超过 ${limits.title_bytes} 字节`
  if (encoder.encode(body).length > limits.body_bytes) return `正文不能超过 ${limits.body_bytes} 字节`
  if (format.value === 'json') {
    try {
      const document: unknown = JSON.parse(body)
      if (document && typeof document === 'object' && !Array.isArray(document)) return ''
    } catch {
      // 解析器消息可能包含正文内容，统一提示所需格式。
    }
    return '请输入有效的 JSON 对象作为 Webhook 正文'
  }
  return ''
})
const canSubmit = computed(() => !validation.value)
const dirty = computed(() => draft.value.title !== editing.value.title || draft.value.body !== editing.value.body)

watch(draft, () => { preview.value = undefined })

function close() {
  if (action.value) return
  if (dirty.value) confirmation.value = 'discard'
  else emit('close')
}

async function reviewLatest() {
  const current = editing.value
  const channelId = props.channel.id
  if (action.value) return
  action.value = 'review'
  try {
    const latest = await channelTemplates(channelId, lifetime.signal)
    if (lifetime.signal.aborted) return
    const row = latest.items.find(item => item.event_type === current.event_type && item.phase === current.phase)
    if (!row) {
      error.value = '当前渠道已不提供这一场景的模板，请返回列表刷新'
      return
    }
    catalog.value = latest
    editing.value = row
    emit('updated', channelId, row)
    conflict.value = false
    error.value = ''
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '无法读取最新模板，请稍后重试'
  } finally {
    action.value = undefined
  }
}

async function apply(next: 'preview' | 'default' | 'save' | 'reset') {
  const row = editing.value
  const channelId = props.channel.id
  const renders = next === 'preview' || next === 'default'
  const content = next === 'default' ? row.default_content : { ...draft.value }
  if (action.value || !content || (conflict.value && !renders)
    || ((next === 'preview' || next === 'save') && !canSubmit.value)) return
  action.value = next
  error.value = ''
  try {
    if (renders) {
      const result = await previewTemplate(channelId, row, content, lifetime.signal)
      if (!lifetime.signal.aborted) {
        if (next === 'default') defaultPreview.value = result
        else preview.value = result
      }
    } else {
      const updated = next === 'save'
        ? await saveTemplate(channelId, row, content, lifetime.signal)
        : await resetTemplate(channelId, row, lifetime.signal)
      if (lifetime.signal.aborted) return
      editing.value = updated
      tab.value = 'content'
      draft.value = { title: updated.title, body: updated.body }
      emit('updated', channelId, updated)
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
      error.value = reason instanceof ApiError ? reason.message : '模板操作失败，请稍后重试'
    }
  } finally {
    action.value = undefined
  }
}

function refreshPreview() {
  tab.value = 'preview'
  void apply('preview')
}

function selectTab(value: string | number) {
  if (value === 'preview' && !preview.value) void apply('preview')
  if (value === 'default' && !defaultPreview.value) void apply('default')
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

onMounted(refreshPreview)
onUnmounted(() => lifetime.abort())
</script>

<template>
  <BusinessDrawer :title="editing.event_name || templateEventLabel(editing.event_type)" :description="channel.name"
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
      <a-tabs v-model:active-key="tab" @change="selectTab">
        <a-tab-pane key="preview" tab="消息预览" :disabled="Boolean(action && tab !== 'preview')">
          <a-spin :spinning="action === 'preview'">
            <RenderedMessage v-if="preview" :content="preview" :format="preview.format ?? format"
              :channel-kind="channel.kind" :phase="editing.phase" />
            <p v-else class="template-empty">{{ action === 'preview' ? '正在生成示例消息' : '修改模板内容后即可预览示例消息。' }}</p>
          </a-spin>
        </a-tab-pane>
        <a-tab-pane key="content" tab="编辑模板" :disabled="Boolean(action && tab !== 'content')">
          <details v-if="!conflict && dirty" class="template-current">
            <summary>查看当前已保存版本</summary>
            <p>{{ editing.title || '空标题' }}</p>
            <pre>{{ editing.body || '空正文' }}</pre>
          </details>
          <TemplateContentEditor v-model="draft" :format="format" :variables="catalog.variables"
            :limits="catalog.limits" :busy="Boolean(action)" />
          <a-alert v-if="validation" :message="validation" type="error" show-icon />
        </a-tab-pane>
        <a-tab-pane v-if="editing.default_content" key="default" tab="渠道默认" :disabled="Boolean(action && tab !== 'default')">
          <a-spin :spinning="action === 'default'">
            <RenderedMessage v-if="defaultPreview" :content="defaultPreview" :format="defaultPreview.format ?? format"
              :channel-kind="channel.kind" :phase="editing.phase" />
            <p v-else class="template-empty">{{ action === 'default' ? '正在生成默认消息' : '无法显示默认消息。' }}</p>
          </a-spin>
        </a-tab-pane>
      </a-tabs>
    </section>
    <template #footer>
      <a-button :disabled="Boolean(action)" @click="close">关闭</a-button>
      <a-button v-if="editing.customized" :disabled="conflict || Boolean(action || confirmation)" @click="confirmReset">恢复默认</a-button>
      <a-button v-if="tab === 'content'" :disabled="!canSubmit || Boolean(action || confirmation)" @click="refreshPreview">预览修改</a-button>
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
.template-current { margin-block-end: 16px; color: var(--console-muted); }
.template-current p { overflow-wrap: anywhere; }
.template-current pre { margin: 0; font-family: inherit; white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
