import { computed, ref, shallowRef, watch } from 'vue'
import { ApiError } from '../../api'
import { useConsole } from '../../store'
import { channels, type Channel, type ChannelKind } from '../api'
import { matchesKeyword } from '../../lists/useListPage'
import {
  channelTemplates, defaultTemplates, previewDefault, previewTemplate, templateKinds,
  type ChannelTemplate, type ChannelTemplateCatalog, type MessagePreview, type TemplateKind, type TemplatePhase,
} from './api'
import { templateEventLabel, templateStateLabel } from './presentation'
import { healthKeywords } from '../health-rule'

/** 每次切换渠道、场景或阶段均取消上一次请求，避免显示错位的示例。 */
export function useTemplateGallery() {
  const state = useConsole()
  const allowed = computed(() => state.can('page.notifications'))
  const canManage = computed(() => allowed.value && state.can('notifications.manage'))
  const kinds = shallowRef<TemplateKind[]>([])
  const kind = ref<ChannelKind>('dingtalk')
  const catalog = shallowRef<ChannelTemplateCatalog>()
  const channelList = shallowRef<Channel[]>([])
  const channelId = ref('')
  const currentChannels = computed(() => channelList.value.filter(channel => channel.kind === kind.value))
  const channel = computed(() => currentChannels.value.find(row => row.id === channelId.value))
  const channelOptions = computed(() => [
    { value: '', label: '系统默认模板' },
    ...currentChannels.value.map(row => ({ value: row.id, label: row.name + (row.enabled ? '' : '（已停用）') })),
  ])
  const sourceError = ref('')
  const error = ref('')
  const loading = ref(false)
  const revision = ref(0)
  const keyword = ref('')
  const event = ref('device_offline')
  const phase = ref<TemplatePhase>('fault')
  const editing = shallowRef<ChannelTemplate>()
  const preview = shallowRef<MessagePreview>()
  const rendering = ref(false)
  const previewError = ref('')
  const attempt = ref(0)
  const grouped = computed(() => {
    const entries = new Map<string, { label: string; value: string; items: ChannelTemplate[] }>()
    for (const row of catalog.value?.items ?? []) {
      const value = row.event_type
      const label = row.event_name || templateEventLabel(value)
      const group = entries.get(value)
      if (group) group.items.push(row)
      else entries.set(value, { label, value, items: [row] })
    }
    return [...entries.values()]
  })
  const allEvents = computed(() => grouped.value.map(({ label, value }) => ({ label, value })))
  const groups = computed(() => grouped.value.filter(entry => entry.items.some(row =>
    matchesKeyword(keyword.value, entry.label, healthKeywords(entry.value), row.title, row.body, templateStateLabel(row)))))
  const active = computed(() => groups.value.find(item => item.value === event.value) ?? groups.value[0])
  const template = computed(() => active.value?.items.find(item => item.phase === phase.value) ?? active.value?.items[0])

  // 已配置渠道与内置目录独立读取，渠道缺失或读取失败不影响默认模板预览。
  watch([allowed, canManage, revision], async ([enabled, manage], _, cleanup) => {
    if (!manage) {
      channelList.value = []
      channelId.value = ''
    }
    if (!enabled) {
      kinds.value = []
      return
    }
    const controller = new AbortController()
    cleanup(() => controller.abort())
    sourceError.value = ''
    const [types, accounts] = await Promise.allSettled([
      templateKinds(controller.signal), manage ? channels(controller.signal) : { channels: [] },
    ])
    if (controller.signal.aborted) return
    if (types.status === 'fulfilled' && types.value.kinds.length) {
      kinds.value = types.value.kinds
      if (!kinds.value.some(item => item.kind === kind.value)) selectKind(kinds.value[0].kind)
    } else {
      sourceError.value = '渠道类型列表加载失败，请刷新重试。'
    }
    if (accounts.status === 'fulfilled') {
      channelList.value = accounts.value.channels
      if (!channel.value) channelId.value = ''
    } else {
      sourceError.value = '已配置渠道加载失败，仍可查看系统默认模板。'
    }
  }, { immediate: true })

  watch([allowed, kind, channelId, revision], async ([enabled, type, id], _, cleanup) => {
    catalog.value = undefined
    editing.value = undefined
    error.value = ''
    if (!enabled) return
    const controller = new AbortController()
    cleanup(() => controller.abort())
    loading.value = true
    try {
      const result = id ? await channelTemplates(id, controller.signal) : await defaultTemplates(type, controller.signal)
      if (controller.signal.aborted) return
      if (result.kind !== type) throw new Error()
      catalog.value = result
    } catch (reason) {
      if (!controller.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '无法读取通知模板，请刷新重试。'
    } finally {
      if (!controller.signal.aborted) loading.value = false
    }
  }, { immediate: true })

  watch([template, attempt], async ([row], _, cleanup) => {
    preview.value = undefined
    previewError.value = ''
    rendering.value = false
    if (!row || !row.title) return
    const controller = new AbortController()
    cleanup(() => controller.abort())
    rendering.value = true
    try {
      const result = channel.value
        ? await previewTemplate(channel.value.id, row, { title: row.title, body: row.body }, controller.signal)
        : await previewDefault(kind.value, row, controller.signal)
      if (!controller.signal.aborted) preview.value = result
    } catch (reason) {
      if (!controller.signal.aborted) previewError.value = reason instanceof ApiError ? reason.message : '无法生成消息预览'
    } finally {
      if (!controller.signal.aborted) rendering.value = false
    }
  }, { immediate: true })

  function selectKind(value: ChannelKind) {
    if (kind.value === value) return
    channelId.value = ''
    kind.value = value
  }
  function updateTemplate(source: string, updated: ChannelTemplate) {
    if (!catalog.value || source !== channel.value?.id) return
    const items = catalog.value.items.map(row =>
      row.event_type === updated.event_type && row.phase === updated.phase ? updated : row)
    catalog.value = { ...catalog.value, items }
  }
  return {
    allowed, canManage, kinds, kind, selectKind, channelOptions, channelId, channel, sourceError, catalog, loading, error,
    revision, groups, allEvents, keyword, event, phase, active, template, preview, rendering, previewError, attempt, editing, updateTemplate,
  }
}
