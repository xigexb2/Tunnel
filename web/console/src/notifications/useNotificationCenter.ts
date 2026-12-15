import { computed, nextTick, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { Modal } from 'ant-design-vue'
import { api, ApiError, type Client, type Mapping } from '../api'
import { useCompactContent } from '../layout/useCompactContent'
import { listPageSizes, matchesKeyword, useListPage } from '../lists/useListPage'
import { useConsole } from '../store'
import {
  alertInstances, channels, channelLabels, deliverySources, enqueue, eventLabels, listDeliveries, phaseLabels, rules,
  type Alert, type Channel, type Delivery, type NotificationBacklog, type Rule,
} from './api'
import { deliveryResultLabels } from './delivery-labels'

export function useNotificationCenter(props: { devices: Client[]; mappings: Mapping[] }) {
  const compact = useCompactContent()
  const consoleState = useConsole()
  const canConfigure = computed(() => consoleState.can('notifications.manage'))
  const tab = ref('channels')
  const ready = ref(false)
  const loading = ref(false)
  const error = ref('')
  const accepted = ref('')
  const highlight = ref('')
  const actionKey = ref('')
  const enabled = ref(false)
  const channelRows = ref<Channel[]>([])
  const ruleRows = ref<Rule[]>([])
  const alerts = ref<Alert[]>([])
  const deliveryPage = reactive({ page: 1, pageSize: Number(listPageSizes[0]), total: 0, visibleRows: [] as Delivery[] })
  const deliveryLoading = ref(false)
  const backlog = ref<NotificationBacklog>()
  const activeDeliveries = computed(() => backlog.value
    ? backlog.value.queued + backlog.value.sending + backlog.value.retry_wait : 0)
  const channelDialog = ref<Channel | null>()
  const channelDetails = ref<Channel>()
  const ruleDialog = ref<Rule | null>()
  const selectedChannel = ref<string>()
  const selectedStatus = ref<string>()
  const selectedEvent = ref<string>()
  const channelKeyword = ref('')
  const channelKind = ref<string>()
  const channelEnabled = ref<string>()
  const ruleKeyword = ref('')
  const ruleEvent = ref<string>()
  const ruleEnabled = ref<string>()
  const alertKeyword = ref('')
  const alertEvent = ref<string>()
  const alertState = ref<string>()
  const deliveryKeyword = ref('')
  const channelKinds = Object.entries(channelLabels).map(([value, label]) => ({ value, label }))
  const eventOptions = Object.entries(eventLabels).filter(([value]) => value !== 'channel_test').map(([value, label]) => ({ value, label }))
  const enabledOptions = [{ value: 'true', label: '已启用' }, { value: 'false', label: '已停用' }]
  const alertStates = [
    { value: 'pending', label: '确认中' }, { value: 'firing', label: '告警中' }, { value: 'resolved', label: '已恢复' },
  ]
  const channelPage = useListPage(() => channelRows.value.filter(row =>
    (!channelKind.value || row.kind === channelKind.value) && (!channelEnabled.value || String(row.enabled) === channelEnabled.value)
    && matchesKeyword(channelKeyword.value, row.name, row.kind, channelLabels[row.kind])), () =>
    [channelKeyword.value, channelKind.value, channelEnabled.value])
  const rulePage = useListPage(() => ruleRows.value.filter(row =>
    (!ruleEvent.value || row.event_type === ruleEvent.value) && (!ruleEnabled.value || String(row.enabled) === ruleEnabled.value)
    && matchesKeyword(ruleKeyword.value, row.name, row.event_type, eventLabels[row.event_type], resourceLabel(row))),
    () => [ruleKeyword.value, ruleEvent.value, ruleEnabled.value])
  const alertPage = useListPage(() => alerts.value.filter(row =>
    (!alertEvent.value || row.event_type === alertEvent.value)
    && (!alertState.value || (row.status === 'active' ? 'firing' : row.status) === alertState.value)
    && matchesKeyword(alertKeyword.value, row.event_type, eventLabels[row.event_type], resourceLabel(row), row.status, phaseLabels[row.status])),
    () => [alertKeyword.value, alertEvent.value, alertState.value])

  const channelOptions = computed(() => channelRows.value.map(channel => ({ label: channel.name, value: channel.id })))
  const deliveryEventOptions = Object.entries(eventLabels).map(([value, label]) => ({ value, label }))
  const statusOptions = Object.entries(phaseLabels)
    .filter(([value]) => !['pending', 'firing', 'resolved', 'active'].includes(value))
    .map(([value, label]) => ({ value, label }))
  const pendingStates = new Set(['queued', 'sending', 'retry_wait'])
  const lifetime = new AbortController()
  let timer: number | undefined
  let deliveryTimer: number | undefined
  let deliveryRequest: AbortController | undefined
  let catalogRequest: AbortController | undefined

  async function loadDeliveries(page = deliveryPage.page, size = deliveryPage.pageSize, silent = false) {
    if (lifetime.signal.aborted) return
    window.clearTimeout(deliveryTimer)
    deliveryTimer = undefined
    deliveryRequest?.abort()
    const request = new AbortController()
    deliveryRequest = request
    deliveryLoading.value = !silent
    const query = new URLSearchParams({ page: String(page), page_size: String(size) })
    if (selectedChannel.value) query.set('channel_id', selectedChannel.value)
    if (selectedStatus.value) query.set('status', selectedStatus.value)
    if (selectedEvent.value) query.set('event_type', selectedEvent.value)
    const keyword = deliveryKeyword.value.trim()
    if (keyword) {
      query.set('keyword', keyword)
      const codes = new Set([eventLabels, deliverySources, phaseLabels, deliveryResultLabels]
        .flatMap(catalog => Object.entries(catalog))
        .filter(([, label]) => matchesKeyword(keyword, label)).map(([code]) => code))
      if (codes.size) query.set('keyword_codes', [...codes].join(','))
    }
    try {
      const result = await listDeliveries(query, request.signal)
      if (request.signal.aborted) return
      const last = Math.max(1, Math.ceil(result.total / size))
      if (page > last) {
        await loadDeliveries(last, size, silent)
        return
      }
      deliveryPage.page = result.page
      deliveryPage.pageSize = result.page_size
      deliveryPage.total = result.total
      deliveryPage.visibleRows = result.deliveries
      backlog.value = result.backlog
    } catch (reason) {
      if (!request.signal.aborted && !silent) error.value = reason instanceof ApiError ? reason.message : '无法加载投递记录'
    } finally {
      if (deliveryRequest === request) {
        deliveryRequest = undefined
        deliveryLoading.value = false
      }
    }
  }

  function setDeliveryPage(page: number, size: number) {
    void loadDeliveries(page, size)
  }

  function refresh() {
    if (tab.value === 'deliveries') {
      error.value = ''
      void loadDeliveries(deliveryTimer === undefined ? deliveryPage.page : 1)
    } else {
      void load()
    }
  }

  async function load(silent = false) {
    if (lifetime.signal.aborted) return
    catalogRequest?.abort()
    const request = new AbortController()
    catalogRequest = request
    const { signal } = request
    loading.value = true
    try {
      const [catalog, configured, observed] = await Promise.all([channels(signal), rules(signal), alertInstances(signal)])
      if (signal.aborted) return
      channelRows.value = catalog.channels
      ruleRows.value = configured.rules
      alerts.value = observed.alerts
      enabled.value = catalog.enabled
      ready.value = true
      error.value = ''
      if (tab.value === 'deliveries') await loadDeliveries(deliveryPage.page, deliveryPage.pageSize, silent)
    } catch (reason) {
      if (!signal.aborted && !silent) error.value = reason instanceof ApiError ? reason.message : '无法加载通知中心'
    } finally {
      if (catalogRequest === request) {
        catalogRequest = undefined
        loading.value = false
      }
    }
  }

  function confirmRuleRemoval(row: Rule) {
    if (!canConfigure.value) return
    Modal.confirm({
      title: '删除告警规则',
      content: '删除“' + row.name + '”后不再处理该规则的新告警。',
      centered: true,
      autoFocusButton: 'cancel',
      maskClosable: false,
      okText: '删除',
      okType: 'danger',
      cancelText: '取消',
      async onOk() {
        if (!canConfigure.value || lifetime.signal.aborted) return
        try {
          await api('/alert-rules/' + encodeURIComponent(row.id) + '?revision=' + row.revision, 'DELETE', undefined, lifetime.signal)
          await load()
        } catch (reason) {
          if (!lifetime.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '删除失败'
        }
      },
    })
  }

  async function submit(id: string, retry: boolean) {
    if (!canConfigure.value || !enabled.value || actionKey.value || lifetime.signal.aborted) return
    actionKey.value = id
    error.value = ''
    accepted.value = ''
    highlight.value = ''
    try {
      const path = retry ? '/notification-deliveries/' + encodeURIComponent(id) + '/retry'
        : '/notification-channels/' + encodeURIComponent(id) + '/test'
      const result = await enqueue(path, lifetime.signal)
      if (lifetime.signal.aborted) return
      highlight.value = result.operation_id
      selectedChannel.value = retry ? undefined : id
      selectedStatus.value = undefined
      selectedEvent.value = retry ? undefined : 'channel_test'
      deliveryKeyword.value = ''
      deliveryPage.page = 1
      tab.value = 'deliveries'
      accepted.value = retry ? '已创建新的投递记录。' : '测试通知已入队，正在等待投递结果。'
      await nextTick()
      await loadDeliveries()
    } catch (reason) {
      if (!lifetime.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '无法提交投递'
    } finally {
      actionKey.value = ''
    }
  }

  function confirmRetry(delivery: Delivery) {
    if (!canConfigure.value) return
    if (delivery.status !== 'uncertain') {
      void submit(delivery.id, true)
      return
    }
    Modal.confirm({
      title: '重发结果未知的通知',
      content: '接收端可能已经收到这条通知。建议先核对，再决定是否创建新的投递。',
      okText: '确认重发',
      cancelText: '取消',
      onOk: () => submit(delivery.id, true),
    })
  }

  async function saved() {
    channelDialog.value = undefined
    channelDetails.value = undefined
    ruleDialog.value = undefined
    await load()
  }

  function statusColor(status: string) {
    if (status === 'succeeded' || status === 'resolved') return 'green'
    if (status === 'failed' || status === 'firing') return 'red'
    if (status === 'uncertain' || status === 'retry_wait') return 'orange'
    if (pendingStates.has(status) || status === 'pending') return 'blue'
    return 'default'
  }

  const resourceNames = computed(() => new Map([
    ...props.devices.map(device => [device.id, device.label] as const),
    ...props.mappings.map(mapping => [mapping.path, mapping.label] as const),
  ]))
  function resourceLabel(row: Alert | Rule) {
    return row.resource_name || (row.resource ? resourceNames.value.get(row.resource) || '资源不可用' : '全部')
  }

  watch(canConfigure, allowed => {
    if (allowed) return
    channelDialog.value = undefined
    ruleDialog.value = undefined
  })

  watch([selectedChannel, selectedStatus, selectedEvent, deliveryKeyword], () => {
    window.clearTimeout(deliveryTimer)
    deliveryRequest?.abort()
    deliveryTimer = window.setTimeout(() => void loadDeliveries(1), 250)
  })

  watch(tab, active => {
    if (active === 'deliveries' && !deliveryRequest && deliveryTimer === undefined) void loadDeliveries()
  })

  onMounted(() => {
    void load()
    timer = window.setInterval(() => {
      if (tab.value === 'deliveries' && !deliveryRequest && deliveryTimer === undefined
        && activeDeliveries.value > 0) {
        void loadDeliveries(deliveryPage.page, deliveryPage.pageSize, true)
      }
    }, 3000)
  })

  onUnmounted(() => {
    lifetime.abort()
    window.clearTimeout(deliveryTimer)
    deliveryRequest?.abort()
    catalogRequest?.abort()
    if (timer !== undefined) window.clearInterval(timer)
  })

  return {
    compact, canConfigure, tab, ready, loading, error, accepted, highlight, actionKey, enabled,
    channelRows, activeDeliveries, backlog, channelDialog, channelDetails, ruleDialog,
    selectedChannel, selectedStatus, selectedEvent, channelOptions, statusOptions, deliveryEventOptions,
    channelKeyword, channelKind, channelEnabled, ruleKeyword, ruleEvent, ruleEnabled, alertKeyword,
    alertEvent, alertState, deliveryKeyword, channelKinds, eventOptions, enabledOptions, alertStates,
    channelPage: reactive(channelPage), rulePage: reactive(rulePage), alertPage: reactive(alertPage),
    deliveryPage, deliveryLoading, setDeliveryPage,
    refresh, confirmRuleRemoval, submit, confirmRetry, saved, statusColor, resourceLabel,
  }
}
