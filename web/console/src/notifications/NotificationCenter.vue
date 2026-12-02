<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { Modal, Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import { api, type Device, type Mapping } from '../api'
import { useConsole } from '../store'
import ChannelDetailsDialog from './ChannelDetailsDialog.vue'
import ChannelEditor from './ChannelEditor.vue'
import RuleEditor from './RuleEditor.vue'
import {
  activity, channels, channelLabels, deliveryEventLabel, enqueue, eventLabels, phaseLabels, rules, when,
  type Alert, type Channel, type Delivery, type NotificationBacklog, type Rule,
} from './api'

const props = defineProps<{ isAdmin: boolean; devices: Device[]; mappings: Mapping[] }>()
const consoleState = useConsole()
const canConfigure = computed(() => consoleState.can('notifications.manage'))
const tab = ref('channels')
const ready = ref(false)
const loading = ref(false)
const error = ref('')
const accepted = ref('')
const highlight = ref('')
const waitingFor = ref('')
const actionKey = ref('')
const enabled = ref(false)
const channelRows = ref<Channel[]>([])
const ruleRows = ref<Rule[]>([])
const alerts = ref<Alert[]>([])
const deliveries = ref<Delivery[]>([])
const backlog = ref<NotificationBacklog>()
const activeDeliveries = computed(() => backlog.value
  ? backlog.value.queued + backlog.value.sending + backlog.value.retry_wait : 0)
const channelDialog = ref<Channel | null>()
const channelDetails = ref<Channel>()
const ruleDialog = ref<Rule | null>()
const selectedChannel = ref<string>()
const selectedStatus = ref<string>()
const channelOptions = computed(() => channelRows.value.map(channel => ({ label: channel.name, value: channel.id })))
const visibleDeliveries = computed(() => deliveries.value.filter(delivery =>
  (!selectedChannel.value || delivery.channel_id === selectedChannel.value) &&
  (!selectedStatus.value || delivery.status === selectedStatus.value)))
const statusOptions = Object.entries(phaseLabels)
  .filter(([value]) => !['pending', 'firing', 'resolved', 'active'].includes(value))
  .map(([value, label]) => ({ value, label }))
const pendingStates = new Set(['queued', 'sending', 'retry_wait'])
const labels = new Map<string, string>(Object.entries(eventLabels))
const explainResult: Record<string, string> = {
  channel_disabled: '渠道已停用', rule_muted: '规则在静默期', lease_expired: '发送结果需核对',
  rule_cooldown: '规则正在抑制重复故障', short_incident: '故障在首次发送前已恢复',
  stale_configuration: '渠道或告警版本已变更', channel_deleted: '渠道已删除',
  delivery_expired: '已超过投递截止时间', destination_denied: '目标被出站策略拒绝',
  queue_capacity: '已达到投递队列容量', alert_superseded: '告警已进入新阶段', dispatch_pending: '已领取，正在准备发送',
}
let disposed = false
let timer: number | undefined

async function load(silent = false) {
  if (loading.value) return
  loading.value = true
  try {
    const [catalog, configured, [observed, sent]] = await Promise.all([channels(), rules(), activity()])
    if (disposed) return
    channelRows.value = catalog.channels
    ruleRows.value = configured.rules
    alerts.value = observed.alerts
    deliveries.value = sent.deliveries
    backlog.value = sent.backlog
    if (sent.deliveries.some(row => row.id === waitingFor.value && !pendingStates.has(row.status))) waitingFor.value = ''
    enabled.value = catalog.enabled
    ready.value = true
    error.value = ''
  } catch (reason) {
    if (!disposed && !silent) error.value = reason instanceof Error ? reason.message : '无法加载通知中心'
  } finally {
    loading.value = false
  }
}

function confirmRuleRemoval(row: Rule) {
  if (!canConfigure.value) return
  Modal.confirm({
    title: '删除告警规则',
    content: '删除“' + row.name + '”后不再处理该规则的新告警。',
    okText: '删除',
    okType: 'danger',
    cancelText: '取消',
    async onOk() {
      if (!canConfigure.value) return
      try {
        await api('/alert-rules/' + encodeURIComponent(row.id) + '?revision=' + row.revision, 'DELETE')
        await load()
      } catch (reason) {
        error.value = reason instanceof Error ? reason.message : '删除失败'
      }
    },
  })
}

async function submit(id: string, retry: boolean) {
  if (!canConfigure.value || actionKey.value) return
  actionKey.value = id
  error.value = ''
  accepted.value = ''
  try {
    const path = retry ? '/notification-deliveries/' + encodeURIComponent(id) + '/retry'
      : '/notification-channels/' + encodeURIComponent(id) + '/test'
    const result = await enqueue(path)
    highlight.value = result.operation_id
    waitingFor.value = result.operation_id
    selectedChannel.value = undefined
    selectedStatus.value = undefined
    tab.value = 'deliveries'
    accepted.value = retry ? '已创建新的投递记录。' : '已提交测试投递。'
    await load()
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '无法提交投递'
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

function resourceLabel(id: string | null) {
  return id ? props.devices.find(device => device.id === id)?.label ?? id : '全部'
}

watch(canConfigure, allowed => {
  if (allowed) return
  channelDialog.value = undefined
  ruleDialog.value = undefined
})

onMounted(() => {
  void load()
  timer = window.setInterval(() => {
    if (tab.value === 'deliveries' && (waitingFor.value || activeDeliveries.value > 0)) {
      void load(true)
    }
  }, 3000)
})

onUnmounted(() => {
  disposed = true
  if (timer !== undefined) window.clearInterval(timer)
})
</script>

<template>
  <section class="table-panel notification-panel" :aria-busy="loading">
    <a-alert v-if="error" :message="error" type="error" show-icon closable @close="error = ''" />
    <a-alert v-if="ready && !enabled" message="通知发送未启用" type="warning" show-icon
      description="请联系管理员配置通知密钥。已保存的规则和投递记录仍可查看。" />
    <a-alert v-if="accepted && tab === 'deliveries'" :message="accepted" type="info" show-icon closable @close="accepted = ''" />
    <a-tabs v-model:active-key="tab">
      <template #rightExtra><a-button :loading="loading" @click="load()">刷新</a-button></template>
      <a-tab-pane key="channels" tab="通知渠道">
        <div v-if="canConfigure" class="actions"><a-button type="primary" :disabled="!enabled" @click="channelDialog = null">新建渠道</a-button></div>
        <vxe-table :data="channelRows" :loading="!ready && loading" :row-config="{ keyField: 'id' }" empty-text="暂无通知渠道">
          <vxe-column field="name" title="名称" min-width="135" show-overflow />
          <vxe-column title="类型" min-width="120"><template #default="{ row }">{{ channelLabels[(row as Channel).kind] }}</template></vxe-column>
          <vxe-column title="状态" width="100"><template #default="{ row }"><a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag></template></vxe-column>
          <vxe-column title="操作" :width="canConfigure ? 210 : 84">
            <template #default="{ row }">
              <a-button type="link" @click="channelDetails = row">详情</a-button>
              <a-button v-if="canConfigure" type="link" :disabled="!enabled" @click="channelDialog = row">编辑</a-button>
              <a-button v-if="canConfigure" type="link" :loading="actionKey === row.id"
                :disabled="!enabled || !row.enabled || Boolean(actionKey)" @click="submit(row.id, false)">测试</a-button>
            </template>
          </vxe-column>
        </vxe-table>
      </a-tab-pane>
      <a-tab-pane key="rules" tab="告警规则">
        <div v-if="canConfigure" class="actions"><a-button type="primary" :disabled="!channelRows.length" @click="ruleDialog = null">新建规则</a-button></div>
        <vxe-table :data="ruleRows" :row-config="{ keyField: 'id' }" empty-text="暂无告警规则">
          <vxe-column field="name" title="名称" min-width="135" show-overflow />
          <vxe-column title="事件" min-width="136"><template #default="{ row }">{{ labels.get(row.event_type) ?? row.event_type }}</template></vxe-column>
          <vxe-column title="资源" min-width="140" show-overflow><template #default="{ row }">{{ resourceLabel(row.resource) }}</template></vxe-column>
          <vxe-column title="渠道数" width="78"><template #default="{ row }">{{ row.channel_ids.length }}</template></vxe-column>
          <vxe-column title="状态" min-width="95"><template #default="{ row }"><a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag></template></vxe-column>
          <vxe-column title="静默至" min-width="130"><template #default="{ row }">{{ row.mute_until * 1000 > Date.now() ? when(row.mute_until) : '—' }}</template></vxe-column>
          <vxe-column v-if="canConfigure" title="操作" width="138">
            <template #default="{ row }">
              <a-button type="link" @click="ruleDialog = row">编辑</a-button>
              <a-button type="link" danger @click="confirmRuleRemoval(row)">删除</a-button>
            </template>
          </vxe-column>
        </vxe-table>
      </a-tab-pane>
      <a-tab-pane key="alerts" tab="告警实例">
        <vxe-table :data="alerts" :row-config="{ keyField: 'id' }" empty-text="暂无告警实例">
          <vxe-column title="事件" min-width="135"><template #default="{ row }">{{ labels.get(row.event_type) ?? row.event_type }}</template></vxe-column>
          <vxe-column title="资源" min-width="140" show-overflow><template #default="{ row }">{{ resourceLabel(row.resource) }}</template></vxe-column>
          <vxe-column title="状态" width="110"><template #default="{ row }"><a-tag :color="statusColor(row.status)">{{ phaseLabels[row.status] ?? row.status }}</a-tag></template></vxe-column>
          <vxe-column title="最近变化" min-width="145"><template #default="{ row }">{{ when(row.changed_at) }}</template></vxe-column>
          <vxe-column field="suppressed" title="抑制次数" width="105" />
        </vxe-table>
      </a-tab-pane>
      <a-tab-pane key="deliveries" tab="投递记录">
        <div v-if="backlog" class="delivery-backlog" aria-label="当前账号的通知投递队列">
          <span>待处理 {{ activeDeliveries }} / {{ backlog.owner_limit }}</span>
          <span>待发送 {{ backlog.queued }} · 发送中 {{ backlog.sending }} · 待重试 {{ backlog.retry_wait }}</span>
          <span v-if="backlog.oldest_active_at !== null">最早入队 {{ when(backlog.oldest_active_at) }}</span>
        </div>
        <div class="filters">
          <a-select v-model:value="selectedChannel" :options="channelOptions" placeholder="所有渠道" aria-label="按渠道筛选" allow-clear />
          <a-select v-model:value="selectedStatus" :options="statusOptions" placeholder="所有状态" aria-label="按投递状态筛选" allow-clear />
        </div>
        <vxe-table :data="visibleDeliveries" :row-config="{ keyField: 'id' }" empty-text="暂无匹配的投递记录">
          <vxe-column field="channel_name" title="渠道" min-width="116" show-overflow />
          <vxe-column title="事件" min-width="150" show-overflow>
            <template #default="{ row }">{{ deliveryEventLabel(row) }}</template>
          </vxe-column>
          <vxe-column title="状态" min-width="138">
            <template #default="{ row }">
              <a-tag :color="statusColor(row.status)">{{ phaseLabels[row.status] ?? row.status }}</a-tag>
              <span v-if="row.id === highlight" class="current">本次操作</span>
            </template>
          </vxe-column>
          <vxe-column title="尝试" width="80"><template #default="{ row }">{{ row.attempts }} / {{ row.max_attempts }}</template></vxe-column>
          <vxe-column title="入队时间" min-width="135"><template #default="{ row }">{{ when(row.created_at) }}</template></vxe-column>
          <vxe-column title="耗时 / 下次尝试" min-width="145"><template #default="{ row }">{{ row.status === 'retry_wait' ? when(row.next_at) : row.elapsed_ms != null ? row.elapsed_ms + ' 毫秒' : '—' }}</template></vxe-column>
          <vxe-column title="结果摘要" min-width="132" show-overflow><template #default="{ row }">{{ row.result_code ? explainResult[row.result_code] ?? row.result_code : '—' }}</template></vxe-column>
          <vxe-column v-if="canConfigure" title="操作" width="80">
            <template #default="{ row }"><a-button v-if="['failed', 'uncertain'].includes(row.status)" type="link"
              :disabled="!enabled || Boolean(actionKey)" :loading="actionKey === row.id" @click="confirmRetry(row)">重发</a-button></template>
          </vxe-column>
        </vxe-table>
      </a-tab-pane>
    </a-tabs>
    <ChannelDetailsDialog v-if="channelDetails" :channel="channelDetails" :can-configure="canConfigure"
      @close="channelDetails = undefined" @deleted="saved" />
    <ChannelEditor v-if="channelDialog !== undefined" :existing="channelDialog" @close="channelDialog = undefined" @saved="saved" />
    <RuleEditor v-if="ruleDialog !== undefined" :existing="ruleDialog" :channels="channelRows" :devices="devices"
      :mappings="mappings" :is-admin="isAdmin" @close="ruleDialog = undefined" @saved="saved" />
  </section>
</template>

<style scoped>
.notification-panel { padding: 0 16px 16px; }
.notification-panel > .ant-alert { margin-top: 12px; }
.actions, .filters { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
.delivery-backlog { display: flex; flex-wrap: wrap; gap: 8px 16px; margin-bottom: 12px; }
.filters > * { min-width: 140px; }
.current { color: var(--console-link); font-size: 12px; }
</style>
