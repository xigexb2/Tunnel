<script setup lang="ts">
import { formatLatency } from '../display/quantities'
import { computed, ref } from 'vue'
import { Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import type { Client, Mapping } from '../api'
import ConsoleIcon from '../layout/ConsoleIcon.vue'
import ListPagination from '../lists/ListPagination.vue'
import HistoryRecords from '../history/HistoryRecords.vue'
import RuleCard from './RuleCard.vue'
import RecordTime from '../lists/RecordTime.vue'
import ChannelDetailsDialog from './ChannelDetailsDialog.vue'
import ChannelEditor from './ChannelEditor.vue'
import NotificationRecordDetails from './NotificationRecordDetails.vue'
import RuleEditor from './RuleEditor.vue'
import { deliveryEventLabel, notificationChannelLabel, notificationEventLabel, notificationPhaseLabel, when, type Alert, type Delivery } from './api'
import { deliveryResultLabel } from './delivery-labels'
import { useNotificationCenter } from './useNotificationCenter'
import { defaultExpiryDays, domainCertificateEvent } from './rule-policy'

const props = defineProps<{ isAdmin: boolean; devices: Client[]; mappings: Mapping[] }>()
const {
  compact, canConfigure, tab, ready, loading, error, accepted, highlight, actionKey, enabled,
  channelRows, activeDeliveries, backlog, channelDialog, channelDetails, ruleDialog,
  selectedChannel, selectedStatus, selectedEvent, channelOptions, statusOptions, deliveryEventOptions,
  channelKeyword, channelKind, channelEnabled, ruleKeyword, ruleEvent, ruleEnabled, alertKeyword,
  alertEvent, alertState, deliveryKeyword, channelKinds, eventOptions, enabledOptions, alertStates,
  channelPage, rulePage, alertPage, deliveryPage, deliveryLoading, setDeliveryPage,
  refresh, confirmRuleRemoval, submit, confirmRetry, saved, statusColor, resourceLabel,
} = useNotificationCenter(props)
const selectedRecord = ref<Alert | Delivery>()
const operationResult = computed(() => deliveryPage.visibleRows.find(row => row.id === highlight.value))
const operationFeedback = computed(() => {
  const result = operationResult.value
  if (!result) return { type: 'info' as const, message: accepted.value }
  const types = { succeeded: 'success', failed: 'error', uncertain: 'warning', cancelled: 'warning' } as const
  const status = result.status as keyof typeof types
  return {
    type: Object.hasOwn(types, status) ? types[status] : 'info',
    message: `${deliveryEventLabel(result)} · ${notificationPhaseLabel(result.status)}`,
    description: result.result_code ? deliveryResultLabel(result.result_code) : undefined,
  }
})

function testChannel() {
  if (!channelDetails.value) return
  const { id } = channelDetails.value
  channelDetails.value = undefined
  void submit(id, false)
}
function retryDelivery(delivery: Delivery) {
  selectedRecord.value = undefined
  confirmRetry(delivery)
}
</script>

<template>
  <section class="table-panel notification-panel" :aria-busy="loading || deliveryLoading">
    <a-alert v-if="error" :message="error" type="error" show-icon closable @close="error = ''" />
    <a-alert v-if="ready && !enabled" message="通知发送未启用" type="warning" show-icon
      description="请联系管理员配置通知密钥。已保存的规则和投递记录仍可查看。" />
    <a-alert v-if="accepted && tab === 'deliveries'" v-bind="operationFeedback" show-icon closable @close="accepted = ''" />
    <div v-if="compact" class="notification-toolbar">
      <a-button :loading="loading || deliveryLoading" @click="refresh"><template #icon><ConsoleIcon name="sync" /></template>刷新</a-button>
    </div>
    <a-tabs v-model:active-key="tab">
      <template v-if="!compact" #rightExtra>
        <a-button :loading="loading || deliveryLoading" @click="refresh"><template #icon><ConsoleIcon name="sync" /></template>刷新</a-button>
      </template>
      <a-tab-pane key="channels" tab="通知渠道">
        <div class="filters">
          <a-input-search v-model:value="channelKeyword" placeholder="搜索渠道名称或类型" aria-label="搜索渠道名称或类型" allow-clear />
          <a-select v-model:value="channelKind" :options="channelKinds" placeholder="渠道类型" aria-label="渠道类型" allow-clear />
          <a-select v-model:value="channelEnabled" :options="enabledOptions" placeholder="渠道状态" aria-label="渠道状态" allow-clear />
        </div>
        <div v-if="canConfigure" class="actions"><a-button type="primary" :disabled="!enabled" @click="channelDialog = null">新建渠道</a-button></div>
        <HistoryRecords :items="channelPage.visibleRows" :row-key="row => row.id" :loading="!ready && loading" empty="暂无通知渠道" :table-min-width="600">
          <template #table>
            <business-table :data="channelPage.visibleRows" :loading="!ready && loading" :row-config="{ keyField: 'id' }" empty-text="暂无通知渠道" :first-row="((channelPage.page) - 1) * (channelPage.pageSize)">
              <vxe-column field="name" title="名称" min-width="135" class-name="wrap-table-cell" />
              <vxe-column title="类型" min-width="120"><template #default="{ row }">{{ notificationChannelLabel(row.kind) }}</template></vxe-column>
              <vxe-column title="状态" width="100"><template #default="{ row }"><a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag></template></vxe-column>
              <vxe-column title="操作" :width="canConfigure ? 144 : 84" fixed="right">
                <template #default="{ row }">
                  <a-button type="link" @click="channelDetails = row">详情</a-button>
                  <a-button v-if="canConfigure" type="link" :aria-label="`测试渠道 ${row.name}`"
                    :loading="actionKey === row.id" :disabled="!enabled || !row.enabled || Boolean(actionKey)" @click="submit(row.id, false)">测试</a-button>
                </template>
              </vxe-column>
            </business-table>
          </template>
          <template #record="{ row }">
            <div class="history-record-header">
              <strong class="channel-title">{{ row.name }}</strong>
              <a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag>
            </div>
            <div class="channel-actions">
              <span>{{ notificationChannelLabel(row.kind) }}</span>
              <a-button type="link" size="small" :aria-label="'渠道详情 ' + row.name" @click="channelDetails = row">详情</a-button>
              <a-button v-if="canConfigure" type="link" size="small" :aria-label="'测试渠道 ' + row.name"
                :loading="actionKey === row.id" :disabled="!enabled || !row.enabled || Boolean(actionKey)" @click="submit(row.id, false)">测试</a-button>
            </div>
          </template>
        </HistoryRecords>
        <ListPagination :page="channelPage.page" :page-size="channelPage.pageSize" :total="channelPage.total" @change="channelPage.setPage" />
      </a-tab-pane>
      <a-tab-pane key="rules" tab="告警规则">
        <div class="filters">
          <a-input-search v-model:value="ruleKeyword" placeholder="搜索名称、事件、资源" aria-label="搜索名称、事件、资源" allow-clear />
          <a-select v-model:value="ruleEvent" :options="eventOptions" placeholder="告警类型" aria-label="告警类型" allow-clear />
          <a-select v-model:value="ruleEnabled" :options="enabledOptions" placeholder="规则状态" aria-label="规则状态" allow-clear />
        </div>
        <div v-if="canConfigure" class="actions"><a-button type="primary" :disabled="!ready" @click="ruleDialog = null">新建规则</a-button></div>
        <HistoryRecords :items="rulePage.visibleRows" :row-key="row => row.id" :loading="!ready && loading" empty="暂无告警规则" :table-min-width="970">
          <template #table>
            <business-table :data="rulePage.visibleRows" :loading="!ready && loading" :row-config="{ keyField: 'id' }" empty-text="暂无告警规则" :first-row="((rulePage.page) - 1) * (rulePage.pageSize)">
              <vxe-column field="name" title="名称" min-width="135" class-name="wrap-table-cell" />
              <vxe-column title="事件" min-width="136" class-name="wrap-table-cell">
                <template #default="{ row }">
                  {{ notificationEventLabel(row.event_type) }}
                  <span v-if="row.event_type === domainCertificateEvent"> · 提前 {{ row.policy?.certificate_expiry_days ?? defaultExpiryDays }} 天</span>
                </template>
              </vxe-column>
              <vxe-column title="资源" min-width="140" class-name="wrap-table-cell"><template #default="{ row }">{{ resourceLabel(row) }}</template></vxe-column>
              <vxe-column title="渠道数" width="78"><template #default="{ row }">{{ row.channel_ids.length }}</template></vxe-column>
              <vxe-column title="状态" min-width="95"><template #default="{ row }"><a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag></template></vxe-column>
              <vxe-column title="静默至" min-width="130"><template #default="{ row }">{{ row.mute_until * 1000 > Date.now() ? when(row.mute_until) : '—' }}</template></vxe-column>
              <vxe-column v-if="canConfigure" title="操作" width="138" fixed="right">
                <template #default="{ row }">
                  <a-button type="link" @click="ruleDialog = row">编辑</a-button>
                  <a-button type="link" danger @click="confirmRuleRemoval(row)">删除</a-button>
                </template>
              </vxe-column>
            </business-table>
          </template>
          <template #record="{ row }">
            <RuleCard :rule="row" :resource="resourceLabel(row)" :can-configure="canConfigure"
              @edit="ruleDialog = row" @remove="confirmRuleRemoval(row)" />
          </template>
        </HistoryRecords>
        <ListPagination :page="rulePage.page" :page-size="rulePage.pageSize" :total="rulePage.total" @change="rulePage.setPage" />
      </a-tab-pane>
      <a-tab-pane key="alerts" tab="告警实例">
        <div class="filters">
          <a-input-search v-model:value="alertKeyword" placeholder="搜索事件、资源、状态" aria-label="搜索事件、资源、状态" allow-clear />
          <a-select v-model:value="alertEvent" :options="eventOptions" placeholder="告警类型" aria-label="告警类型" allow-clear />
          <a-select v-model:value="alertState" :options="alertStates" placeholder="告警状态" aria-label="告警状态" allow-clear />
        </div>
        <business-table custom-selection :data="alertPage.visibleRows" :loading="!ready && loading" :row-config="{ keyField: 'id' }" empty-text="暂无告警实例" :first-row="((alertPage.page) - 1) * (alertPage.pageSize)">
          <vxe-column title="事件" :min-width="compact ? 110 : 135" class-name="wrap-table-cell">
            <template #default="{ row }">
              <span>{{ notificationEventLabel(row.event_type) }}</span>
              <div v-if="compact" class="record-meta">
                <span>{{ resourceLabel(row) }}</span>
                <RecordTime :seconds="row.changed_at" />
                <a-tag :color="statusColor(row.status)">{{ notificationPhaseLabel(row.status) }}</a-tag>
              </div>
            </template>
          </vxe-column>
          <vxe-column v-if="!compact" title="资源" min-width="140" class-name="wrap-table-cell"><template #default="{ row }">{{ resourceLabel(row) }}</template></vxe-column>
          <vxe-column v-if="!compact" title="状态" width="110"><template #default="{ row }"><a-tag :color="statusColor(row.status)">{{ notificationPhaseLabel(row.status) }}</a-tag></template></vxe-column>
          <vxe-column v-if="!compact" title="最近变化" min-width="145"><template #default="{ row }"><RecordTime :seconds="row.changed_at" /></template></vxe-column>
          <vxe-column v-if="!compact" field="suppressed" title="抑制次数" width="105" />
          <vxe-column title="操作" width="72" fixed="right">
            <template #default="{ row }"><a-button type="link" @click="selectedRecord = row">详情</a-button></template>
          </vxe-column>
        </business-table>
        <ListPagination :page="alertPage.page" :page-size="alertPage.pageSize" :total="alertPage.total" @change="alertPage.setPage" />
      </a-tab-pane>
      <a-tab-pane key="deliveries" tab="投递记录">
        <div class="filters">
          <a-input-search v-model:value="deliveryKeyword" placeholder="搜索渠道、事件、结果" aria-label="搜索渠道、事件、结果" :maxlength="96" allow-clear />
        </div>
        <div v-if="backlog" class="delivery-backlog" aria-label="当前账号的通知投递队列">
          <span>待处理 {{ activeDeliveries }} / {{ backlog.owner_limit }}</span>
          <span>待发送 {{ backlog.queued }} · 发送中 {{ backlog.sending }} · 待重试 {{ backlog.retry_wait }}</span>
          <span v-if="backlog.oldest_active_at !== null">最早入队 {{ when(backlog.oldest_active_at) }}</span>
        </div>
        <div class="filters">
          <a-select v-model:value="selectedChannel" :options="channelOptions" placeholder="所有渠道" aria-label="按渠道筛选" allow-clear />
          <a-select v-model:value="selectedEvent" :options="deliveryEventOptions" placeholder="所有事件" aria-label="按投递事件筛选" allow-clear />
          <a-select v-model:value="selectedStatus" :options="statusOptions" placeholder="所有状态" aria-label="按投递状态筛选" allow-clear />
        </div>
        <business-table custom-selection :data="deliveryPage.visibleRows" :loading="deliveryLoading" :row-config="{ keyField: 'id' }" empty-text="暂无匹配的投递记录" :first-row="((deliveryPage.page) - 1) * (deliveryPage.pageSize)">
          <vxe-column v-if="!compact" field="channel_name" title="渠道" min-width="116" class-name="wrap-table-cell" />
          <vxe-column title="事件" :min-width="compact ? 110 : 150" class-name="wrap-table-cell">
            <template #default="{ row }">
              <span>{{ deliveryEventLabel(row) }}</span>
              <div v-if="compact" class="record-meta">
                <span>{{ row.channel_name }}</span>
                <RecordTime :seconds="row.created_at" />
                <a-tag :color="statusColor(row.status)">{{ notificationPhaseLabel(row.status) }}</a-tag>
                <span v-if="row.result_code">{{ deliveryResultLabel(row.result_code) }}</span>
                <span v-if="row.id === highlight" class="current">本次操作</span>
              </div>
            </template>
          </vxe-column>
          <vxe-column v-if="!compact" title="状态" min-width="138">
            <template #default="{ row }">
              <a-tag :color="statusColor(row.status)">{{ notificationPhaseLabel(row.status) }}</a-tag>
              <span v-if="row.id === highlight" class="current">本次操作</span>
            </template>
          </vxe-column>
          <vxe-column v-if="!compact" title="尝试" width="80"><template #default="{ row }">{{ row.attempts }} / {{ row.max_attempts }}</template></vxe-column>
          <vxe-column v-if="!compact" title="入队时间" min-width="135"><template #default="{ row }"><RecordTime :seconds="row.created_at" /></template></vxe-column>
          <vxe-column v-if="!compact" title="耗时 / 下次尝试" min-width="145">
            <template #default="{ row }">
              <RecordTime v-if="row.status === 'retry_wait'" :seconds="row.next_at" />
              <span v-else>{{ formatLatency(row.elapsed_ms) }}</span>
            </template>
          </vxe-column>
          <vxe-column v-if="!compact" title="结果摘要" min-width="132" class-name="wrap-table-cell"><template #default="{ row }">{{ deliveryResultLabel(row.result_code) }}</template></vxe-column>
          <vxe-column title="操作" width="72" fixed="right">
            <template #default="{ row }"><a-button type="link" @click="selectedRecord = row">详情</a-button></template>
          </vxe-column>
        </business-table>
        <ListPagination :page="deliveryPage.page" :page-size="deliveryPage.pageSize" :total="deliveryPage.total" @change="setDeliveryPage" />
      </a-tab-pane>
    </a-tabs>
    <ChannelDetailsDialog v-if="channelDetails" :key="channelDetails.id" :channel="channelDetails"
      :can-configure="canConfigure" :can-send="enabled && !actionKey" :testing="Boolean(actionKey)"
      @close="channelDetails = undefined" @deleted="saved" @edit="channelDialog = channelDetails" @test="testChannel" />
    <NotificationRecordDetails v-if="selectedRecord" :record="selectedRecord" :resource-label="resourceLabel"
      :status-color="statusColor" :can-retry="canConfigure"
      :retry-disabled="!enabled || Boolean(actionKey)" @close="selectedRecord = undefined" @retry="retryDelivery" />
    <ChannelEditor v-if="channelDialog !== undefined" :existing="channelDialog" :modal="Boolean(channelDetails)"
      @close="channelDialog = undefined" @saved="saved" />
    <RuleEditor v-if="ruleDialog !== undefined" :existing="ruleDialog" :channels="channelRows" :devices="devices"
      :mappings="mappings" :is-admin="isAdmin" @close="ruleDialog = undefined" @saved="saved" />
  </section>
</template>

<style scoped>
.notification-toolbar { display: flex; justify-content: flex-end; }
.channel-title { min-inline-size: 0; flex: 1 1 130px; overflow-wrap: anywhere; }
.channel-actions { display: flex; align-items: center; gap: 12px; margin-block-start: 6px; color: var(--console-muted); }
.channel-actions span { margin-inline-end: auto; }
.channel-actions .ant-btn { block-size: 36px; min-inline-size: 48px; }
.record-meta { display: flex; align-items: center; flex-wrap: wrap; gap: 4px 8px; margin-block-start: 4px; color: var(--console-muted); font-size: 12px; }
.notification-panel :deep(.ant-tabs-tab + .ant-tabs-tab) { margin-inline-start: clamp(12px, 4vw, 26px); }
.notification-panel > .ant-alert { margin-top: 12px; }
.actions, .filters { display: flex; flex-wrap: wrap; gap: 8px; margin-block-end: 12px; }
.delivery-backlog {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 16px;
  margin-block-end: 12px;
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--console-surface-muted);
  color: var(--console-muted);
}
.filters > * { flex: 1 1 120px; max-inline-size: 240px; min-inline-size: 0; }
.current { color: var(--console-link); font-size: 12px; }
@media (max-width: 480px) {
  .filters > * { max-inline-size: none; }
}
</style>
