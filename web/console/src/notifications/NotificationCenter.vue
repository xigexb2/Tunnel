<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import type { Client, Mapping } from '../api'
import ConsoleIcon from '../layout/ConsoleIcon.vue'
import ListPagination from '../lists/ListPagination.vue'
import ChannelDetailsDialog from './ChannelDetailsDialog.vue'
import ChannelEditor from './ChannelEditor.vue'
import ChannelTemplatesDialog from './templates/ChannelTemplatesDialog.vue'
import { useConsole } from '../store'
import RuleEditor from './RuleEditor.vue'
import { channelLabels, deliveryEventLabel, phaseLabels, when, type Channel } from './api'
import { useNotificationCenter } from './useNotificationCenter'

const props = defineProps<{ isAdmin: boolean; devices: Client[]; mappings: Mapping[] }>()
const {
  compact, canConfigure, tab, ready, loading, error, accepted, highlight, actionKey, enabled,
  channelRows, activeDeliveries, backlog, channelDialog, channelDetails, ruleDialog,
  selectedChannel, selectedStatus, selectedEvent, channelOptions, statusOptions, deliveryEventOptions, labels, explainResult,
  channelKeyword, channelKind, channelEnabled, ruleKeyword, ruleEvent, ruleEnabled, alertKeyword,
  alertEvent, alertState, deliveryKeyword, channelKinds, eventOptions, enabledOptions, alertStates,
  channelPage, rulePage, alertPage, deliveryPage, deliveryLoading, setDeliveryPage,
  load, confirmRuleRemoval, submit, confirmRetry, saved, statusColor, resourceLabel,
} = useNotificationCenter(props)
const consoleState = useConsole()
const canManageTemplates = computed(() => consoleState.can('notifications.manage'))
const selectedTemplateChannel = ref<Channel>()
watch(canManageTemplates, allowed => { if (!allowed) selectedTemplateChannel.value = undefined })
</script>

<template>
  <section class="table-panel notification-panel" :aria-busy="loading">
    <a-alert v-if="error" :message="error" type="error" show-icon closable @close="error = ''" />
    <a-alert v-if="ready && !enabled" message="通知发送未启用" type="warning" show-icon
      description="请联系管理员配置通知密钥。已保存的规则和投递记录仍可查看。" />
    <a-alert v-if="accepted && tab === 'deliveries'" :message="accepted" type="info" show-icon closable @close="accepted = ''" />
    <div v-if="compact" class="notification-toolbar">
      <a-button :loading="loading" @click="load()"><template #icon><ConsoleIcon name="sync" /></template>刷新</a-button>
    </div>
    <a-tabs v-model:active-key="tab">
      <template v-if="!compact" #rightExtra>
        <a-button :loading="loading" @click="load()"><template #icon><ConsoleIcon name="sync" /></template>刷新</a-button>
      </template>
      <a-tab-pane key="channels" tab="通知渠道">
        <div class="filters">
          <a-input-search v-model:value="channelKeyword" placeholder="搜索渠道名称、ID" aria-label="搜索渠道名称、ID" allow-clear />
          <a-select v-model:value="channelKind" :options="channelKinds" placeholder="渠道类型" aria-label="渠道类型" allow-clear />
          <a-select v-model:value="channelEnabled" :options="enabledOptions" placeholder="渠道状态" aria-label="渠道状态" allow-clear />
        </div>
        <div v-if="canConfigure" class="actions"><a-button type="primary" :disabled="!enabled" @click="channelDialog = null">新建渠道</a-button></div>
        <template v-if="compact">
          <a-spin v-if="!ready && loading" />
          <ul v-else-if="channelPage.visibleRows.length" class="compact-list">
            <li v-for="row in channelPage.visibleRows" :key="row.id" class="compact-card">
              <div class="compact-card__header">
                <h3 class="compact-card__title">{{ row.name }}</h3>
                <a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag>
              </div>
              <p class="compact-card__description">{{ channelLabels[row.kind] }}</p>
              <div class="compact-card__actions">
                <a-button type="link" @click="channelDetails = row">详情</a-button>
                <a-button v-if="canManageTemplates" type="link" @click="selectedTemplateChannel = row">模板</a-button>
                <a-button v-if="canConfigure" type="link" :disabled="!enabled" @click="channelDialog = row">编辑</a-button>
                <a-button v-if="canConfigure" type="link" :loading="actionKey === row.id"
                  :disabled="!enabled || !row.enabled || Boolean(actionKey)" @click="submit(row.id, false)">测试</a-button>
              </div>
            </li>
          </ul>
          <p v-else class="compact-empty">暂无通知渠道</p>
        </template>
        <vxe-table v-else :data="channelPage.visibleRows" :loading="!ready && loading" :row-config="{ keyField: 'id' }" empty-text="暂无通知渠道">
          <vxe-column field="name" title="名称" min-width="135" show-overflow />
          <vxe-column title="类型" min-width="120"><template #default="{ row }">{{ channelLabels[(row as Channel).kind] }}</template></vxe-column>
          <vxe-column title="状态" width="100"><template #default="{ row }"><a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag></template></vxe-column>
          <vxe-column title="操作" :width="canConfigure ? 280 : 84">
            <template #default="{ row }">
              <a-button type="link" @click="channelDetails = row">详情</a-button>
                <a-button v-if="canManageTemplates" type="link" @click="selectedTemplateChannel = row">模板</a-button>
              <a-button v-if="canConfigure" type="link" :disabled="!enabled" @click="channelDialog = row">编辑</a-button>
              <a-button v-if="canConfigure" type="link" :loading="actionKey === row.id"
                :disabled="!enabled || !row.enabled || Boolean(actionKey)" @click="submit(row.id, false)">测试</a-button>
            </template>
          </vxe-column>
        </vxe-table>
        <ListPagination :page="channelPage.page" :page-size="channelPage.pageSize" :total="channelPage.total" @change="channelPage.setPage" />
      </a-tab-pane>
      <a-tab-pane key="rules" tab="告警规则">
        <div class="filters">
          <a-input-search v-model:value="ruleKeyword" placeholder="搜索名称、事件、资源" aria-label="搜索名称、事件、资源" allow-clear />
          <a-select v-model:value="ruleEvent" :options="eventOptions" placeholder="告警类型" aria-label="告警类型" allow-clear />
          <a-select v-model:value="ruleEnabled" :options="enabledOptions" placeholder="规则状态" aria-label="规则状态" allow-clear />
        </div>
        <div v-if="canConfigure" class="actions"><a-button type="primary" :disabled="!channelRows.length" @click="ruleDialog = null">新建规则</a-button></div>
        <template v-if="compact">
          <ul v-if="rulePage.visibleRows.length" class="compact-list">
            <li v-for="row in rulePage.visibleRows" :key="row.id" class="compact-card">
              <div class="compact-card__header">
                <h3 class="compact-card__title">{{ row.name }}</h3>
                <a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag>
              </div>
              <p class="compact-card__description">{{ labels.get(row.event_type) ?? row.event_type }}</p>
              <dl class="compact-card__facts">
                <div><dt>资源</dt><dd>{{ resourceLabel(row.resource) }}</dd></div>
                <div><dt>渠道数</dt><dd>{{ row.channel_ids.length }}</dd></div>
                <div v-if="row.mute_until * 1000 > Date.now()"><dt>静默至</dt><dd>{{ when(row.mute_until) }}</dd></div>
              </dl>
              <div v-if="canConfigure" class="compact-card__actions">
                <a-button type="link" @click="ruleDialog = row">编辑</a-button>
                <a-button type="link" danger @click="confirmRuleRemoval(row)">删除</a-button>
              </div>
            </li>
          </ul>
          <p v-else class="compact-empty">暂无告警规则</p>
        </template>
        <vxe-table v-else :data="rulePage.visibleRows" :row-config="{ keyField: 'id' }" empty-text="暂无告警规则">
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
        <ListPagination :page="rulePage.page" :page-size="rulePage.pageSize" :total="rulePage.total" @change="rulePage.setPage" />
      </a-tab-pane>
      <a-tab-pane key="alerts" tab="告警实例">
        <div class="filters">
          <a-input-search v-model:value="alertKeyword" placeholder="搜索事件、资源、状态" aria-label="搜索事件、资源、状态" allow-clear />
          <a-select v-model:value="alertEvent" :options="eventOptions" placeholder="告警类型" aria-label="告警类型" allow-clear />
          <a-select v-model:value="alertState" :options="alertStates" placeholder="告警状态" aria-label="告警状态" allow-clear />
        </div>
        <template v-if="compact">
          <ul v-if="alertPage.visibleRows.length" class="compact-list">
            <li v-for="row in alertPage.visibleRows" :key="row.id" class="compact-card">
              <div class="compact-card__header">
                <h3 class="compact-card__title">{{ labels.get(row.event_type) ?? row.event_type }}</h3>
                <a-tag :color="statusColor(row.status)">{{ phaseLabels[row.status] ?? row.status }}</a-tag>
              </div>
              <dl class="compact-card__facts">
                <div><dt>资源</dt><dd>{{ resourceLabel(row.resource) }}</dd></div>
                <div><dt>最近变化</dt><dd>{{ when(row.changed_at) }}</dd></div>
                <div><dt>抑制次数</dt><dd>{{ row.suppressed }}</dd></div>
              </dl>
            </li>
          </ul>
          <p v-else class="compact-empty">暂无告警实例</p>
        </template>
        <vxe-table v-else :data="alertPage.visibleRows" :row-config="{ keyField: 'id' }" empty-text="暂无告警实例">
          <vxe-column title="事件" min-width="135"><template #default="{ row }">{{ labels.get(row.event_type) ?? row.event_type }}</template></vxe-column>
          <vxe-column title="资源" min-width="140" show-overflow><template #default="{ row }">{{ resourceLabel(row.resource) }}</template></vxe-column>
          <vxe-column title="状态" width="110"><template #default="{ row }"><a-tag :color="statusColor(row.status)">{{ phaseLabels[row.status] ?? row.status }}</a-tag></template></vxe-column>
          <vxe-column title="最近变化" min-width="145"><template #default="{ row }">{{ when(row.changed_at) }}</template></vxe-column>
          <vxe-column field="suppressed" title="抑制次数" width="105" />
        </vxe-table>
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
        <template v-if="compact">
          <a-spin v-if="deliveryLoading && !deliveryPage.visibleRows.length" />
          <ul v-else-if="deliveryPage.visibleRows.length" class="compact-list">
            <li v-for="row in deliveryPage.visibleRows" :key="row.id" class="compact-card">
              <div class="compact-card__header">
                <h3 class="compact-card__title">{{ row.channel_name }}</h3>
                <a-tag :color="statusColor(row.status)">{{ phaseLabels[row.status] ?? row.status }}</a-tag>
                <span v-if="row.id === highlight" class="current">本次操作</span>
              </div>
              <p class="compact-card__description">{{ deliveryEventLabel(row) }}</p>
              <dl class="compact-card__facts">
                <div><dt>尝试</dt><dd>{{ row.attempts }} / {{ row.max_attempts }}</dd></div>
                <div><dt>入队时间</dt><dd>{{ when(row.created_at) }}</dd></div>
                <div v-if="row.status === 'retry_wait'"><dt>下次尝试</dt><dd>{{ when(row.next_at) }}</dd></div>
                <div v-else-if="row.elapsed_ms != null"><dt>耗时</dt><dd>{{ row.elapsed_ms }} 毫秒</dd></div>
                <div v-if="row.result_code"><dt>结果摘要</dt><dd>{{ explainResult[row.result_code] ?? row.result_code }}</dd></div>
              </dl>
              <div v-if="canConfigure && ['failed', 'uncertain'].includes(row.status)" class="compact-card__actions">
                <a-button type="link" :disabled="!enabled || Boolean(actionKey)" :loading="actionKey === row.id"
                  @click="confirmRetry(row)">重发</a-button>
              </div>
            </li>
          </ul>
          <p v-else class="compact-empty">暂无匹配的投递记录</p>
        </template>
        <vxe-table v-else :data="deliveryPage.visibleRows" :loading="deliveryLoading" :row-config="{ keyField: 'id' }" empty-text="暂无匹配的投递记录">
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
        <ListPagination :page="deliveryPage.page" :page-size="deliveryPage.pageSize" :total="deliveryPage.total" @change="setDeliveryPage" />
      </a-tab-pane>
    </a-tabs>
    <ChannelTemplatesDialog v-if="selectedTemplateChannel && canManageTemplates" :channel="selectedTemplateChannel"
      @close="selectedTemplateChannel = undefined" />
    <ChannelDetailsDialog v-if="channelDetails" :channel="channelDetails" :can-configure="canConfigure"
      @close="channelDetails = undefined" @deleted="saved" />
    <ChannelEditor v-if="channelDialog !== undefined" :existing="channelDialog" @close="channelDialog = undefined" @saved="saved" />
    <RuleEditor v-if="ruleDialog !== undefined" :existing="ruleDialog" :channels="channelRows" :devices="devices"
      :mappings="mappings" :is-admin="isAdmin" @close="ruleDialog = undefined" @saved="saved" />
  </section>
</template>

<style scoped>
.notification-toolbar { display: flex; justify-content: flex-end; }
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
