<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import { api, type Client, type Mapping } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import HistoryRecords from '../history/HistoryRecords.vue'
import RuleCard from '../notifications/RuleCard.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import RuleEditor from '../notifications/RuleEditor.vue'
import { eventLabels, type Channel, type EventKind, type Rule } from '../notifications/api'
import { isClientMetric, metricSetting } from '../notifications/rule-policy'
import { runtimeEvents } from './alert-api'
import './records.css'

const props = defineProps<{ devices: Client[]; mappings: Mapping[]; isAdmin: boolean }>()
const emit = defineEmits<{ close: []; changed: [] }>()
const configured = ref<Rule[]>([])
const channelRows = ref<Channel[]>([])
const loaded = ref(false)
const busy = ref(false)
const error = ref('')
const draft = ref<Rule | null>()
const removal = ref<Rule>()
const removing = ref(false)
const lifetime = new AbortController()
const keyword = ref('')
const event = ref<EventKind>()
const status = ref<'enabled' | 'disabled'>()
const statuses = [{ value: 'enabled', label: '已启用' }, { value: 'disabled', label: '已停用' }]
const permittedEvents = computed(() => props.isAdmin ? runtimeEvents : runtimeEvents.filter(isClientMetric))
const eventOptions = computed(() => permittedEvents.value.map(value => ({ value, label: eventLabels[value] })))
const deviceNames = computed(() => new Map(props.devices.map(device => [device.id, device.label])))
function scopeName(rule: Rule) {
  if (!isClientMetric(rule.event_type)) return '网关'
  return rule.resource ? rule.resource_name || deviceNames.value.get(rule.resource) || '客户端不可用' : '全部客户端'
}
function threshold(rule: Rule) {
  const metric = rule.policy?.metric
  if (!metric) return '—'
  const unit = metricSetting(rule.event_type)?.label ?? ''
  return '触发 ' + metric.trigger + unit + ' · 恢复 ' + metric.recovery + unit
}
const eventLabel = (value: EventKind) => Object.hasOwn(eventLabels, value) ? eventLabels[value] : '未知告警事件'
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => configured.value.filter(rule =>
  permittedEvents.value.includes(rule.event_type) &&
  (!event.value || rule.event_type === event.value) &&
  (status.value === undefined || rule.enabled === (status.value === 'enabled')) &&
  matchesKeyword(keyword.value, rule.name, rule.event_type, eventLabel(rule.event_type), scopeName(rule),
    rule.severity, rule.enabled ? '已启用' : '已停用'),
), () => [keyword.value, event.value, status.value])

async function load() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    const [result, catalog] = await Promise.all([
      api<{ rules: Rule[] }>('/alert-rules', 'GET', undefined, lifetime.signal),
      api<{ channels: Channel[] }>('/notification-channels', 'GET', undefined, lifetime.signal),
    ])
    configured.value = result.rules
    channelRows.value = catalog.channels
    loaded.value = true
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法加载告警规则'
  } finally {
    busy.value = false
  }
}

function saved() {
  draft.value = undefined
  emit('changed')
  void load()
}

async function remove() {
  const row = removal.value
  if (!row || removing.value) return
  removing.value = true
  error.value = ''
  try {
    await api('/alert-rules/' + encodeURIComponent(row.id) + '?revision=' + row.revision, 'DELETE', undefined, lifetime.signal)
    removal.value = undefined
    emit('changed')
    await load()
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法删除告警规则'
  } finally {
    removing.value = false
  }
}

onMounted(load)
onUnmounted(() => lifetime.abort())
</script>

<template>
  <BusinessDrawer title="运维告警规则" :description="isAdmin ? '管理网关和客户端的运行指标告警' : '管理客户端的资源使用告警'" :width="940"
    :busy="draft !== undefined || Boolean(removal)" @close="emit('close')">
    <a-alert v-if="error" class="monitor-records__notice" type="error" show-icon :message="error" />
    <a-tabs>
      <a-tab-pane key="rules" tab="规则列表">
        <div class="monitor-records__actions">
          <a-button type="primary" :disabled="!loaded || busy" @click="draft = null">新建规则</a-button>
          <a-button :loading="busy" @click="load">刷新</a-button>
        </div>
        <div class="monitor-records__filters">
          <label>关键词 <a-input v-model:value="keyword" allow-clear placeholder="搜索名称、事件或资源" /></label>
          <label>事件 <a-select v-model:value="event" :options="eventOptions" allow-clear placeholder="全部事件" /></label>
          <label>状态 <a-select v-model:value="status" :options="statuses" allow-clear placeholder="全部状态" /></label>
        </div>
        <HistoryRecords :items="visibleRows" :row-key="row => row.id" :loading="busy" empty="没有符合筛选条件的规则" :table-min-width="882">
          <template #table>
            <business-table :data="visibleRows" :loading="busy" :row-config="{ keyField: 'id' }" empty-text="没有符合筛选条件的规则" :first-row="((page) - 1) * (pageSize)">
              <vxe-column field="name" title="名称" min-width="138" class-name="wrap-table-cell" />
              <vxe-column title="事件" min-width="145" class-name="wrap-table-cell">
                <template #default="{ row }">{{ eventLabel(row.event_type) }}</template>
              </vxe-column>
              <vxe-column title="范围" min-width="118" class-name="wrap-table-cell">
                <template #default="{ row }">{{ scopeName(row) }}</template>
              </vxe-column>
              <vxe-column title="阈值" min-width="172" class-name="wrap-table-cell">
                <template #default="{ row }">{{ threshold(row) }}</template>
              </vxe-column>
              <vxe-column title="状态" width="90">
                <template #default="{ row }"><a-tag :color="row.enabled ? 'success' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag></template>
              </vxe-column>
              <vxe-column title="操作" width="126" fixed="right">
                <template #default="{ row }">
                  <a-button type="link" @click="draft = row">编辑</a-button>
                  <a-button type="link" danger @click="removal = row">删除</a-button>
                </template>
              </vxe-column>
            </business-table>
          </template>
          <template #record="{ row }">
            <RuleCard :rule="row" :resource="scopeName(row)" can-configure @edit="draft = row" @remove="removal = row" />
          </template>
        </HistoryRecords>
        <ListPagination :page="page" :page-size="pageSize" :total="total" :disabled="busy" @change="setPage" />
      </a-tab-pane>
    </a-tabs>
    <RuleEditor v-if="draft !== undefined" :existing="draft" :channels="channelRows" :devices="devices"
      :mappings="mappings" :is-admin="isAdmin" :event-types="permittedEvents"
      :initial-event="isAdmin ? 'gateway_cpu_usage' : 'client_cpu_usage'" modal
      @close="draft = undefined" @saved="saved" />
    <a-modal v-if="removal" :open="true" centered title="删除告警规则" ok-text="删除" cancel-text="取消"
      :ok-button-props="{ danger: true }" :confirm-loading="removing" :mask-closable="false"
      :keyboard="!removing" :closable="!removing" :cancel-button-props="{ disabled: removing }"
      @ok="remove" @cancel="!removing && (removal = undefined)">
      <p>删除「{{ removal.name }}」后将停止评估该规则。</p>
      <a-alert v-if="error" :message="error" type="error" show-icon />
    </a-modal>
  </BusinessDrawer>
</template>
