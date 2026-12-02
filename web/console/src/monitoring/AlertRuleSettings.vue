<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { api, type Client, type Mapping } from '../api'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import RuleEditor from '../notifications/RuleEditor.vue'
import { eventLabels, type Channel, type Rule } from '../notifications/api'
import { runtimeEvents } from './alert-api'
import './records.css'

defineProps<{ devices: Client[]; mappings: Mapping[]; isAdmin: boolean }>()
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
const status = ref<'enabled' | 'disabled'>()
const statuses = [{ value: 'enabled', label: '已启用' }, { value: 'disabled', label: '已停用' }]
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => configured.value.filter(rule =>
  runtimeEvents.includes(rule.event_type) &&
  (status.value === undefined || rule.enabled === (status.value === 'enabled')) &&
  matchesKeyword(keyword.value, rule.name, rule.id, rule.event_type, eventLabels[rule.event_type], rule.enabled ? '已启用' : '已停用'),
), () => [keyword.value, status.value])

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
  <a-modal :open="true" title="运维告警规则" :width="680" :footer="null"
    :style="{ top: 'min(5vh, 28px)' }" :body-style="{ maxHeight: 'calc(90dvh - 112px)', overflowY: 'auto' }"
    :mask-closable="draft === undefined && !removal" :keyboard="draft === undefined && !removal"
    @cancel="draft === undefined && !removal && emit('close')">
    <div class="rule-actions">
      <a-button type="primary" :disabled="!loaded || busy || !isAdmin" @click="draft = null">新建规则</a-button>
      <a-button :loading="busy" @click="load">刷新</a-button>
    </div>
    <a-alert v-if="error" class="monitor-records__notice" type="error" show-icon :message="error" />
    <div class="monitor-records__filters rule-filters">
      <label>关键词 <a-input v-model:value="keyword" allow-clear placeholder="搜索规则名称或事件" /></label>
      <label>状态 <a-select v-model:value="status" aria-label="规则状态" :options="statuses" allow-clear placeholder="全部状态" /></label>
    </div>
    <ul v-if="visibleRows.length" class="rule-rows">
      <li v-for="row in visibleRows" :key="row.id" class="rule-row">
        <div>
          <strong>{{ row.name }}</strong>
          <p>{{ eventLabels[row.event_type] }}</p>
          <p v-if="row.policy?.metric">触发阈值 {{ row.policy.metric.trigger }} · 恢复阈值 {{ row.policy.metric.recovery }}</p>
        </div>
        <a-tag :color="row.enabled ? 'green' : undefined">{{ row.enabled ? '已启用' : '已停用' }}</a-tag>
        <div v-if="isAdmin" class="rule-actions">
          <a-button size="small" @click="draft = row">编辑</a-button>
          <a-button size="small" danger @click="removal = row">删除</a-button>
        </div>
      </li>
    </ul>
    <p v-else-if="loaded" class="monitor-records__empty">没有符合筛选条件的运维告警规则</p>
    <ListPagination :page="page" :page-size="pageSize" :total="total" :disabled="busy" @change="setPage" />
    <RuleEditor v-if="draft !== undefined" :existing="draft" :channels="channelRows" :devices="devices"
      :mappings="mappings" :is-admin="isAdmin" :event-types="runtimeEvents" initial-event="gateway_cpu_usage"
      @close="draft = undefined" @saved="saved" />
    <a-modal v-if="removal" :open="true" title="删除告警规则" ok-text="删除" :ok-button-props="{ danger: true }"
      :confirm-loading="removing" :mask-closable="!removing" @ok="remove" @cancel="!removing && (removal = undefined)">
      <p>删除「{{ removal.name }}」后将停止评估该规则。</p>
      <a-alert v-if="error" :message="error" type="error" show-icon />
    </a-modal>
  </a-modal>
</template>

<style scoped>
.rule-rows { padding: 0; list-style: none; display: grid; gap: 8px; margin: 12px 0 0; }
.rule-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto auto;
  align-items: center;
  gap: 8px;
  border: 1px solid var(--console-border);
  border-radius: 10px;
  background: var(--console-surface-muted);
  padding: 12px;
  overflow-wrap: anywhere;
}
.rule-row p { margin: 4px 0 0; color: var(--console-muted); }
.rule-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.rule-filters { margin-block-start: 12px; }
@media (max-width: 540px) {
  .rule-row { grid-template-columns: minmax(0, 1fr) auto; }
  .rule-row .rule-actions { grid-column: 1 / -1; }
  .rule-row .rule-actions .ant-btn { min-height: 36px; }
}
</style>
