<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { message, Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import { api, ApiError } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { channelDetails, deliveryEventLabel, notificationChannelLabel, notificationPhaseLabel, when, type Channel, type ChannelDetails, type Delivery } from './api'
import { deliveryResultLabel } from './delivery-labels'

const props = defineProps<{ channel: Channel; canConfigure: boolean; canSend: boolean; testing: boolean }>()
const emit = defineEmits<{ close: []; deleted: []; edit: []; test: [] }>()
const details = ref<ChannelDetails>()
const loading = ref(false)
const deleting = ref(false)
const confirming = ref(false)
const error = ref('')
const deleteError = ref('')
const controller = new AbortController()
const currentChannel = computed(() => details.value ?? props.channel)
const canDelete = computed(() => details.value && !details.value.references.length && !loading.value && !deleting.value && !error.value)
const ruleKeyword = ref('')
const ruleStatus = ref<string>()
const deliveryKeyword = ref('')
const deliveryStatus = ref<string>()
const enabledOptions = [{ value: 'true', label: '已启用' }, { value: 'false', label: '已停用' }]
const deliveryStatuses = computed(() => Array.from(new Set(details.value?.recent_deliveries.map(row => row.status)))
  .map(value => ({ value, label: notificationPhaseLabel(value) })))
const references = useListPage(() => (details.value?.references ?? []).filter(row =>
  (!ruleStatus.value || ruleStatus.value === String(row.enabled))
  && matchesKeyword(ruleKeyword.value, row.id, row.name, row.enabled ? '已启用' : '已停用'),
), () => [ruleKeyword.value, ruleStatus.value])
const deliveries = useListPage(() => (details.value?.recent_deliveries ?? []).filter(row =>
  (!deliveryStatus.value || deliveryStatus.value === row.status)
  && matchesKeyword(deliveryKeyword.value, row.id, row.event_type, row.channel_name, row.source,
    deliveryEventLabel(row), row.status, notificationPhaseLabel(row.status), row.result_code, deliveryResultLabel(row.result_code)),
), () => [deliveryKeyword.value, deliveryStatus.value])

async function load() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    details.value = await channelDetails(props.channel.id, controller.signal)
  } catch (reason) {
    if (!controller.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '无法查询渠道详情'
  } finally {
    loading.value = false
  }
}

async function remove() {
  if (!props.canConfigure || !details.value || !canDelete.value || !confirming.value) return
  deleting.value = true
  deleteError.value = ''
  try {
    const path = '/notification-channels/' + encodeURIComponent(details.value.id)
    await api(path + '?revision=' + details.value.revision, 'DELETE', undefined, controller.signal)
    emit('deleted')
  } catch (reason) {
    if (controller.signal.aborted) return
    if (reason instanceof ApiError && reason.status === 409) {
      confirming.value = false
      details.value = undefined
      await load()
      if (!controller.signal.aborted && details.value) message.warning(reason.message)
    } else {
      deleteError.value = reason instanceof ApiError ? reason.message : '无法删除渠道'
    }
  } finally {
    deleting.value = false
  }
}

function confirmRemoval(open: boolean) {
  if (deleting.value) return
  deleteError.value = ''
  confirming.value = open
}

onMounted(load)
onUnmounted(() => controller.abort())
watch(() => props.canConfigure, allowed => { if (!allowed) confirming.value = false })
</script>

<template>
  <BusinessDrawer :title="currentChannel.name" description="通知渠道" :width="760" :busy="confirming || deleting" @close="emit('close')">
    <template #summary>
      <div class="summary">
        <span>{{ notificationChannelLabel(currentChannel.kind) }}</span>
        <a-tag :color="currentChannel.enabled ? 'green' : 'default'">{{ currentChannel.enabled ? '已启用' : '已停用' }}</a-tag>
        <span v-if="details">引用规则 {{ details.references.length }} 条</span>
      </div>
    </template>
    <a-alert v-if="error" class="load-error" :message="error" type="error" show-icon />
    <a-tabs>
      <template #rightExtra><a-button :loading="loading" :disabled="deleting" @click="load">刷新</a-button></template>
      <a-tab-pane key="references" tab="引用规则">
        <div class="filters">
          <a-input-search v-model:value="ruleKeyword" aria-label="搜索引用规则" placeholder="搜索规则名称、ID" allow-clear />
          <a-select v-model:value="ruleStatus" aria-label="规则状态" placeholder="全部状态" :options="enabledOptions" allow-clear />
        </div>
        <business-table :data="references.visibleRows.value" :loading="loading" :row-config="{ keyField: 'id' }" empty-text="暂无规则引用" :first-row="((references.page.value) - 1) * (references.pageSize.value)">
          <vxe-column field="name" title="规则名称" min-width="150" class-name="wrap-table-cell" />
          <vxe-column title="状态" width="100">
            <template #default="{ row }"><a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag></template>
          </vxe-column>
        </business-table>
        <ListPagination :page="references.page.value" :page-size="references.pageSize.value" :total="references.total.value"
          :disabled="loading" @change="references.setPage" />
        <a-alert v-if="canConfigure && details?.references.length" class="feedback"
          message="请先从所列规则移除此渠道，再执行删除。" type="info" show-icon />
      </a-tab-pane>
      <a-tab-pane key="deliveries" tab="最近投递">
        <div class="filters">
          <a-input-search v-model:value="deliveryKeyword" aria-label="搜索最近投递" placeholder="搜索事件、结果、ID" allow-clear />
          <a-select v-model:value="deliveryStatus" aria-label="投递状态" placeholder="全部状态" :options="deliveryStatuses" allow-clear />
        </div>
        <business-table :data="deliveries.visibleRows.value" :loading="loading" :row-config="{ keyField: 'id' }" empty-text="暂无投递记录" :first-row="((deliveries.page.value) - 1) * (deliveries.pageSize.value)">
          <vxe-column title="事件" min-width="138" class-name="wrap-table-cell">
            <template #default="{ row }">{{ deliveryEventLabel(row as Delivery) }}</template>
          </vxe-column>
          <vxe-column title="状态" width="122">
            <template #default="{ row }">{{ notificationPhaseLabel(row.status) }}</template>
          </vxe-column>
          <vxe-column title="时间" min-width="142">
            <template #default="{ row }">{{ when(row.finished_at ?? row.created_at) }}</template>
          </vxe-column>
        </business-table>
        <ListPagination :page="deliveries.page.value" :page-size="deliveries.pageSize.value" :total="deliveries.total.value"
          :disabled="loading" @change="deliveries.setPage" />
      </a-tab-pane>
    </a-tabs>
    <template #footer>
      <a-button :disabled="deleting" @click="emit('close')">关闭</a-button>
      <template v-if="canConfigure">
        <a-button :disabled="!canSend || !currentChannel.enabled" :loading="testing" @click="emit('test')">测试</a-button>
        <a-button type="primary" :disabled="!canSend" @click="emit('edit')">编辑</a-button>
      </template>
      <a-button v-if="canConfigure && details" danger :disabled="!canDelete" @click="confirmRemoval(true)">删除渠道</a-button>
    </template>
  </BusinessDrawer>
  <a-modal :open="confirming" centered :title="`删除通知渠道「${currentChannel.name}」？`"
    ok-text="删除渠道" cancel-text="取消" :ok-button-props="{ danger: true, disabled: !canConfigure || !canDelete }"
    :confirm-loading="deleting" :mask-closable="false" :keyboard="!deleting" :closable="!deleting"
    :cancel-button-props="{ disabled: deleting }" @ok="remove" @cancel="confirmRemoval(false)">
    <p>渠道删除后停止后续发送，进行中的发送请求可能完成。现有投递记录按原保留策略清理。</p>
    <a-alert v-if="deleteError" type="error" show-icon :message="deleteError" />
  </a-modal>
</template>

<style scoped>
.summary { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; }
.filters {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(140px, 200px);
  gap: 12px;
  margin-block-end: 16px;
}
.load-error { margin-block-end: 16px; }
.feedback { margin-block-start: 16px; }

@media (max-width: 560px) {
  .filters { grid-template-columns: minmax(0, 1fr); }
}
</style>
