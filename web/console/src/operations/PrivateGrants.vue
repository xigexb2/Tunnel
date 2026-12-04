<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { Modal, message } from 'ant-design-vue'
import { api, type Client, type Mapping } from '../api'
import { useCompactContent } from '../layout/useCompactContent'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'

type GrantStatus = 'active' | 'scheduled' | 'expired' | 'revoked'
type Grant = { device: string; starts_at: number; expires_at: number; status: GrantStatus }

const props = defineProps<{ canConfigure: boolean; devices: Client[]; mapping: Mapping }>()
const compact = useCompactContent()
const request = new AbortController()
const rows = ref<Grant[]>([])
const dialog = ref(false)
const busy = ref(false)
const error = ref('')
const draft = reactive({ device: '', start: '', expiry: '' })
const statusLabel: Record<GrantStatus, string> = {
  active: '生效中', scheduled: '待生效', expired: '已到期', revoked: '已撤销',
}
const nameById = computed(() => new Map(props.devices.map(device => [device.id, device.label])))
const deviceOptions = computed(() => props.devices
  .filter(device => device.id !== props.mapping.provider)
  .map(device => ({ value: device.id, label: device.label })))
const dateFormat = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'short', timeStyle: 'medium' })
const keyword = ref('')
const status = ref<GrantStatus>()
const statuses = Object.entries(statusLabel).map(([value, label]) => ({ value, label }))
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => rows.value.filter(row =>
  (!status.value || row.status === status.value)
  && matchesKeyword(keyword.value, nameById.value.get(row.device) ?? row.device, statusLabel[row.status],
    dateFormat.format(row.starts_at * 1000), dateFormat.format(row.expires_at * 1000))),
  () => [keyword.value, status.value])

async function perform(action: () => Promise<void>) {
  if (busy.value || request.signal.aborted) return
  busy.value = true
  error.value = ''
  try {
    await action()
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '临时访问授权操作失败'
  } finally {
    busy.value = false
  }
}

async function load() {
  const query = new URLSearchParams({ path: props.mapping.path })
  rows.value = await api<Grant[]>(`/private-access/grants?${query}`, 'GET', undefined, request.signal)
}

onMounted(() => perform(load))
onBeforeUnmount(() => request.abort())

function open() {
  if (!props.canConfigure || busy.value) return
  Object.assign(draft, { device: '', start: '', expiry: '' })
  error.value = ''
  dialog.value = true
}

function save() {
  if (!props.canConfigure) return
  return perform(async () => {
    const now = Math.floor(Date.now() / 1000)
    const start = draft.start ? Math.floor(new Date(draft.start).getTime() / 1000) : now
    const expiry = Math.floor(new Date(draft.expiry).getTime() / 1000)
    if (!draft.device) throw new Error('请选择访问设备')
    if (!draft.expiry) throw new Error('请选择到期时间')
    if (!Number.isFinite(start)) throw new Error('请重新选择有效的生效时间')
    if (start < now - 60 || start > now + 30 * 86400) {
      throw new Error('生效时间须在当前时间前 1 分钟至未来 30 天内。')
    }
    if (!Number.isFinite(expiry) || expiry <= Math.max(start, now)) {
      throw new Error('请选择晚于生效时间的未来到期时间')
    }
    if (expiry - start > 7 * 86400) throw new Error('授权有效期最长 7 天，请提早到期时间。')
    await api('/private-access/grants', 'PUT', {
      target: { path: props.mapping.path, device: draft.device }, starts_at: start, expires_at: expiry,
    }, request.signal)
    dialog.value = false
    await load()
    message.success('临时访问授权已保存')
  })
}

function revoke(grant: Grant) {
  const path = props.mapping.path
  if (!props.canConfigure || busy.value) return
  Modal.confirm({
    centered: true, autoFocusButton: 'cancel', maskClosable: false,
    title: `撤销「${nameById.value.get(grant.device) ?? grant.device}」的临时授权？`,
    content: `该设备访问 ${path} 的存量连接将结束。`,
    okText: '撤销授权', okType: 'danger',
    onOk: () => perform(async () => {
      await api('/private-access/grants/revoke', 'POST', { path, device: grant.device }, request.signal)
      await load()
      message.success('临时访问授权已撤销')
    }),
  })
}
</script>

<template>
  <section class="private-grants" aria-label="临时私有访问">
    <h3>临时私有访问</h3>
    <div class="grant-tools">
      <a-input-search v-model:value="keyword" aria-label="搜索临时授权" placeholder="搜索设备或时间" allow-clear />
      <a-select v-model:value="status" aria-label="按状态筛选临时授权" placeholder="全部状态" :options="statuses" allow-clear />
      <a-button :loading="busy" @click="perform(load)">刷新</a-button>
      <a-button v-if="canConfigure" :disabled="!deviceOptions.length || busy" @click="open">设置临时授权</a-button>
    </div>
    <a-alert v-if="error && !dialog" type="error" :message="error" show-icon />
    <business-table :data="visibleRows" :loading="busy" stripe custom-selection empty-text="该映射暂无临时授权" :first-row="(page - 1) * pageSize">
      <vxe-column title="访问设备" :min-width="compact ? 126 : 160" class-name="wrap-table-cell">
        <template #default="{ row }">
          <div class="grant-device-name">{{ nameById.get(row.device) ?? row.device }}</div>
          <div v-if="compact" class="grant-device-status">
            <div>{{ statusLabel[row.status as GrantStatus] }}</div>
            <div>生效 {{ dateFormat.format(row.starts_at * 1000) }}</div>
            <div>到期 {{ dateFormat.format(row.expires_at * 1000) }}</div>
          </div>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" title="生效时间" min-width="165">
        <template #default="{ row }">{{ dateFormat.format(row.starts_at * 1000) }}</template>
      </vxe-column>
      <vxe-column v-if="!compact" title="到期时间" min-width="165">
        <template #default="{ row }">{{ dateFormat.format(row.expires_at * 1000) }}</template>
      </vxe-column>
      <vxe-column v-if="!compact" title="状态" width="100">
        <template #default="{ row }">{{ statusLabel[row.status as GrantStatus] }}</template>
      </vxe-column>
      <vxe-column v-if="canConfigure" title="操作" width="90">
        <template #default="{ row }">
          <a-button v-if="row.status === 'active' || row.status === 'scheduled'" type="link" danger :disabled="busy" @click="revoke(row)">撤销</a-button>
        </template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <a-modal v-if="canConfigure" v-model:open="dialog" centered title="设置临时授权" :confirm-loading="busy"
      :keyboard="!busy" :closable="!busy" :mask-closable="false" :cancel-button-props="{ disabled: busy }" @ok="save">
      <a-alert v-if="error" type="error" :message="error" show-icon />
      <a-form layout="vertical" :model="draft" @finish="save">
        <a-form-item label="访问设备" name="device" html-for="temporary-visitor-device" required>
          <a-select id="temporary-visitor-device" v-model:value="draft.device" :options="deviceOptions" show-search option-filter-prop="label" placeholder="选择访问设备" />
        </a-form-item>
        <a-form-item label="生效时间" name="start" html-for="temporary-visitor-start" extra="使用浏览器时区。留空则立即生效。">
          <a-input id="temporary-visitor-start" v-model:value="draft.start" type="datetime-local" />
        </a-form-item>
        <a-form-item label="到期时间" name="expiry" html-for="temporary-visitor-expiry" required>
          <a-input id="temporary-visitor-expiry" v-model:value="draft.expiry" type="datetime-local" />
        </a-form-item>
        <p>保存将按新时间窗口授权当前映射和设备，并结束该设备的存量连接。到期或撤销后需要重新签发。</p>
      </a-form>
    </a-modal>
  </section>
</template>

<style scoped>
.private-grants { display: grid; gap: 0.625rem; margin-block-start: 1rem; }
.private-grants h3 { margin: 0; }
.grant-tools { display: flex; align-items: center; flex-wrap: wrap; gap: 0.625rem; }
.grant-tools :deep(.ant-input-search) { width: min(100%, 20rem); }
.grant-device-name { overflow-wrap: anywhere; }
.grant-device-status { color: var(--console-muted); font-size: 12px; line-height: 1.45; }
</style>
