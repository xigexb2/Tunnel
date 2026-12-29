<script setup lang="ts">
import ListPagination from '../lists/ListPagination.vue'
import { useListPage } from '../lists/useListPage'
import { computed, reactive, ref, watch } from 'vue'
import { Modal, Switch, message } from 'ant-design-vue'
import { ApiError, type Client } from '../api'
import { paths } from '../console-paths'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import {
  createDdnsTask, listDdnsCredentials, listDdnsTasks, removeDdnsTask,
  manualDdnsRecord, type DdnsAddressFamily, type DdnsCredential,
  type DdnsRecordType, type DdnsTask, type DdnsTaskInput,
} from './ddns-api'
import { providers, providerLabel } from './dns-providers'

const props = defineProps<{ devices: Client[]; canConfigure: boolean }>()
const families: Array<{ value: DdnsAddressFamily; label: string }> = [
  { value: 'ipv4', label: 'IPv4' }, { value: 'ipv6', label: 'IPv6' },
]
const recordKinds: Array<{ value: DdnsRecordType; label: string }> = [
  { value: 'A', label: 'A（IPv4）' }, { value: 'AAAA', label: 'AAAA（IPv6）' },
  { value: 'TXT', label: 'TXT' }, { value: 'CNAME', label: 'CNAME' },
  { value: 'MX', label: 'MX' }, { value: 'SRV', label: 'SRV' },
  { value: 'CAA', label: 'CAA' }, { value: 'NS', label: 'NS' }, { value: 'PTR', label: 'PTR' },
]
const credentials = ref<DdnsCredential[]>([])
const tasks = ref<DdnsTask[]>([])
const loading = ref(false)
const error = ref('')
const taskDrawer = ref(false)
const saving = ref(false)
const taskError = ref('')
const manualDrawer = ref(false)
const manualTask = ref<DdnsTask | null>(null)
const manualValue = ref('')
const manualError = ref('')
const taskForm = reactive<DdnsTaskInput>({
  client_id: '', name: '', remark: '', mode: 'server_managed', provider: 'cloudflare', credential_id: undefined,
  zone: '', record_name: '', record_kind: 'A', record_type: 'ipv4', enabled: true, interval_secs: 300,
  min_change_interval_secs: 60, confirm_samples: 2, probe_urls: [], client_fallback: false, ttl: 120,
})
/** 服务端按顺序尝试的公网探测入口，覆盖纯文本、JSON 和带说明文字的响应。 */
const defaultProbeUrls = [
  'https://api.ipify.org',
  'https://api64.ipify.org',
  'https://ifconfig.me/ip',
  'https://icanhazip.com',
  'https://ipinfo.io/json',
  'https://api.ip.sb/ip',
  'https://ping0.cc/geo',
  'https://ipleak.net/json',
  'https://myip.ipip.net',
]
const probeText = ref(defaultProbeUrls.join('\n'))
const selectedCredential = computed(() => credentials.value.find(item => item.credential_id === taskForm.credential_id))
const credentialOptions = computed(() => credentials.value.filter(item => item.provider === taskForm.provider)
  .map(item => ({ value: item.credential_id, label: `${item.credential_id}（${providerLabel(item.provider)}）` })))
const clientOptions = computed(() => props.devices.filter(item => item.client_type === 'native')
  .map(item => ({ value: item.id, label: item.label })))
const canSubmit = computed(() => props.canConfigure && !saving.value)

function errorText(reason: unknown, fallback: string) {
  return reason instanceof ApiError ? reason.message || fallback : reason instanceof Error ? reason.message : fallback
}
async function load() {
  loading.value = true; error.value = ''
  try {
    const taskRows = await listDdnsTasks()
    tasks.value = taskRows.map(row => ({ ...row.task, state: row.state }))
  } catch (reason) { error.value = errorText(reason, 'DDNS 配置加载失败') } finally { loading.value = false }
}
watch(() => props.devices, () => { if (taskForm.client_id && !props.devices.some(item => item.id === taskForm.client_id)) taskForm.client_id = '' })
watch(() => taskForm.provider, provider => {
  if (selectedCredential.value?.provider !== provider) taskForm.credential_id = undefined
})
watch(() => taskForm.record_kind, recordKind => {
  if (recordKind === 'A') taskForm.record_type = 'ipv4'
  if (recordKind === 'AAAA') taskForm.record_type = 'ipv6'
  if (recordKind !== 'A' && recordKind !== 'AAAA') {
    probeText.value = ''
  } else if (!probeText.value) {
    probeText.value = defaultProbeUrls.join('\n')
  }
})
const loadingCredentials = ref(false)
async function openTask() {
  if (loadingCredentials.value || saving.value) return
  taskError.value = ''
  Object.assign(taskForm, { client_id: clientOptions.value[0]?.value ?? '', name: '', remark: '', mode: 'server_managed', provider: 'cloudflare', credential_id: undefined, zone: '', record_name: '', record_kind: 'A', record_type: 'ipv4', enabled: true, interval_secs: 300, min_change_interval_secs: 60, confirm_samples: 2, probe_urls: [], client_fallback: false, ttl: 120 })
  probeText.value = defaultProbeUrls.join('\n'); taskDrawer.value = true
  credentials.value = []
  await refreshCredentials()
}
async function refreshCredentials() {
  if (loadingCredentials.value || saving.value) return
  taskError.value = ''
  loadingCredentials.value = true
  try {
    credentials.value = await listDdnsCredentials()
    if (taskForm.credential_id && selectedCredential.value?.provider !== taskForm.provider) {
      taskForm.credential_id = undefined
      taskError.value = '原 DNS 凭据已不可用，请重新选择。'
    }
  } catch (reason) {
    taskError.value = errorText(reason, 'DNS 凭据加载失败，请刷新列表重试')
  } finally { loadingCredentials.value = false }
}
async function saveTask() {
  taskError.value = ''
  if (!taskForm.client_id) { taskError.value = '请选择客户端'; return }
  if (!taskForm.name.trim() || !taskForm.zone.trim() || !taskForm.record_name.trim()) { taskError.value = '请填写任务名称、DNS 区域和记录名'; return }
  const isAddressRecord = taskForm.record_kind === 'A' || taskForm.record_kind === 'AAAA'
  const probeUrls = isAddressRecord ? probeText.value.split(/[\s,，]+/u).map(item => item.trim()).filter(Boolean) : []
  if (isAddressRecord && !probeUrls.length) { taskError.value = '至少填写一个 HTTPS 探测地址'; return }
  saving.value = true
  try {
    const input: DdnsTaskInput = {
      ...taskForm,
      mode: 'server_managed',
      client_fallback: false,
      name: taskForm.name.trim(),
      remark: taskForm.remark.trim(),
      zone: taskForm.zone.trim(),
      record_name: taskForm.record_name.trim(),
      probe_urls: probeUrls,
    }
    await createDdnsTask(input); taskDrawer.value = false; message.success('DDNS 任务已创建'); await load()
  } catch (reason) { taskError.value = errorText(reason, 'DDNS 任务保存失败') } finally { saving.value = false }
}
function openManual(row: DdnsTask) {
  manualTask.value = row
  manualValue.value = ''
  manualError.value = ''
  manualDrawer.value = true
}
async function saveManual() {
  const task = manualTask.value
  if (!task) return
  const value = manualValue.value.trim()
  if (!value) { manualError.value = '请输入记录值'; return }
  manualError.value = ''
  saving.value = true
  try {
    const isAddressRecord = task.record_kind === 'A' || task.record_kind === 'AAAA'
    await manualDdnsRecord(task.id, isAddressRecord ? { address: value } : {
      value: { kind: 'text', record_type: task.record_kind, value },
    })
    manualDrawer.value = false
    message.success('DDNS 记录更新任务已提交')
    await load()
  } catch (reason) { manualError.value = errorText(reason, 'DDNS 记录更新失败') } finally { saving.value = false }
}
function removeTask(row: DdnsTask) {
  if (!canSubmit.value) return
  Modal.confirm({ title: `删除 DDNS 任务“${row.name}”？`, content: '删除后服务端将停止调度该任务。', okText: '删除', cancelText: '取消', okType: 'danger', centered: true,
    onOk: async () => { saving.value = true; try { await removeDdnsTask(row.id); message.success('DDNS 任务已删除'); await load() } catch (reason) { error.value = errorText(reason, 'DDNS 任务删除失败') } finally { saving.value = false } } })
}
function clientLabel(id: string) { return props.devices.find(item => item.id === id)?.label ?? id }
function recordLabel(row: DdnsTask) {
  const name = row.record_name.trim().replace(/\.$/u, '')
  const zone = row.zone.trim().replace(/\.$/u, '')
  return name === zone || name.endsWith(`.${zone}`) ? name : `${name}.${zone}`
}
void load()
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => tasks.value)
</script>

<template>
  <section class="ddns-page" aria-label="DDNS 管理">
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <div class="ddns-head">
      <p>服务端定期探测公网地址并更新 DNS 记录。</p>
      <div class="ddns-actions">
        <a-button :loading="loading" :disabled="saving" @click="load">刷新</a-button>
        <a-button v-if="canConfigure" type="primary" :disabled="loading || saving || loadingCredentials" @click="openTask">新建 DDNS 任务</a-button>
      </div>
    </div>
    <business-table :data="visibleRows" :first-row="(page - 1) * pageSize" :loading="loading" empty-text="暂无 DDNS 任务">
      <vxe-column title="任务名称" field="name" min-width="180" class-name="wrap-table-cell" />
      <vxe-column title="备注" field="remark" min-width="180" class-name="wrap-table-cell" />
      <vxe-column title="客户端" min-width="150"><template #default="{ row }">{{ clientLabel(row.client_id) }}</template></vxe-column>
      <vxe-column title="记录" min-width="220"><template #default="{ row }">{{ recordLabel(row) }}（{{ row.record_kind ?? row.record_type.toUpperCase() }}）</template></vxe-column>
      <vxe-column title="服务商" width="140"><template #default="{ row }">{{ providerLabel(row.provider) }}</template></vxe-column>
      <vxe-column title="状态" width="110"><template #default="{ row }"><a-tag :color="row.enabled ? 'green' : undefined">{{ row.enabled ? '已启用' : '已停用' }}</a-tag></template></vxe-column>
      <vxe-column v-if="canConfigure" title="操作" width="160"><template #default="{ row }"><a-button type="link" size="small" :disabled="saving" @click="openManual(row)">手动更新</a-button><a-button danger type="link" size="small" :disabled="saving" @click="removeTask(row)">删除</a-button></template></vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <BusinessDrawer v-if="canConfigure && taskDrawer" title="新建 DDNS 任务" :width="640" :busy="saving" :dirty="false" @close="taskDrawer = false">
      <a-form layout="vertical" :model="taskForm" @finish="saveTask">
        <a-alert v-if="taskError" type="error" show-icon :message="taskError" />
        <div class="ddns-grid">
          <a-form-item label="任务名称" required><a-input v-model:value="taskForm.name" maxlength="120" placeholder="例如 家庭公网 IPv4" /></a-form-item>
          <a-form-item label="客户端" required :extra="clientOptions.length ? undefined : '请先在「客户端列表」新建原生客户端。'">
            <a-select v-model:value="taskForm.client_id" :options="clientOptions" :disabled="!clientOptions.length" show-search option-filter-prop="label" placeholder="选择原生客户端" />
          </a-form-item>
          <a-form-item label="记录类型" required><a-select v-model:value="taskForm.record_kind" :options="recordKinds" /></a-form-item>
          <a-form-item v-if="taskForm.record_kind === 'A' || taskForm.record_kind === 'AAAA'" label="地址类型" required><a-select v-model:value="taskForm.record_type" :options="families" /></a-form-item>
          <a-form-item label="DNS 服务商" required><a-select v-model:value="taskForm.provider" :options="providers" /></a-form-item>
          <a-form-item label="DNS 凭据">
            <a-select v-model:value="taskForm.credential_id" :options="credentialOptions" :loading="loadingCredentials" :disabled="loadingCredentials" show-search option-filter-prop="label" allow-clear placeholder="选择已保存凭据" />
            <template #extra>
              <a :href="paths.dnsCredentials" target="_blank" rel="noopener noreferrer">资源 → DNS 凭据</a>
              <a-button type="link" size="small" html-type="button" :disabled="saving || loadingCredentials" @click="refreshCredentials">刷新列表</a-button>
              <div v-if="taskForm.provider === 'route53'">使用 Route 53 时需填写 Hosted Zone ID。</div>
            </template>
          </a-form-item>
          <a-form-item label="DNS 区域" required><a-input v-model:value="taskForm.zone" placeholder="example.com" /></a-form-item>
          <a-form-item label="记录名" required><a-input v-model:value="taskForm.record_name" placeholder="home.example.com" /></a-form-item>
          <a-form-item class="ddns-remark" label="备注" extra="用于说明这条 DDNS 任务的用途或维护信息。"><a-textarea v-model:value="taskForm.remark" :rows="2" maxlength="500" show-count placeholder="例如 家庭宽带主线路" /></a-form-item>
          <a-form-item label="更新间隔（秒）"><a-input-number v-model:value="taskForm.interval_secs" :min="30" :max="86400" /></a-form-item>
          <a-form-item label="最小变更间隔（秒）"><a-input-number v-model:value="taskForm.min_change_interval_secs" :min="0" :max="604800" /></a-form-item>
          <a-form-item label="确认采样次数"><a-input-number v-model:value="taskForm.confirm_samples" :min="1" :max="10" /></a-form-item>
          <a-form-item label="DNS TTL（秒）"><a-input-number v-model:value="taskForm.ttl" :min="30" :max="86400" /></a-form-item>
        </div>
        <a-form-item v-if="taskForm.record_kind === 'A' || taskForm.record_kind === 'AAAA'" label="HTTPS 公网探测地址" extra="服务端统一探测并更新 DNS。支持纯文本 IP、JSON 的 address 或 ip 字段，以及带说明文字的 IP。多个地址使用换行、空格或逗号分隔，按顺序作为备用地址。"><a-textarea v-model:value="probeText" :rows="9" placeholder="https://api.ipify.org" /></a-form-item>
        <a-form-item label="启用任务" html-for="ddns-task-enabled">
          <Switch id="ddns-task-enabled" v-model:checked="taskForm.enabled" checked-children="开启" un-checked-children="关闭" :disabled="saving" />
        </a-form-item>
        <div class="ddns-footer"><a-button :disabled="saving" @click="taskDrawer = false">取消</a-button><a-button type="primary" html-type="submit" :disabled="!clientOptions.length || loadingCredentials" :loading="saving">保存</a-button></div>
      </a-form>
    </BusinessDrawer>
    <BusinessDrawer v-if="canConfigure && manualDrawer" :title="`手动更新 ${manualTask?.record_kind ?? ''} 记录`" :width="560" :busy="saving" :dirty="false" @close="manualDrawer = false">
      <a-form layout="vertical" :model="{ manualValue }" @finish="saveManual">
        <a-alert v-if="manualError" type="error" show-icon :message="manualError" />
        <a-form-item label="记录值" required extra="服务端会先读取远端记录，值一致时不会调用更新接口。"><a-textarea v-model:value="manualValue" :rows="5" :placeholder="manualTask?.record_kind === 'TXT' ? '文本内容' : '记录值'" /></a-form-item>
        <div class="ddns-footer"><a-button :disabled="saving" @click="manualDrawer = false">取消</a-button><a-button type="primary" html-type="submit" :loading="saving">提交更新</a-button></div>
      </a-form>
    </BusinessDrawer>
  </section>
</template>

<style scoped src="./ddns.css"></style>
<style scoped>
.ddns-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.ddns-grid :deep(.ant-form-item), .ddns-page :deep(.ant-form-item) { margin: 0; }
.ddns-remark { grid-column: 1 / -1; }
@media (max-width: 680px) { .ddns-grid { grid-template-columns: minmax(0, 1fr); } }
</style>
