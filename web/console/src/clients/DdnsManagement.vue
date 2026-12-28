<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { Modal, Switch, TabPane, Tabs, message } from 'ant-design-vue'
import { ApiError, type Client } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import {
  createDdnsTask, listDdnsCredentials, listDdnsTasks, removeDdnsCredential, removeDdnsTask, saveDdnsCredential,
  manualDdnsRecord, type DdnsAddressFamily, type DdnsCredential, type DdnsProvider,
  type DdnsRecordType, type DdnsTask, type DdnsTaskInput,
} from './ddns-api'
import { ddnsCredentialFields, ddnsCredentialHelp } from './ddns-credential-fields'

const props = defineProps<{ devices: Client[]; canConfigure: boolean }>()
const providers: Array<{ value: DdnsProvider; label: string }> = [
  { value: 'cloudflare', label: 'Cloudflare' }, { value: 'ali_dns', label: '阿里云 DNS' },
  { value: 'dnspod', label: '腾讯云 DNSPod' }, { value: 'route53', label: 'Amazon Route 53' },
  { value: 'digitalocean', label: 'DigitalOcean' }, { value: 'linode', label: 'Linode' },
  { value: 'vultr', label: 'Vultr' }, { value: 'godaddyv3', label: 'GoDaddy v3' },
  { value: 'huaweicloud', label: '华为云 DNS' }, { value: 'baiducloud', label: '百度智能云 DNS' },
  { value: 'porkbun', label: 'Porkbun' }, { value: 'vercel', label: 'Vercel' },
  { value: 'netlify', label: 'Netlify' }, { value: 'gandiv5', label: 'Gandi LiveDNS' },
  { value: 'custom_webhook', label: '自定义 Webhook' },
]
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
const active = ref<'tasks' | 'credentials'>('tasks')
const taskDrawer = ref(false)
const credentialDrawer = ref(false)
const saving = ref(false)
const taskError = ref('')
const credentialError = ref('')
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
const credentialId = ref('')
const credentialProvider = ref<DdnsProvider>('cloudflare')
const credentialValues = reactive<Record<string, string>>({})
const credentialFields = computed(() => ddnsCredentialFields[credentialProvider.value])
const credentialHelp = computed(() => ddnsCredentialHelp[credentialProvider.value])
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
    const [credentialRows, taskRows] = await Promise.all([listDdnsCredentials(), listDdnsTasks()])
    credentials.value = credentialRows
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
watch(credentialProvider, clearCredentialValues)

function clearCredentialValues() {
  for (const key of Object.keys(credentialValues)) delete credentialValues[key]
  for (const field of credentialFields.value) credentialValues[field.key] = ''
}

function openTask() {
  taskError.value = ''
  Object.assign(taskForm, { client_id: clientOptions.value[0]?.value ?? '', name: '', remark: '', mode: 'server_managed', provider: 'cloudflare', credential_id: undefined, zone: '', record_name: '', record_kind: 'A', record_type: 'ipv4', enabled: true, interval_secs: 300, min_change_interval_secs: 60, confirm_samples: 2, probe_urls: [], client_fallback: false, ttl: 120 })
  probeText.value = defaultProbeUrls.join('\n'); taskDrawer.value = true
}
function openCredential() {
  credentialError.value = ''; credentialId.value = ''; credentialProvider.value = 'cloudflare'; clearCredentialValues(); credentialDrawer.value = true
}
async function saveCredentialForm() {
  credentialError.value = ''
  if (!credentialId.value.trim()) { credentialError.value = '请输入凭据编号'; return }
  const missing = credentialFields.value.filter(field => field.required && !credentialValues[field.key]?.trim())
  if (missing.length) { credentialError.value = `请填写${missing.map(field => field.label).join('、')}`; return }
  const credentialsValue = Object.fromEntries(credentialFields.value
    .map(field => [field.key, credentialValues[field.key]?.trim() ?? ''])
    .filter(([, value]) => Boolean(value)))
  saving.value = true
  try { await saveDdnsCredential({ credential_id: credentialId.value.trim(), provider: credentialProvider.value, credentials: credentialsValue }); credentialDrawer.value = false; message.success('DDNS 凭据已保存'); await load() }
  catch (reason) { credentialError.value = errorText(reason, 'DDNS 凭据保存失败') } finally { saving.value = false }
}
function removeCredential(row: DdnsCredential) {
  if (!canSubmit.value) return
  Modal.confirm({ title: `删除凭据 ${row.credential_id}？`, content: '关联任务不会自动改用其他凭据，请确认已完成替换。', okText: '删除', cancelText: '取消', okType: 'danger', centered: true,
    onOk: async () => { saving.value = true; try { await removeDdnsCredential(row.credential_id); message.success('DDNS 凭据已删除'); await load() } catch (reason) { error.value = errorText(reason, 'DDNS 凭据删除失败') } finally { saving.value = false } } })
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
function providerLabel(provider: DdnsProvider) { return providers.find(item => item.value === provider)?.label ?? '未知服务商' }
function clientLabel(id: string) { return props.devices.find(item => item.id === id)?.label ?? id }
function recordLabel(row: DdnsTask) {
  const name = row.record_name.trim().replace(/\.$/u, '')
  const zone = row.zone.trim().replace(/\.$/u, '')
  return name === zone || name.endsWith(`.${zone}`) ? name : `${name}.${zone}`
}
void load()
</script>

<template>
  <section class="ddns-page" aria-label="DDNS 管理">
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <div class="ddns-head">
      <div><h2>动态 DNS</h2><p>为客户端配置公网地址探测和 DNS 记录自动更新。凭据与任务分开管理。</p></div>
      <div class="ddns-actions"><a-button :loading="loading" @click="load">刷新</a-button><a-button v-if="canConfigure" @click="openCredential">管理 DNS 凭据</a-button><a-button v-if="canConfigure" type="primary" @click="openTask">新建 DDNS 任务</a-button></div>
    </div>
    <Tabs v-model:active-key="active">
      <TabPane key="tasks" tab="DDNS 任务">
        <business-table :data="tasks" :loading="loading" empty-text="暂无 DDNS 任务">
          <vxe-column title="任务名称" field="name" min-width="180" class-name="wrap-table-cell" />
          <vxe-column title="备注" field="remark" min-width="180" class-name="wrap-table-cell" />
          <vxe-column title="客户端" min-width="150"><template #default="{ row }">{{ clientLabel(row.client_id) }}</template></vxe-column>
          <vxe-column title="记录" min-width="220"><template #default="{ row }">{{ recordLabel(row) }}（{{ row.record_kind ?? row.record_type.toUpperCase() }}）</template></vxe-column>
          <vxe-column title="服务商" width="140"><template #default="{ row }">{{ providerLabel(row.provider) }}</template></vxe-column>
          <vxe-column title="状态" width="110"><template #default="{ row }"><a-tag :color="row.enabled ? 'green' : undefined">{{ row.enabled ? '已启用' : '已停用' }}</a-tag></template></vxe-column>
          <vxe-column v-if="canConfigure" title="操作" width="160"><template #default="{ row }"><a-button type="link" size="small" :disabled="saving" @click="openManual(row)">手动更新</a-button><a-button danger type="link" size="small" :disabled="saving" @click="removeTask(row)">删除</a-button></template></vxe-column>
        </business-table>
      </TabPane>
      <TabPane key="credentials" tab="DNS 凭据">
        <business-table :data="credentials" :loading="loading" empty-text="暂无 DNS 凭据">
          <vxe-column title="凭据编号" field="credential_id" min-width="180" />
          <vxe-column title="服务商" width="160"><template #default="{ row }">{{ providerLabel(row.provider) }}</template></vxe-column>
          <vxe-column title="状态" width="110"><template #default><a-tag color="green">已加密保存</a-tag></template></vxe-column>
          <vxe-column v-if="canConfigure" title="操作" width="90"><template #default="{ row }"><a-button danger type="link" size="small" :disabled="saving" @click="removeCredential(row)">删除</a-button></template></vxe-column>
        </business-table>
      </TabPane>
    </Tabs>
    <BusinessDrawer v-if="canConfigure && taskDrawer" title="新建 DDNS 任务" :width="640" :busy="saving" :dirty="false" @close="taskDrawer = false">
      <a-form layout="vertical" @submit.prevent="saveTask">
        <a-alert v-if="taskError" type="error" show-icon :message="taskError" />
        <div class="ddns-grid">
          <a-form-item label="任务名称" required><a-input v-model:value="taskForm.name" maxlength="120" placeholder="例如 家庭公网 IPv4" /></a-form-item>
          <a-form-item label="客户端" required :extra="clientOptions.length ? undefined : '请先在「客户端列表」新建原生客户端。'">
            <a-select v-model:value="taskForm.client_id" :options="clientOptions" :disabled="!clientOptions.length" show-search option-filter-prop="label" placeholder="选择原生客户端" />
          </a-form-item>
          <a-form-item label="记录类型" required><a-select v-model:value="taskForm.record_kind" :options="recordKinds" /></a-form-item>
          <a-form-item v-if="taskForm.record_kind === 'A' || taskForm.record_kind === 'AAAA'" label="地址类型" required><a-select v-model:value="taskForm.record_type" :options="families" /></a-form-item>
          <a-form-item label="DNS 服务商" required><a-select v-model:value="taskForm.provider" :options="providers" /></a-form-item>
          <a-form-item label="DNS 凭据"><a-select v-model:value="taskForm.credential_id" :options="credentialOptions" allow-clear placeholder="选择已保存凭据" /><template #extra>先在“DNS 凭据”页保存服务商凭据。</template></a-form-item>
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
        <div class="ddns-footer"><a-button :disabled="saving" @click="taskDrawer = false">取消</a-button><a-button type="primary" html-type="submit" :disabled="!clientOptions.length" :loading="saving">保存任务</a-button></div>
      </a-form>
    </BusinessDrawer>
    <BusinessDrawer v-if="canConfigure && manualDrawer" :title="`手动更新 ${manualTask?.record_kind ?? ''} 记录`" :width="560" :busy="saving" :dirty="false" @close="manualDrawer = false">
      <a-form layout="vertical" @submit.prevent="saveManual">
        <a-alert v-if="manualError" type="error" show-icon :message="manualError" />
        <a-form-item label="记录值" required extra="服务端会先读取远端记录，值一致时不会调用更新接口。"><a-textarea v-model:value="manualValue" :rows="5" :placeholder="manualTask?.record_kind === 'TXT' ? '文本内容' : '记录值'" /></a-form-item>
        <div class="ddns-footer"><a-button :disabled="saving" @click="manualDrawer = false">取消</a-button><a-button type="primary" html-type="submit" :loading="saving">提交更新</a-button></div>
      </a-form>
    </BusinessDrawer>
    <BusinessDrawer v-if="canConfigure && credentialDrawer" title="保存 DNS 凭据" :width="560" :busy="saving" :dirty="false" @close="credentialDrawer = false">
      <a-form layout="vertical" @submit.prevent="saveCredentialForm">
        <a-alert v-if="credentialError" type="error" show-icon :message="credentialError" />
        <a-form-item label="凭据编号" required extra="给这组凭据起一个便于选择的名称，例如 cloudflare-home。"><a-input v-model:value="credentialId" maxlength="96" placeholder="例如 cloudflare-home" /></a-form-item>
        <a-form-item label="DNS 服务商" required><a-select v-model:value="credentialProvider" :options="providers" /></a-form-item>
        <fieldset class="credential-fields">
          <legend>服务商凭据</legend>
          <p class="credential-help">{{ credentialHelp }} 表单会自动转换为服务端要求的凭据字段，您不需要手写 JSON。凭据会在服务端加密保存，不会在列表中显示。</p>
          <a-form-item v-for="field in credentialFields" :key="field.key" :label="field.label" :required="field.required">
            <a-input-password v-if="field.secret" v-model:value="credentialValues[field.key]" :maxlength="512" autocomplete="new-password" :placeholder="field.placeholder" :visibility-toggle="true" />
            <a-input v-else v-model:value="credentialValues[field.key]" :maxlength="512" autocomplete="off" :placeholder="field.placeholder" />
            <template #extra><span v-if="field.help">{{ field.help }}</span></template>
          </a-form-item>
        </fieldset>
        <div class="ddns-footer"><a-button :disabled="saving" @click="credentialDrawer = false">取消</a-button><a-button type="primary" html-type="submit" :loading="saving">保存凭据</a-button></div>
      </a-form>
    </BusinessDrawer>
  </section>
</template>

<style scoped>
.ddns-page { display: grid; gap: 16px; }
.ddns-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; }
.ddns-head h2 { margin: 0; font-size: 20px; }
.ddns-head p { margin: 6px 0 0; color: var(--console-muted); }
.ddns-actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; }
.ddns-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.ddns-grid :deep(.ant-form-item), .ddns-page :deep(.ant-form-item) { margin: 0; }
.ddns-remark { grid-column: 1 / -1; }
.credential-fields { min-inline-size: 0; margin: 0; padding: 4px 14px 14px; border: 1px solid var(--console-border); border-radius: 10px; background: var(--console-surface-muted); }
.credential-fields legend { inline-size: auto; padding-inline: 5px; color: var(--console-text); font-weight: 600; }
.credential-help { margin: 0 0 14px; color: var(--console-muted); line-height: 1.6; }
.ddns-footer { display: flex; justify-content: flex-end; gap: 10px; margin-top: 18px; padding-top: 16px; border-top: 1px solid var(--console-border); }
@media (max-width: 680px) { .ddns-head { flex-direction: column; } .ddns-actions { justify-content: flex-start; } .ddns-grid { grid-template-columns: minmax(0, 1fr); } }
</style>
