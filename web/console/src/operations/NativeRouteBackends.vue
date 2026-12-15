<script setup lang="ts">
import { SERVER_PROVIDER, SERVER_PROVIDER_LABEL } from './server-provider'
import { computed, onMounted, onUnmounted, ref, shallowRef, useId } from 'vue'
import { message } from 'ant-design-vue'
import { api, type Client, type Mapping } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import { formatCount } from '../display/quantities'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import type { PublicHealth, PublicHealthCheck } from '../ingress/public-api'
import { healthDraftKey } from '../ingress/route/route-form'
import TargetSocketField from '../target-presets/TargetSocketField.vue'

type Backend = { provider: string; target: string }
type Member = Backend & { online: boolean; health: PublicHealth | null }
type Backends = {
  backends: Backend[]
  members: Member[]
  health_check: PublicHealthCheck | null
  configuration_state?: 'platform_applied' | 'failed'
}
type BackendDraft = Backend & { key: number }

const props = defineProps<{ mapping: Mapping; devices: Client[]; canConfigure: boolean }>()
const maxExtras = 7
const endpoint = '/native-route-backends' + props.mapping.path.split('/').map(encodeURIComponent).join('/')
const formId = 'native-backend-form-' + useId()
const lifetime = new AbortController()
const { signal } = lifetime
const selection = shallowRef<Backends>()
const draft = ref<BackendDraft[]>([])
const loading = ref(false)
const saving = ref(false)
const editing = ref(false)
const loadError = ref('')
const formError = ref('')
const health = ref(healthForm())
let nextKey = 0
const statusLabels: Record<PublicHealth['status'], string> = {
  disabled: '探测关闭', paused: '探测暂停', waiting_for_listener: '等待监听',
  pending: '等待首次探测', healthy: '探测正常', degraded: '探测异常', unhealthy: '暂停接入',
}
const statusColors: Partial<Record<PublicHealth['status'], string>> =
  { healthy: 'success', degraded: 'warning', unhealthy: 'error' }

const serverDirect = computed(() => props.mapping.provider === SERVER_PROVIDER)
const deviceLabels = computed(() => new Map(props.devices.map(device => [device.id, device.label] as const))
  .set(SERVER_PROVIDER, SERVER_PROVIDER_LABEL))
const keyword = ref('')
const online = ref<string>()
const onlineOptions = [{ value: 'online', label: '在线' }, { value: 'offline', label: '离线' }]
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => (selection.value?.members ?? [])
  .map((member, index) => ({ ...member, key: JSON.stringify([member.provider, member.target]), primary: index === 0 }))
  .filter(row => (!online.value || row.online === (online.value === 'online')) && matchesKeyword(keyword.value,
    row.provider, deviceLabels.value.get(row.provider), row.target, row.online ? '在线' : '离线', row.primary ? '主目标' : '后端',
    row.health?.status, row.health ? statusLabels[row.health.status] : undefined)), () => [keyword.value, online.value])
const providerOptions = computed(() => props.devices.map(device => ({
  value: device.id, label: `${device.label}（${device.online ? '在线' : '离线'}）`,
})))
const changed = computed(() => {
  if (!selection.value) return false
  const saved = selection.value.backends
  return saved.length !== draft.value.length || draft.value.some((backend, i) =>
    backend.provider !== saved[i]?.provider || backend.target.trim() !== saved[i]?.target)
    || (props.mapping.kind === 'tcp' && JSON.stringify(healthKey(health.value))
      !== JSON.stringify(healthKey(healthForm(selection.value.health_check))))
})

function healthForm(check?: PublicHealthCheck | null) {
  return {
    kind: (check?.kind ?? 'off') as 'off' | PublicHealthCheck['kind'],
    interval: (check?.interval_seconds ?? 10) as number | null,
    timeout: (check?.timeout_seconds ?? 3) as number | null,
    threshold: (check?.failure_threshold ?? 3) as number | null,
    path: check?.path ?? '/',
    headers: Object.entries(check?.headers ?? {}).map(([name, value]) => `${name}: ${value}`).join('\n'),
  }
}

function healthKey({ kind, interval, timeout, threshold, path, headers }: ReturnType<typeof healthForm>) {
  return healthDraftKey({ healthKind: kind, healthInterval: interval, healthTimeout: timeout,
    healthThreshold: threshold, healthPath: path, healthHeaders: headers })
}

function validatedHealth(): PublicHealthCheck | null {
  const { kind, interval, timeout, threshold, path, headers } = health.value
  if (props.mapping.kind !== 'tcp' || kind === 'off') return null
  const every = healthNumber(interval, '检查间隔', 3600)
  const budget = healthNumber(timeout, '检查超时', 30)
  const failures = healthNumber(threshold, '连续失败阈值', 20)
  if (budget > every) throw new Error('检查超时不能超过检查间隔。')
  const requestPath = path.trim() || '/'
  const values: Record<string, string> = Object.create(null)
  if (kind === 'http') {
    if (!requestPath.startsWith('/') || requestPath.startsWith('//') || requestPath.length > 512 || /[^\x21-\x7e]|[#\\]/.test(requestPath)) {
      throw new Error('健康检查路径须以 / 开头，最多 512 字节，不能包含空白、反斜线或片段。')
    }
    for (const line of headers.split('\n')) {
      if (!line.trim()) continue
      const separator = line.indexOf(':')
      const name = line.slice(0, separator).trim().toLowerCase()
      if (separator < 1 || !name || Object.hasOwn(values, name)) {
        throw new Error('健康检查请求头需要使用“名称: 值”，每个名称只写一次。')
      }
      values[name] = line.slice(separator + 1).trim()
    }
  }
  return {
    kind, interval_seconds: every, timeout_seconds: budget, failure_threshold: failures,
    ...(kind === 'http' ? { path: requestPath, headers: values } : {}),
  }
}

function healthNumber(input: number | null, field: string, max: number) {
  if (input === null) throw new Error(`请填写${field}。`)
  if (!Number.isInteger(input) || input < 1 || input > max) throw new Error(`${field}须为 1 至 ${max} 的整数。`)
  return input
}

async function load() {
  if (loading.value || editing.value) return
  loading.value = true
  loadError.value = ''
  try {
    const result = await api<Backends>(endpoint, 'GET', undefined, signal)
    signal.throwIfAborted()
    selection.value = result
  } catch (reason) {
    if (!signal.aborted) loadError.value = reason instanceof Error ? reason.message : '读取负载组失败。'
  } finally {
    loading.value = false
  }
}

function open() {
  if (!props.canConfigure || !selection.value || loading.value) return
  draft.value = selection.value.backends.map(backend => ({ ...backend, key: ++nextKey }))
  health.value = healthForm(selection.value.health_check)
  formError.value = ''
  editing.value = true
}

function add() {
  if (draft.value.length < maxExtras) draft.value.push({ key: ++nextKey, provider: serverDirect.value ? SERVER_PROVIDER : '', target: '' })
}

function validatedBackends(): Backend[] {
  const primary = selection.value?.members[0] ?? props.mapping
  const identity = (provider: string, target: string) => JSON.stringify([provider, target])
  const seen = new Set([identity(primary.provider, primary.target)])
  return draft.value.map(({ provider, target }, index) => {
    const address = target.trim()
    if (!provider) throw new Error(`请选择后端 ${index + 2} 的提供端。`)
    if (!address) throw new Error(`请填写后端 ${index + 2} 的有效目标地址和端口。`)
    const key = identity(provider, address)
    if (seen.has(key)) throw new Error(`后端 ${index + 2} 的提供端和目标地址与现有后端重复。`)
    seen.add(key)
    return { provider, target: address }
  })
}

async function save() {
  if (!editing.value || !changed.value || saving.value || !props.canConfigure) return
  saving.value = true
  formError.value = ''
  try {
    const result = await api<Backends>(endpoint, 'PUT', {
      backends: validatedBackends(),
      health_check: validatedHealth(),
    }, signal)
    signal.throwIfAborted()
    selection.value = result
    editing.value = false
    if (result.configuration_state === 'failed') {
      message.warning('负载组已保存，网关尚未应用配置。')
    } else {
      message.success('负载组配置已保存')
    }
  } catch (reason) {
    if (!signal.aborted) formError.value = reason instanceof Error ? reason.message : '保存负载组失败。'
  } finally {
    saving.value = false
  }
}

onMounted(load)
onUnmounted(() => lifetime.abort())
</script>

<template>
  <span v-if="!selection && loading" role="status">正在读取负载组</span>
  <a-space v-if="loadError" wrap>
    <span role="alert">{{ loadError }}</span>
    <a-button size="small" type="link" @click="load">重试</a-button>
  </a-space>
  <template v-if="selection">
    <div class="tools">
      <a-input-search v-model:value="keyword" placeholder="搜索提供端、目标或探测状态" aria-label="搜索负载组后端" allow-clear />
      <a-select v-model:value="online" :options="onlineOptions" placeholder="全部在线状态" aria-label="筛选后端在线状态" allow-clear />
      <a-button size="small" :loading="loading" @click="load">刷新</a-button>
      <a-button v-if="canConfigure" size="small" :disabled="loading" @click="open">
        {{ mapping.kind === 'tcp' ? '配置负载组与探测' : '配置负载组' }}
      </a-button>
    </div>
    <business-table :data="visibleRows" :row-config="{ keyField: 'key' }" stripe empty-text="暂无匹配的负载组后端" :first-row="((page) - 1) * (pageSize)">
      <vxe-column title="提供端" min-width="138" class-name="wrap-table-cell">
        <template #default="{ row }">{{ deviceLabels.get(row.provider) ?? row.provider }}</template>
      </vxe-column>
      <vxe-column field="target" title="目标地址" min-width="166" class-name="wrap-table-cell" />
      <vxe-column title="类型" width="90">
        <template #default="{ row }">{{ row.primary ? '主目标' : '后端' }}</template>
      </vxe-column>
      <vxe-column title="在线状态" width="100">
        <template #default="{ row }"><a-tag :color="row.online ? 'green' : 'default'">{{ row.online ? '在线' : '离线' }}</a-tag></template>
      </vxe-column>
      <vxe-column title="探测状态" min-width="250" class-name="wrap-table-cell">
        <template #default="{ row }">
          <a-tag v-if="row.health" :color="Object.hasOwn(statusColors, row.health.status) ? statusColors[row.health.status as PublicHealth['status']] : undefined">
            {{ Object.hasOwn(statusLabels, row.health.status) ? statusLabels[row.health.status as PublicHealth['status']] : '未知健康状态' }}
          </a-tag>
          <span v-else>—</span>
          <span v-if="row.health?.http_status"> HTTP {{ row.health.http_status }}</span>
          <span v-if="row.health?.consecutive_failures"> 连续失败 {{ formatCount(row.health.consecutive_failures) }} 次</span>
        </template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
  </template>

  <BusinessDrawer :open="editing" modal :title="`${mapping.label} · ${mapping.kind.toUpperCase()} 负载组`" :width="640"
    :busy="saving" :dirty="changed" @close="editing = false">
    <a-alert v-if="formError" :message="formError" show-icon type="error" />
    <p>{{ mapping.kind === 'udp' ? '新的 UDP 来源在可用后端之间分配。' : '新连接在可用后端之间分配。' }}主目标在映射表单中编辑，最多添加 {{ maxExtras }} 个后端。</p>
    <a-alert v-if="mapping.enabled" message="更改负载成员会断开此映射的现有连接。" show-icon type="warning" />
    <a-form layout="vertical" :model="draft" @finish="save">
      <section v-for="(backend, index) in draft" :key="backend.key" class="backend-card"
        :aria-labelledby="`${formId}-backend-${backend.key}`">
        <div class="backend-toolbar">
          <strong :id="`${formId}-backend-${backend.key}`">后端 {{ index + 2 }}</strong>
          <a-button type="link" danger :disabled="saving" :aria-label="`移除后端 ${index + 2}`"
            @click="draft.splice(index, 1)">移除</a-button>
        </div>
        <a-tag v-if="serverDirect" color="blue">{{ SERVER_PROVIDER_LABEL }}</a-tag>
        <a-form-item v-else label="提供端" :html-for="`${formId}-provider-${backend.key}`" required>
          <a-select :id="`${formId}-provider-${backend.key}`" v-model:value="backend.provider" :options="providerOptions"
            :disabled="saving" show-search option-filter-prop="label" />
        </a-form-item>
        <TargetSocketField :id-prefix="formId + '-target-' + backend.key" v-model="backend.target" :disabled="saving" />
      </section>
      <a-button :disabled="saving || draft.length >= maxExtras" @click="add">添加后端</a-button>
      <section v-if="mapping.kind === 'tcp'" class="health-editor">
        <a-form-item label="健康检查" :html-for="`${formId}-check`">
          <a-select :id="`${formId}-check`" v-model:value="health.kind" :disabled="saving" :options="[
            { value: 'off', label: '关闭' }, { value: 'tcp', label: 'TCP 建连' }, { value: 'http', label: 'HTTP 响应' },
          ]" />
        </a-form-item>
        <template v-if="health.kind !== 'off'">
          <div class="backend-inputs">
            <a-form-item label="间隔（秒）" :html-for="`${formId}-interval`" required>
              <a-input-number :id="`${formId}-interval`" v-model:value="health.interval" :min="1" :max="3600" :disabled="saving" />
            </a-form-item>
            <a-form-item label="超时（秒）" :html-for="`${formId}-timeout`" required>
              <a-input-number :id="`${formId}-timeout`" v-model:value="health.timeout" :min="1" :max="30" :disabled="saving" />
            </a-form-item>
            <a-form-item label="连续失败阈值" :html-for="`${formId}-threshold`" required>
              <a-input-number :id="`${formId}-threshold`" v-model:value="health.threshold" :min="1" :max="20" :disabled="saving" />
            </a-form-item>
          </div>
          <template v-if="health.kind === 'http'">
            <a-form-item label="请求路径" :html-for="`${formId}-path`" extra="留空使用 /。">
              <a-input :id="`${formId}-path`" v-model:value="health.path" :maxlength="512" :disabled="saving" />
            </a-form-item>
            <a-form-item label="请求头" :html-for="`${formId}-headers`">
              <a-textarea :id="`${formId}-headers`" v-model:value="health.headers" :rows="2" :disabled="saving" placeholder="每行一个请求头" />
            </a-form-item>
          </template>
        </template>
      </section>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="saving" @click="requestClose">取消</a-button>
      <a-button type="primary" :loading="saving" :disabled="!changed" @click="save">保存</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.backend-members { list-style: none; margin: 0 0 4px; padding: 0; }
.backend-members li { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 8px; padding: 2px 0; overflow-wrap: anywhere; }
.backend-members .ant-tag { margin: 0; }
.ant-alert { margin-bottom: 12px; }
.backend-card { padding: 8px 12px; margin-bottom: 12px; border: 1px solid var(--console-border); border-radius: 8px; }
.backend-toolbar { display: flex; justify-content: space-between; align-items: center; }
.health-editor { margin-top: 16px; }
.backend-inputs { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 0 12px; }
.backend-inputs :deep(.ant-form-item) { margin-bottom: 6px; }
@media (max-width: 520px) { .backend-inputs { grid-template-columns: minmax(0, 1fr); } }
</style>
