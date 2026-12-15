<script setup lang="ts">
import { SERVER_PROVIDER, SERVER_PROVIDER_LABEL } from './server-provider'
import { computed, onMounted, onUnmounted, ref, shallowRef, useId } from 'vue'
import { message } from 'ant-design-vue'
import { api, type Client, type Mapping } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import { healthDetails, healthLabel } from '../ingress/health/status'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import type { PublicHealth, PublicHealthCheck } from '../ingress/public-api'
import HealthCheckEditor from '../ingress/health/HealthCheckEditor.vue'
import { createHealthDraft, healthDraftKey, healthSettings } from '../ingress/health/check'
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
const health = ref(createHealthDraft())
// 协议转换后按实际目标选择检查方式，例如 UDP 入口转 HTTP 时使用 TCP 类检查。
const transport = computed(() => (props.mapping.target_protocol ?? props.mapping.kind) === 'udp' ? 'udp' : 'tcp')
const healthSummary = computed(() => {
  const policy = selection.value?.health_check
  if (!policy) return '健康检查已关闭'
  const { kind, interval_seconds, timeout_seconds, failure_threshold, expected_statuses } = policy
  const expected = kind === 'http' || kind === 'https'
    ? ' · 正常状态码 ' + (expected_statuses?.length ? expected_statuses.join('、') : '200–399')
    : kind === 'ws' || kind === 'wss' ? ' · 正常状态码 101' : ''
  return `${kind.toUpperCase()} · 每 ${interval_seconds} 秒检查 · ${timeout_seconds} 秒超时 · 连续失败 ${failure_threshold} 次暂停接入${expected}`
})
let nextKey = 0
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
    row.health?.status, row.health ? healthLabel(row.health.status).title : undefined)), () => [keyword.value, online.value])
const providerOptions = computed(() => props.devices.map(device => ({
  value: device.id, label: `${device.label}（${device.online ? '在线' : '离线'}）`,
})))
const changed = computed(() => {
  if (!selection.value) return false
  const saved = selection.value.backends
  return saved.length !== draft.value.length || draft.value.some((backend, i) =>
    backend.provider !== saved[i]?.provider || backend.target.trim() !== saved[i]?.target)
    || JSON.stringify(healthDraftKey(health.value)) !== JSON.stringify(healthDraftKey(createHealthDraft(selection.value.health_check)))
})

async function load() {
  if (loading.value || editing.value) return
  loading.value = true
  loadError.value = ''
  try {
    const result = await api<Backends>(endpoint, 'GET', undefined, signal)
    signal.throwIfAborted()
    selection.value = result
  } catch (reason) {
    if (!signal.aborted) loadError.value = reason instanceof Error ? reason.message : '读取健康检查与负载配置失败。'
  } finally {
    loading.value = false
  }
}

function open() {
  if (!props.canConfigure || !selection.value || loading.value) return
  draft.value = selection.value.backends.map(backend => ({ ...backend, key: ++nextKey }))
  health.value = createHealthDraft(selection.value.health_check)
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
      health_check: healthSettings(health.value, transport.value),
    }, signal)
    signal.throwIfAborted()
    selection.value = result
    editing.value = false
    if (result.configuration_state === 'failed') {
      message.warning('健康检查与负载配置已保存，网关尚未应用配置。')
    } else {
      message.success('健康检查与负载配置已保存')
    }
  } catch (reason) {
    if (!signal.aborted) formError.value = reason instanceof Error ? reason.message : '保存健康检查与负载配置失败。'
  } finally {
    saving.value = false
  }
}

onMounted(load)
onUnmounted(() => lifetime.abort())
</script>

<template>
  <span v-if="!selection && loading" role="status">正在读取健康检查与负载配置</span>
  <a-space v-if="loadError" wrap>
    <span role="alert">{{ loadError }}</span>
    <a-button size="small" type="link" @click="load">重试</a-button>
  </a-space>
  <template v-if="selection">
    <div class="health-overview">
      <div>
        <strong>健康检查</strong>
        <div>{{ healthSummary }}</div>
      </div>
      <a-button v-if="canConfigure" type="primary" :disabled="loading || !!loadError" @click="open">配置健康检查与负载</a-button>
    </div>
    <div class="tools">
      <a-input-search v-model:value="keyword" placeholder="搜索提供端、目标或探测状态" aria-label="搜索负载组后端" allow-clear />
      <a-select v-model:value="online" :options="onlineOptions" placeholder="全部在线状态" aria-label="筛选后端在线状态" allow-clear />
      <a-button size="small" :loading="loading" @click="load">刷新</a-button>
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
          <template v-if="row.health">
            <a-tag :color="healthLabel(row.health.status).color">{{ healthLabel(row.health.status).title }}</a-tag>
            <div v-if="row.health.checked_at_ms != null">{{ healthDetails(row.health) }}</div>
          </template>
          <span v-else>—</span>
        </template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
  </template>

  <BusinessDrawer :open="editing" modal :title="`${mapping.label} · ${mapping.kind.toUpperCase()} 健康检查与负载`" :width="640"
    :busy="saving" :dirty="changed" @close="editing = false">
    <a-alert v-if="formError" :message="formError" show-icon type="error" />
    <a-form layout="vertical" :model="health" @finish="save">
      <p>按目标协议检查主目标与所有附加后端。只有一个目标时也可单独开启。</p>
      <HealthCheckEditor v-model="health" :disabled="saving" :transport="transport" :id-prefix="formId + '-health'" />
      <h3 class="backend-heading">负载后端</h3>
      <p>主目标为 {{ mapping.target }}，最多添加 {{ maxExtras }} 个后端。</p>
      <a-alert v-if="mapping.enabled" message="更改负载成员会断开此映射的现有连接。" show-icon type="warning" />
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
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="saving" @click="requestClose">取消</a-button>
      <a-button type="primary" :loading="saving" :disabled="!changed" @click="save">保存</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.health-overview { display: flex; align-items: center; flex-wrap: wrap; justify-content: space-between; gap: 12px; padding-block: 4px 16px; overflow-wrap: anywhere; }
.health-overview strong { display: block; margin-bottom: 4px; }
.backend-heading { margin: 18px 0 6px; padding-top: 12px; border-top: 1px solid var(--console-border); }
.ant-alert { margin-bottom: 12px; }
.backend-card { padding: 8px 12px; margin-bottom: 12px; border: 1px solid var(--console-border); border-radius: 8px; }
.backend-toolbar { display: flex; justify-content: space-between; align-items: center; }
</style>
