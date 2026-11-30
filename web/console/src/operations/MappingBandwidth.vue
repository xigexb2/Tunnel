<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, useId } from 'vue'
import { Checkbox, message } from 'ant-design-vue'
import { api, ApiError, type Mapping } from '../api'

type ByteRate = { bytes_per_second: number; burst_bytes: number }
type AggregateDirection = 'ingress' | 'egress'
type ConnectionDirection = 'connection_ingress' | 'connection_egress'
type Direction = AggregateDirection | ConnectionDirection
type BandwidthLimits = Record<AggregateDirection, ByteRate | null> & Partial<Record<ConnectionDirection, ByteRate | null>>
type RateDraft = { enabled: boolean; rate: number | null; burst: number | null }

const props = defineProps<{ mapping: Mapping; canConfigure: boolean }>()
const connectionScope = computed(() => ['udp', 'sudp'].includes(props.mapping.kind) ? '单来源会话' : '单连接')
const scopes = computed(() => [
  { key: 'mapping', label: '映射共享', directions: ['ingress', 'egress'] },
  { key: 'connection', label: connectionScope.value, directions: ['connection_ingress', 'connection_egress'] },
] as const)
const directions = {
  ingress: '入向', egress: '出向', connection_ingress: '入向', connection_egress: '出向',
} as const
const maxRate = 2 ** 40
const minBurst = 65507
const maxBurst = 16 * 1024 * 1024
const defaultRate = 1024 * 1024
const defaultBurst = 64 * 1024
const limits = ref<BandwidthLimits>()
const draft = reactive<Record<Direction, RateDraft>>({
  ingress: { enabled: false, rate: defaultRate, burst: defaultBurst },
  egress: { enabled: false, rate: defaultRate, burst: defaultBurst },
  connection_ingress: { enabled: false, rate: defaultRate, burst: defaultBurst },
  connection_egress: { enabled: false, rate: defaultRate, burst: defaultBurst },
})
const formId = useId()
const open = ref(false)
const loading = ref(false)
const saving = ref(false)
const loadError = ref('')
const formError = ref('')
const formatNumber = new Intl.NumberFormat('zh-CN')
const rateUnits = [[2 ** 40, 'TiB/s'], [2 ** 30, 'GiB/s'], [2 ** 20, 'MiB/s'], [2 ** 10, 'KiB/s']] as const
let disposed = false

function endpoint() {
  return '/mapping-bandwidth' + props.mapping.path.split('/').map(encodeURIComponent).join('/')
}

function describe(rate?: ByteRate | null) {
  if (!rate) return '不限速'
  for (const [size, unit] of rateUnits) {
    if (rate.bytes_per_second % size === 0) return `${formatNumber.format(rate.bytes_per_second / size)} ${unit}`
  }
  return `${formatNumber.format(rate.bytes_per_second)} B/s`
}

async function load() {
  if (loading.value || disposed || props.mapping.kind === 'xtcp') return
  loading.value = true
  loadError.value = ''
  try {
    const result = await api<BandwidthLimits>(endpoint())
    if (!disposed) limits.value = result
  } catch (error) {
    if (disposed) return
    loadError.value = error instanceof ApiError && error.status === 404
      ? '映射已删除或服务端未提供限速配置。'
      : '无法读取映射限速，请重试。'
  } finally {
    if (!disposed) loading.value = false
  }
}

function edit() {
  if (!limits.value || !props.canConfigure || loading.value) return
  for (const scope of scopes.value) {
    for (const key of scope.directions) {
      const rate = limits.value[key]
      draft[key] = {
        enabled: Boolean(rate),
        rate: rate?.bytes_per_second ?? defaultRate,
        burst: rate?.burst_bytes ?? defaultBurst,
      }
    }
  }
  formError.value = ''
  open.value = true
}

function directionLimit(key: Direction, label: string): ByteRate | null {
  const { enabled, rate, burst } = draft[key]
  if (!enabled) return null
  if (rate == null || !Number.isInteger(rate) || rate < 1 || rate > maxRate) {
    throw new Error(`${label}速率须为 1 字节/秒至 1 TiB/s 范围内的整数。`)
  }
  if (burst == null || !Number.isInteger(burst) || burst < minBurst || burst > maxBurst) {
    throw new Error(`${label}突发容量须为 65,507 字节至 16 MiB 范围内的整数。`)
  }
  return { bytes_per_second: rate, burst_bytes: burst }
}

async function save() {
  if (!open.value || saving.value || !props.canConfigure) return
  formError.value = ''
  saving.value = true
  try {
    const update = {
      ingress: directionLimit('ingress', '映射共享入向'),
      egress: directionLimit('egress', '映射共享出向'),
      connection_ingress: directionLimit('connection_ingress', `${connectionScope.value}入向`),
      connection_egress: directionLimit('connection_egress', `${connectionScope.value}出向`),
    }
    const result = await api<BandwidthLimits>(endpoint(), 'PUT', update)
    if (!disposed) {
      limits.value = result
      open.value = false
      message.success('映射限速已生效')
    }
  } catch (error) {
    if (!disposed) formError.value = error instanceof Error ? error.message : '无法保存映射限速，请重试。'
  } finally {
    if (!disposed) saving.value = false
  }
}

onMounted(load)
onUnmounted(() => { disposed = true })
</script>

<template>
  <span v-if="mapping.kind === 'xtcp'">XTCP 直连暂不支持限速</span>
  <span v-else-if="loading" role="status">正在读取限速</span>
  <a-space v-else-if="loadError" wrap>
    <span role="alert">{{ loadError }}</span>
    <a-button type="link" size="small" @click="load">重试</a-button>
  </a-space>
  <a-space v-else-if="limits" direction="vertical" :size="4" align="start">
    <a-space v-for="scope in scopes" :key="scope.key" wrap>
      <strong>{{ scope.label }}</strong>
      <span v-for="key in scope.directions" :key="key">
        {{ directions[key] }} {{ describe(limits[key]) }}
        <span v-if="limits[key]" class="muted">（突发 {{ formatNumber.format(limits[key].burst_bytes) }} 字节）</span>
      </span>
    </a-space>
    <a-button v-if="canConfigure" type="link" size="small" @click="edit">配置限速</a-button>
  </a-space>

  <a-modal :open="open" :title="`${mapping.label} · 限速`" :confirm-loading="saving" ok-text="保存" :width="600"
    :closable="!saving" :keyboard="!saving" :mask-closable="false" :cancel-button-props="{ disabled: saving }"
    @ok="save" @cancel="!saving && (open = false)">
    <a-alert v-if="formError" :message="formError" type="error" show-icon />
    <p class="muted">入向从访问方到内网目标，出向方向相反。共享与{{ connectionScope }}限速可同时启用，并应用到已有会话。</p>
    <a-form v-if="open" :model="draft" layout="vertical" @finish="save">
      <fieldset v-for="scope in scopes" :key="scope.key" class="bandwidth-scope">
        <legend>{{ scope.label }}</legend>
        <div v-for="key in scope.directions" :key="key" class="bandwidth-direction">
          <Checkbox v-model:checked="draft[key].enabled" :disabled="saving">限制{{ directions[key] }}</Checkbox>
          <div v-if="draft[key].enabled" class="bandwidth-inputs">
            <a-form-item :label="`${directions[key]}速率（字节/秒）`" :html-for="`${formId}-rate-${key}`" required>
              <a-input-number :id="`${formId}-rate-${key}`" v-model:value="draft[key].rate" :disabled="saving"
                :min="1" :max="maxRate" :precision="0" />
            </a-form-item>
            <a-form-item :label="`${directions[key]}突发容量（字节）`" :html-for="`${formId}-burst-${key}`" required>
              <a-input-number :id="`${formId}-burst-${key}`" v-model:value="draft[key].burst" :disabled="saving"
                :min="minBurst" :max="maxBurst" :precision="0" />
            </a-form-item>
          </div>
        </div>
      </fieldset>
    </a-form>
  </a-modal>
</template>

<style scoped>
.muted { color: #526173; }
.ant-alert { margin-bottom: 12px; }
.bandwidth-scope { margin: 12px 0 0; padding: 0 0 8px; min-width: 0; border: 0; }
.bandwidth-scope legend { float: none; width: 100%; margin: 0; padding: 0 0 4px; font-size: inherit; font-weight: 600; border-bottom: 1px solid #e1e7ef; }
.bandwidth-direction { padding-top: 10px; }
.bandwidth-inputs { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0 12px; margin-top: 10px; }
.bandwidth-inputs .ant-form-item { margin-bottom: 0; }
.bandwidth-inputs .ant-input-number { width: 100%; }
@media (max-width: 420px) { .bandwidth-inputs { grid-template-columns: 1fr; row-gap: 8px; } }
</style>
