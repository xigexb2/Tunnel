<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { message } from 'ant-design-vue'
import { api, ApiError, type Mapping } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import BandwidthRateField from './BandwidthRateField.vue'
import { describeRate, rateChanged, rateDraft, readRate, type ByteRate, type BandwidthDirection, type DirectionRates, type RateDraft } from './bandwidth-fields'
import './traffic-settings.css'

type ConnectionDirection = 'connection_ingress' | 'connection_egress'
type Direction = BandwidthDirection | ConnectionDirection
type BandwidthLimits = DirectionRates & Partial<Record<ConnectionDirection, ByteRate | null>>

const props = defineProps<{ mapping: Mapping; canConfigure: boolean }>()
const connectionScope = computed(() => ['udp', 'sudp'].includes(props.mapping.kind) ? '单来源会话' : '单连接')
const scopes = computed(() => [
  { key: 'mapping', label: '映射共享', directions: ['ingress', 'egress'] },
  { key: 'connection', label: connectionScope.value, directions: ['connection_ingress', 'connection_egress'] },
] as const)
const directions = {
  ingress: '入向', egress: '出向', connection_ingress: '入向', connection_egress: '出向',
} as const
const limits = ref<BandwidthLimits>()
const draft = reactive<Record<Direction, RateDraft>>({
  ingress: rateDraft(), egress: rateDraft(), connection_ingress: rateDraft(), connection_egress: rateDraft(),
})
const open = ref(false)
const loading = ref(false)
const saving = ref(false)
const loadError = ref('')
const formError = ref('')
const lifetime = new AbortController()
const dirty = computed(() => open.value && scopes.value.some(scope =>
  scope.directions.some(key => rateChanged(draft[key], limits.value?.[key])),
))

function endpoint() {
  return '/mapping-bandwidth' + props.mapping.path.split('/').map(encodeURIComponent).join('/')
}

async function load() {
  const { signal } = lifetime
  if (loading.value || signal.aborted) return
  loading.value = true
  loadError.value = ''
  try {
    const result = await api<BandwidthLimits>(endpoint(), 'GET', undefined, signal)
    if (!signal.aborted) limits.value = result
  } catch (error) {
    if (signal.aborted) return
    loadError.value = error instanceof ApiError && error.status === 404
      ? '映射已删除或服务端未提供限速配置。'
      : '无法读取映射限速，请重试。'
  } finally {
    if (!signal.aborted) loading.value = false
  }
}

function edit() {
  if (!limits.value || !props.canConfigure || loading.value) return
  for (const scope of scopes.value) {
    for (const key of scope.directions) {
      draft[key] = rateDraft(limits.value[key])
    }
  }
  formError.value = ''
  open.value = true
}

async function save() {
  if (!open.value || saving.value || !props.canConfigure) return
  const { signal } = lifetime
  formError.value = ''
  saving.value = true
  try {
    const update = {
      ingress: readRate(draft.ingress, '映射共享入向'),
      egress: readRate(draft.egress, '映射共享出向'),
      connection_ingress: readRate(draft.connection_ingress, `${connectionScope.value}入向`),
      connection_egress: readRate(draft.connection_egress, `${connectionScope.value}出向`),
    }
    const result = await api<BandwidthLimits>(endpoint(), 'PUT', update, signal)
    if (!signal.aborted) {
      limits.value = result
      open.value = false
      message.success('映射限速已生效')
    }
  } catch (error) {
    if (!signal.aborted) formError.value = error instanceof Error ? error.message : '无法保存映射限速，请重试。'
  } finally {
    if (!signal.aborted) saving.value = false
  }
}

onMounted(load)
onUnmounted(() => lifetime.abort())
</script>

<template>
  <section class="traffic-settings-section" aria-label="映射限速">
    <header class="traffic-settings-heading">
      <h2>映射限速</h2>
      <a-button v-if="limits && canConfigure && !loading && !loadError" @click="edit">配置限速</a-button>
    </header>
    <p v-if="mapping.kind === 'xtcp'" class="traffic-settings-help">提供端支持限速策略时可在直连上执行，其他连接由网关中继并限速。</p>
    <span v-if="loading" role="status">正在读取限速</span>
    <template v-else-if="loadError">
      <a-alert :message="loadError" type="error" show-icon class="traffic-settings-feedback" />
      <div class="traffic-settings-actions"><a-button @click="load">重试</a-button></div>
    </template>
    <div v-else-if="limits" class="bandwidth-scopes">
      <div v-for="scope in scopes" :key="scope.key" class="bandwidth-summary">
        <h3>{{ scope.label }}</h3>
        <dl class="traffic-settings-grid traffic-settings-values">
          <div v-for="key in scope.directions" :key="key">
            <dt>{{ directions[key] }}</dt>
            <dd>{{ describeRate(limits[key], scope.key === 'connection' ? '继承客户端默认值' : '不限速') }}</dd>
          </div>
        </dl>
      </div>
    </div>
  </section>

  <BusinessDrawer :open="open" modal :title="`${mapping.label} · 限速`" :width="600" :busy="saving" :dirty="dirty"
    @close="open = false">
    <a-alert v-if="formError" :message="formError" type="error" show-icon class="traffic-settings-feedback" />
    <p class="traffic-settings-help">入向从访问方到内网目标，出向方向相反。共享和{{ connectionScope }}限速同时生效。未设置的{{ connectionScope }}方向继承提供端客户端的默认值。</p>
    <a-form v-if="open" :model="draft" class="bandwidth-scopes bandwidth-form" layout="vertical" @finish="save">
      <fieldset v-for="scope in scopes" :key="scope.key" class="bandwidth-scope">
        <legend>{{ scope.label }}</legend>
        <div class="traffic-settings-grid">
          <BandwidthRateField v-for="key in scope.directions" :key="key" v-model="draft[key]"
            :label="directions[key]" :choice="scope.key === 'connection' ? `覆盖${directions[key]}默认值` : undefined" :disabled="saving" />
        </div>
      </fieldset>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="saving" @click="requestClose">取消</a-button>
      <a-button type="primary" :loading="saving" @click="save" aria-label="保存限速">保存</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.bandwidth-scopes { display: grid; gap: 18px; }
.bandwidth-form { padding-block-end: 12px; }
.bandwidth-scope { min-inline-size: 0; margin: 0; padding: 0; border: 0; }
.bandwidth-scope legend,
.bandwidth-summary h3 {
  margin: 0 0 8px;
  color: var(--console-text);
  font-size: 14px;
  font-weight: 600;
}
.bandwidth-scope legend { float: none; }
</style>
