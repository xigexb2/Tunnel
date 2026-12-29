<script setup lang="ts">
import { onMounted, onUnmounted, reactive, ref, useId, watch } from 'vue'
import { message } from 'ant-design-vue'
import { api, ApiError, type Mapping } from '../api'
import { formatBytes, formatCount } from '../display/quantities'
import './traffic-settings.css'

type Direction = 'ingress' | 'egress'
type Quota = Record<Direction, string | null> & {
  ingress_reserved: string
  egress_reserved: string
  revision: string
  relay_after_ms: number
}

const props = defineProps<{ mapping: Mapping; canConfigure: boolean }>()
const directions = [
  { key: 'ingress', label: '入向' },
  { key: 'egress', label: '出向' },
] as const
const quota = ref<Quota>()
const draft = reactive<Record<Direction, string>>({ ingress: '', egress: '' })
const loading = ref(false)
const saving = ref(false)
const editing = ref(false)
const error = ref('')
const relayStart = ref('')
const formId = 'mapping-quota-form-' + useId()
const controller = new AbortController()
const endpoint = '/mapping-quotas' + props.mapping.path.split('/').map(encodeURIComponent).join('/')

async function load() {
  if (loading.value || controller.signal.aborted) return
  loading.value = true
  error.value = ''
  try {
    quota.value = await api<Quota>(endpoint, 'GET', undefined, controller.signal)
  } catch (reason) {
    if (!controller.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法读取流量配额。'
  } finally {
    loading.value = false
  }
}

function edit() {
  if (!quota.value || !props.canConfigure) return
  for (const { key } of directions) draft[key] = quota.value[key] ?? ''
  error.value = ''
  editing.value = true
}

function limit(value: string, direction: string) {
  if (!value) return null
  if (!/^\d{1,19}$/.test(value) || BigInt(value) > 9223372036854775807n) {
    throw new Error(`${direction}累计上限须为 0 至 9,223,372,036,854,775,807 之间的整数。`)
  }
  return BigInt(value).toString()
}

async function save() {
  if (!quota.value || saving.value || !props.canConfigure) return
  error.value = ''
  saving.value = true
  try {
    quota.value = await api<Quota>(endpoint, 'PUT', {
      ingress: limit(draft.ingress.trim(), '入向'),
      egress: limit(draft.egress.trim(), '出向'),
      revision: quota.value.revision,
    }, controller.signal)
    editing.value = false
    message.success('流量配额已保存')
  } catch (reason) {
    if (controller.signal.aborted) return
    if (reason instanceof ApiError && reason.status === 409) {
      editing.value = false
      await load()
      if (!error.value) error.value = '配额已被修改，请查看当前值后重新配置。'
    } else {
      error.value = reason instanceof Error ? reason.message : '无法保存流量配额。'
    }
  } finally {
    saving.value = false
  }
}

onMounted(load)
onUnmounted(() => controller.abort())
watch(() => quota.value?.relay_after_ms, (deadline, _, cleanup) => {
  const remaining = (deadline ?? 0) - Date.now()
  relayStart.value = deadline && remaining > 0 ? new Date(deadline).toLocaleTimeString() : ''
  if (remaining > 0) {
    const timer = window.setTimeout(() => { relayStart.value = '' }, remaining)
    cleanup(() => window.clearTimeout(timer))
  }
})
</script>

<template>
  <section class="traffic-settings-section" aria-label="流量配额">
    <header class="traffic-settings-heading">
      <h2>流量配额</h2>
      <a-button v-if="quota && canConfigure && !loading" @click="edit">配置流量配额</a-button>
    </header>
    <span v-if="loading" role="status">正在读取流量配额</span>
    <template v-else>
      <template v-if="error && !editing">
        <a-alert :message="error" type="error" show-icon class="traffic-settings-feedback" />
        <div class="traffic-settings-actions quota-reload"><a-button @click="load">重新读取</a-button></div>
      </template>
      <dl v-if="quota" class="traffic-settings-grid traffic-settings-values">
        <div v-for="{ key, label } in directions" :key="key">
          <dt>{{ label }}</dt>
          <dd :title="quota[key] === null ? undefined : `${formatCount(quota[key])} B`">
            {{ quota[key] === null ? '不限额' : formatBytes(quota[key]) }}
          </dd>
          <dd v-if="quota[key] !== null" class="quota-reserved" :title="`${formatCount(quota[`${key}_reserved`])} B`">
            已预留 {{ formatBytes(quota[`${key}_reserved`]) }}
          </dd>
        </div>
      </dl>
      <p v-if="relayStart" class="quota-relay-status" role="status">中继将在 {{ relayStart }} 起受理访问</p>
    </template>
  </section>
  <a-modal :open="editing" centered :title="`${mapping.label} · 流量配额`" ok-text="保存配额"
    :confirm-loading="saving" :mask-closable="false" :closable="!saving" :keyboard="!saving"
    :cancel-button-props="{ disabled: saving }" @cancel="editing = false" @ok="save">
    <a-alert v-if="error" :message="error" type="error" show-icon class="traffic-settings-feedback" />
    <p class="traffic-settings-help">入向是访问方发往内网的流量。保存配额会断开当前连接。</p>
    <p v-if="mapping.kind === 'xtcp'" class="traffic-settings-help">启用配额后，访问统一经过中继。首次启用时先等待原直连授权到期。</p>
    <a-form class="traffic-settings-grid quota-form" layout="vertical" :model="draft" @finish="save">
      <a-form-item v-for="{ key, label } in directions" :key="key" :label="`${label}累计上限（字节）`" :html-for="`${formId}-${key}`">
        <a-input :id="`${formId}-${key}`" v-model:value="draft[key]"
          :disabled="saving" maxlength="19" inputmode="numeric" placeholder="留空表示不限额" />
      </a-form-item>
    </a-form>
  </a-modal>
</template>

<style scoped>
.quota-reserved, .quota-relay-status { color: var(--console-muted); }
.quota-relay-status { margin: 12px 0 0; }
.quota-reload { margin-block-end: 16px; }
.quota-form { margin-block-end: 12px; }
.quota-form :deep(.ant-form-item) { min-inline-size: 0; margin-block-end: 0; }
</style>
