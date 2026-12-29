<script setup lang="ts">
import { onMounted, onUnmounted, reactive, ref } from 'vue'
import { message } from 'ant-design-vue'
import { api, ApiError, type ConnectionQuotaPolicy, type Mapping } from '../api'
import './traffic-settings.css'

const props = defineProps<{ mapping: Mapping; canConfigure: boolean }>()
const policy = ref<ConnectionQuotaPolicy>()
const draft = reactive({ max_connections: '', max_sources: '', aggregate_ipv6_64: true })
const loading = ref(false)
const saving = ref(false)
const editing = ref(false)
const error = ref('')
const controller = new AbortController()
const endpoint = '/mapping-connection-quotas' + props.mapping.path.split('/').map(encodeURIComponent).join('/')

async function load() {
  if (loading.value || controller.signal.aborted) return
  loading.value = true
  error.value = ''
  try {
    policy.value = await api<ConnectionQuotaPolicy>(endpoint, 'GET', undefined, controller.signal)
  } catch (reason) {
    if (!controller.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法读取连接配额。'
  } finally {
    loading.value = false
  }
}

function edit() {
  if (!policy.value || !props.canConfigure) return
  draft.max_connections = String(policy.value.max_connections)
  draft.max_sources = String(policy.value.max_sources)
  draft.aggregate_ipv6_64 = policy.value.aggregate_ipv6_64
  error.value = ''
  editing.value = true
}

function positive(value: string, label: string) {
  if (!/^\d{1,7}$/.test(value)) throw new Error(`${label}须为 1 至 1,000,000 的整数。`)
  const result = Number(value)
  if (!Number.isSafeInteger(result) || result < 1 || result > 1_000_000) throw new Error(`${label}超出范围。`)
  return result
}

async function save() {
  if (!policy.value || saving.value || !props.canConfigure) return
  error.value = ''
  saving.value = true
  try {
    const maxConnections = positive(draft.max_connections.trim(), '连接总量')
    const maxSources = positive(draft.max_sources.trim(), '来源上限')
    if (maxSources > maxConnections) throw new Error('来源上限不能大于连接总量。')
    policy.value = await api<ConnectionQuotaPolicy>(endpoint, 'PUT', {
      max_connections: maxConnections,
      max_sources: maxSources,
      aggregate_ipv6_64: draft.aggregate_ipv6_64,
      revision: policy.value.revision,
    }, controller.signal)
    editing.value = false
    message.success('连接配额已保存')
  } catch (reason) {
    if (controller.signal.aborted) return
    if (reason instanceof ApiError && reason.status === 409) {
      editing.value = false
      await load()
      if (!error.value) error.value = '连接配额已被修改，请查看当前值后重新配置。'
    } else {
      error.value = reason instanceof Error ? reason.message : '无法保存连接配额。'
    }
  } finally {
    saving.value = false
  }
}

onMounted(load)
onUnmounted(() => controller.abort())
</script>

<template>
  <section class="traffic-settings-section" aria-label="连接配额">
    <header class="traffic-settings-heading">
      <h2>连接配额</h2>
      <a-button v-if="policy && canConfigure && !loading" @click="edit">配置连接配额</a-button>
    </header>
    <span v-if="loading" role="status">正在读取连接配额</span>
    <template v-else>
      <template v-if="error && !editing">
        <a-alert :message="error" type="error" show-icon class="traffic-settings-feedback" />
        <div class="traffic-settings-actions quota-reload"><a-button @click="load">重新读取</a-button></div>
      </template>
      <dl v-if="policy" class="traffic-settings-grid traffic-settings-values">
        <div><dt>最大并发连接</dt><dd>{{ policy.max_connections.toLocaleString('zh-CN') }}</dd></div>
        <div><dt>单来源连接</dt><dd>{{ policy.max_sources.toLocaleString('zh-CN') }}</dd></div>
        <div><dt>IPv6 来源聚合</dt><dd>{{ policy.aggregate_ipv6_64 ? '/64' : '完整地址' }}</dd></div>
      </dl>
    </template>
  </section>
  <a-modal :open="editing" centered :title="`${mapping.label} · 连接配额`" ok-text="保存配额"
    :confirm-loading="saving" :mask-closable="false" :closable="!saving" :keyboard="!saving"
    :cancel-button-props="{ disabled: saving }" @cancel="editing = false" @ok="save">
    <a-alert v-if="error" :message="error" type="error" show-icon class="traffic-settings-feedback" />
    <p class="traffic-settings-help">限制只作用于当前原生入口，已经建立的连接不会因为修改策略而被强制断开。</p>
    <a-form class="traffic-settings-grid quota-form" layout="vertical" :model="draft" @finish="save">
      <a-form-item label="最大并发连接">
        <a-input v-model:value="draft.max_connections" :disabled="saving" maxlength="7" inputmode="numeric" />
      </a-form-item>
      <a-form-item label="单来源最大连接">
        <a-input v-model:value="draft.max_sources" :disabled="saving" maxlength="7" inputmode="numeric" />
      </a-form-item>
      <a-form-item>
        <a-checkbox v-model:checked="draft.aggregate_ipv6_64" :disabled="saving">将 IPv6 来源按 /64 聚合</a-checkbox>
      </a-form-item>
    </a-form>
  </a-modal>
</template>

<style scoped>
.quota-reload { margin-block-end: 16px; }
.quota-form { margin-block-end: 12px; }
.quota-form :deep(.ant-form-item) { min-inline-size: 0; margin-block-end: 12px; }
</style>
