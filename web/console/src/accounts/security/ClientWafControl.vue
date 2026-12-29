<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { Switch, message } from 'ant-design-vue'
import { ApiError, api } from '../../api'

type WafSwitch = { enabled: boolean }
const props = defineProps<{ clientId: string; canManage: boolean; disabled: boolean }>()
const emit = defineEmits<{ saving: [value: boolean] }>()
const request = new AbortController()
const path = '/waf/clients/' + encodeURIComponent(props.clientId)
const enabled = ref<boolean>()
const reading = ref(false)
const saving = ref(false)
const error = ref('')

async function read() {
  if (reading.value) return
  reading.value = true
  error.value = ''
  try {
    const current = await api<WafSwitch>(path, 'GET', undefined, request.signal)
    request.signal.throwIfAborted()
    if (typeof current.enabled !== 'boolean') throw new Error('服务端返回的客户端 WAF 状态无效')
    enabled.value = current.enabled
  } catch (reason) {
    if (request.signal.aborted) return
    enabled.value = undefined
    error.value = reason instanceof Error ? reason.message : '读取客户端 WAF 设置失败'
  } finally {
    reading.value = false
  }
}

async function change(next: boolean) {
  if (!props.canManage || props.disabled || reading.value || saving.value
    || enabled.value == null || next === enabled.value) return
  saving.value = true
  emit('saving', true)
  error.value = ''
  try {
    const saved = await api<WafSwitch>(path, 'PUT', {
      enabled: next, expected_enabled: enabled.value,
    }, request.signal)
    request.signal.throwIfAborted()
    if (saved.enabled !== next) throw new Error('保存结果与预期不一致，请核对当前开关')
    enabled.value = saved.enabled
    message.success(next ? '客户端 WAF 已启用' : '客户端 WAF 已关闭')
  } catch (reason) {
    if (request.signal.aborted) return
    // 响应超时或并发冲突时，先读取实际状态，避免把未确认的操作显示为成功。
    await read()
    if (request.signal.aborted || enabled.value == null) return
    error.value = reason instanceof ApiError && reason.status === 409
      ? '客户端 WAF 设置已变更，已刷新当前状态，请核对。'
      : reason instanceof Error ? reason.message : '客户端 WAF 设置保存失败，已刷新当前状态。'
  } finally {
    saving.value = false
    emit('saving', false)
  }
}

onMounted(read)
onUnmounted(() => request.abort())
</script>

<template>
  <section class="client-waf" aria-label="客户端 WAF 管理">
    <div class="client-waf-line">
      <span>客户端 WAF</span>
      <a-tag v-if="enabled != null" :color="enabled ? 'success' : 'default'">{{ enabled ? '已启用' : '已关闭' }}</a-tag>
      <span v-else-if="reading" role="status">读取中…</span>
      <Switch v-if="canManage && enabled != null" class="client-waf-control" :checked="enabled" :loading="saving"
        :disabled="disabled || reading" aria-label="启用客户端 WAF" @change="value => change(value === true)" />
      <a-button v-if="error" size="small" :disabled="reading || saving || disabled" @click="read">刷新</a-button>
    </div>
    <p>HTTP 和 HTTPS 业务默认继承此设置，单独设置过 WAF 的业务保持原设置。</p>
    <a-alert v-if="error" show-icon type="warning" :message="error" />
  </section>
</template>

<style scoped>
.client-waf {
  margin-block-start: 12px;
  padding: 12px 16px;
  border: 1px solid var(--console-border);
  border-radius: 10px;
  background: var(--console-surface-muted);
  color: var(--console-muted);
}
.client-waf-line { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 12px; }
.client-waf-control { margin-inline-start: auto; }
.client-waf p { margin: 6px 0 0; font-size: 12px; }
.client-waf :deep(.ant-alert) { margin-block-start: 8px; }
</style>
