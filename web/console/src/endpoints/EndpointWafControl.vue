<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { Switch, message } from 'ant-design-vue'
import { ApiError } from '../api'
import { getEndpointWaf, updateEndpointWaf } from '../accounts/security/waf-api'

const props = defineProps<{ endpointId: string; canManage: boolean; disabled: boolean }>()
const emit = defineEmits<{ saving: [value: boolean] }>()
const request = new AbortController()
const enabled = ref<boolean>()
const reading = ref(false)
const saving = ref(false)
const error = ref('')

async function read() {
  if (reading.value) return
  reading.value = true
  error.value = ''
  try {
    const current = await getEndpointWaf(props.endpointId, request.signal)
    request.signal.throwIfAborted()
    if (typeof current.enabled !== 'boolean') throw new Error('服务端返回的 Endpoint WAF 状态无效')
    enabled.value = current.enabled
  } catch (reason) {
    if (request.signal.aborted) return
    enabled.value = undefined
    error.value = reason instanceof Error ? reason.message : '读取 Endpoint WAF 设置失败'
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
    const saved = await updateEndpointWaf(props.endpointId, next, enabled.value, request.signal)
    request.signal.throwIfAborted()
    if (saved.enabled !== next) throw new Error('保存结果与预期不一致，请核对当前开关')
    enabled.value = saved.enabled
    message.success(next ? 'Endpoint WAF 已启用' : 'Endpoint WAF 已关闭')
  } catch (reason) {
    if (request.signal.aborted) return
    await read()
    if (request.signal.aborted || enabled.value == null) return
    error.value = reason instanceof ApiError && reason.status === 409
      ? 'Endpoint WAF 设置已变更，已刷新当前状态，请核对。'
      : reason instanceof Error ? reason.message : 'Endpoint WAF 设置保存失败，已刷新当前状态。'
  } finally {
    saving.value = false
    emit('saving', false)
  }
}

onMounted(read)
onUnmounted(() => request.abort())
</script>

<template>
  <section class="endpoint-waf" aria-label="Endpoint WAF 管理">
    <div class="endpoint-waf-line">
      <span>Endpoint WAF</span>
      <a-tag v-if="enabled != null" :color="enabled ? 'success' : 'default'">{{ enabled ? '已启用' : '已关闭' }}</a-tag>
      <span v-else-if="reading" role="status">读取中…</span>
      <Switch v-if="canManage && enabled != null" class="endpoint-waf-control" :checked="enabled" :loading="saving"
        :disabled="disabled || reading" aria-label="启用 Endpoint WAF" @change="value => change(value === true)" />
      <a-button v-if="error" size="small" :disabled="reading || saving || disabled" @click="read">刷新</a-button>
    </div>
    <p>仅作用于已接入 Endpoint 的 HTTP 入口规则。真实 Endpoint 数据面接通后才会执行本地卸载与拦截。</p>
    <a-alert v-if="error" show-icon type="warning" :message="error" />
  </section>
</template>

<style scoped>
.endpoint-waf { margin-block-start: 12px; padding: 12px 16px; border: 1px solid var(--console-border); border-radius: 10px; background: var(--console-surface-muted); color: var(--console-muted); }
.endpoint-waf-line { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 12px; }
.endpoint-waf-control { margin-inline-start: auto; }
.endpoint-waf p { margin: 6px 0 0; font-size: 12px; }
.endpoint-waf :deep(.ant-alert) { margin-block-start: 8px; }
</style>
