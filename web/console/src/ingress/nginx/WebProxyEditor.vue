<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue'
import type { WebProxy } from '../public-api'
import { hostModes, timeoutFields, validateProxy } from './proxy-options'

defineProps<{ disabled: boolean; https: boolean }>()
const proxy = defineModel<WebProxy>()
const id = useId()
const section = ref<HTMLDetailsElement>()
const checked = ref(false)
const count = computed(() => Object.values(proxy.value ?? {}).filter(value => value != null).length)
const hostOptions = Object.entries(hostModes).map(([value, label]) => ({ value, label }))
const headerFields = [
  { key: 'clear_request_headers', label: '清除请求头', placeholder: 'X-Debug, X-Internal' },
  { key: 'hide_headers', label: '隐藏响应头', placeholder: 'Server, X-Powered-By' },
] as const
const issue = computed(() => {
  if (!checked.value) return ''
  try {
    validateProxy(proxy.value)
    return ''
  } catch (error) {
    return error instanceof Error ? error.message : '请检查 Web 高级配置'
  }
})

// 使用新对象更新草稿，避免在导入后意外修改预览数据或已保存配置。
function set<K extends keyof WebProxy>(key: K, value: WebProxy[K] | null) {
  const draft = { ...proxy.value }
  if (value == null || value === '') delete draft[key]
  else draft[key] = value
  proxy.value = Object.keys(draft).length ? draft : undefined
}

function editRedirect(key: 'from' | 'to', value: string) {
  const redirect = { from: '', to: '', ...proxy.value?.redirect, [key]: value }
  set('redirect', redirect.from || redirect.to ? redirect : undefined)
}

watch(count, value => { if (!value) checked.value = false })

// 父表单在提交前调用。若校验失败，展开配置并保留所有输入以供修正。
function validate() {
  checked.value = true
  if (issue.value) {
    if (section.value) section.value.open = true
    throw new Error(issue.value)
  }
  return validateProxy(proxy.value)
}

defineExpose({ validate })
</script>

<template>
  <details ref="section" class="proxy-editor">
    <summary>Web 高级配置 <span>{{ count ? '已设置 ' + count + ' 项' : '使用默认值' }}</span></summary>
    <div class="fields">
      <p v-if="issue" class="validation" role="alert">{{ issue }}</p>
      <div class="pair">
        <a-form-item v-for="field in timeoutFields" :key="field.key" :label="field.label + '（毫秒）'"
          :html-for="id + field.key">
          <a-input-number :id="id + field.key" :value="proxy?.[field.key]" :disabled="disabled"
            placeholder="默认" :controls="false" @update:value="set(field.key, $event == null ? undefined : Number($event))" />
        </a-form-item>
        <a-form-item label="请求体上限（字节）" :html-for="id + '-body'">
          <a-input-number :id="id + '-body'" :value="proxy?.client_max_body_size" :disabled="disabled"
            placeholder="0 表示不限" :controls="false" @update:value="set('client_max_body_size', $event == null ? undefined : Number($event))" />
        </a-form-item>
      </div>
      <div class="pair">
        <a-form-item label="上游 Host" :html-for="id + '-host'" extra="已设置 Host 请求头规则时，以该规则为准。">
          <a-select :id="id + '-host'" :value="proxy?.host_mode ?? undefined" :options="hostOptions" :disabled="disabled"
            allow-clear placeholder="随上游地址自动选择" @update:value="set('host_mode', $event as WebProxy['host_mode'])" />
        </a-form-item>
        <a-form-item label="上游证书域名（SNI）" :html-for="id + '-ssl'"
          :extra="https ? '用于 TLS 握手和证书校验。' : '仅对 HTTPS 或 WSS 上游生效。'">
          <a-input :id="id + '-ssl'" :value="proxy?.ssl_name" :disabled="disabled" :maxlength="253"
            placeholder="默认使用上游主机名" allow-clear @update:value="set('ssl_name', $event)" />
        </a-form-item>
      </div>
      <p>每个方向最多 24 个头名称，用逗号分隔。</p>
      <div class="pair">
        <a-form-item v-for="field in headerFields" :key="field.key" :label="field.label" :html-for="id + field.key">
          <a-input :id="id + field.key" :value="proxy?.[field.key]?.join(',')" :disabled="disabled" :placeholder="field.placeholder"
            allow-clear @update:value="set(field.key, $event ? $event.split(/[,，]/) : undefined)" />
        </a-form-item>
      </div>
      <p>替换上游重定向地址的前缀。仅填写原始前缀时，将移除该前缀。</p>
      <div class="pair">
        <a-form-item label="原始前缀" :html-for="id + '-from'">
          <a-input :id="id + '-from'" :value="proxy?.redirect?.from" :disabled="disabled"
            placeholder="http://intranet:8080/" allow-clear @update:value="editRedirect('from', $event)" />
        </a-form-item>
        <a-form-item label="替换为" :html-for="id + '-to'">
          <a-input :id="id + '-to'" :value="proxy?.redirect?.to" :disabled="disabled"
            placeholder="https://app.example.com/" allow-clear @update:value="editRedirect('to', $event)" />
        </a-form-item>
      </div>
      <a-button v-if="count" size="small" :disabled="disabled" @click="proxy = undefined">清空高级配置</a-button>
    </div>
  </details>
</template>

<style scoped>
.proxy-editor { border: 1px solid var(--console-border); border-radius: 8px; margin-bottom: 16px; }
summary { font-weight: 600; padding: 12px; cursor: pointer; }
summary span { margin-left: 8px; font-size: 13px; color: var(--console-muted); font-weight: 400; }
.fields { padding: 4px 12px 12px; }
.pair { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0 12px; }
.pair :deep(.ant-input-number) { width: 100%; }
.pair :deep(.ant-form-item) { margin-bottom: 12px; }
.fields p { margin: 0 0 8px; color: var(--console-muted); font-size: 13px; }
.fields .validation { color: var(--console-danger); }
@media (max-width: 560px) { .pair { grid-template-columns: minmax(0, 1fr); } }
</style>
