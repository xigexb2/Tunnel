<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import TargetSocketField from '../../target-presets/TargetSocketField.vue'
import type { WebProxy } from '../public-api'
import { parseWebTarget, websocketOnly } from './web-target'

const props = defineProps<{
  idPrefix: string; web: boolean; disabled: boolean; path: string; hostRule: boolean; proxy?: WebProxy; endpoint?: boolean
}>()
const target = defineModel<string>({ required: true })
const socket = ref<InstanceType<typeof TargetSocketField>>()
const url = ref(target.value)
const address = ref(target.value.includes('://') ? '' : target.value)
const chooseAddress = ref(false)
const useUrl = computed(() => props.web && !chooseAddress.value)
const touched = ref(false)
const parsed = computed(() => {
  try {
    const parsed = parseWebTarget(url.value)
    if (props.endpoint && ((parsed.scheme && parsed.scheme !== 'http') || parsed.path)) {
      return { error: '端点上游仅支持主机和端口或不含路径的 HTTP 地址' }
    }
    return { target: parsed }
  } catch (error) {
    return { error: error instanceof Error ? error.message : '请检查上游地址' }
  }
})
const hostMode = computed(() => props.proxy?.host_mode ?? (parsed.value.target?.scheme ? 'proxy' : 'original'))

// 切换输入方式或业务类型时保留各自的草稿，仅提交可见字段。
watch(() => useUrl.value ? url.value : address.value, value => { target.value = value })

function validate() {
  touched.value = true
  if (useUrl.value) return parseWebTarget(url.value).value
  const value = socket.value?.validate() ?? address.value
  return props.web ? parseWebTarget(value).value : value
}

function hasIncompleteTarget() {
  return !useUrl.value && socket.value?.hasIncompleteTarget()
}

defineExpose({ validate, hasIncompleteTarget })
</script>

<template>
  <a-form-item v-if="useUrl" label="上游地址" :html-for="idPrefix + '-url'" required
    :validate-status="touched && parsed.error ? 'error' : undefined" :help="touched ? parsed.error : undefined">
    <div class="upstream-url">
      <a-input :id="idPrefix + '-url'" v-model:value="url" :disabled="disabled" autocomplete="off"
        :spellcheck="false" :placeholder="endpoint ? 'http://app.internal 或 127.0.0.1:8080' : 'https://app.internal/api/ 或 127.0.0.1:8080'" @blur="touched = true" />
      <a-button :disabled="disabled" @click="chooseAddress = true">常用目标</a-button>
    </div>
    <template #extra>
      <span v-if="endpoint">由客户端连接明文 HTTP 服务，保留原始请求路径和查询参数。</span>
      <div class="upstream-note" v-else-if="parsed.target">
        <span v-if="parsed.target.scheme">上游 {{ parsed.target.scheme.toUpperCase() }} · {{ parsed.target.port }} 端口。</span>
        <span v-if="hostRule">Host 以转发请求头规则为准。</span>
        <span v-else-if="hostMode === 'proxy'">Host 使用 <code>{{ parsed.target.authority }}</code>。</span>
        <span v-else-if="hostMode === 'domain'">Host 使用业务域名。</span>
        <span v-else>保留原始 Host。</span>
        <span v-if="parsed.target.secure">按 {{ proxy?.ssl_name || '上游主机名' }} 校验证书。</span>
        <div v-if="websocketOnly(parsed.target.value)">仅接收 WebSocket 升级请求，普通 HTTP 请求返回 426。</div>
        <div v-if="parsed.target.path">将匹配前缀 <code>{{ path.trim() || '/' }}</code> 替换为 <code>{{ parsed.target.path }}</code>，保留查询参数。</div>
        <div v-else>保留原始路径和查询参数。</div>
      </div>
      <span v-else>支持 http://、https://、ws://、wss:// 或主机:端口。URL 带路径时替换匹配前缀。</span>
    </template>
  </a-form-item>
  <template v-else>
    <div v-if="web" class="upstream-mode">
      <span>使用 HTTP 转发，保留原始路径。</span>
      <a-button type="link" :disabled="disabled" @click="chooseAddress = false">填写上游 URL</a-button>
    </div>
    <TargetSocketField ref="socket" :id-prefix="idPrefix" v-model="address" :ip-only="!web" :disabled="disabled" />
  </template>
</template>

<style scoped>
.upstream-url { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 8px; }
.upstream-mode { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; color: var(--console-muted); }
.upstream-note { overflow-wrap: anywhere; }
</style>
