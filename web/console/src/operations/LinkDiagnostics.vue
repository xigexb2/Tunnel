<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { api } from '../api'
import { publicationStatuses } from './diagnostic-publication'
import { relayLabels } from './mapping-fields'

const props = defineProps<{ path: string; canProbe: boolean }>()

type Stage = { stage: string; status: string; source: string }
type Report = {
  version: number
  protocol: string
  checked_at: number
  completed_at: number
  gateway_expires_at: number | null
  provider_expires_at?: number | null
  relay_protocol?: keyof typeof relayLabels | null
  probe_elapsed_ms?: number | null
  stages: Stage[]
}

const names: Record<string, string> = {
  entry: '业务入口',
  port_publication: '宿主机端口发布',
  native_capacity: '原生接入名额',
  certificate: '网关证书',
  source_authorization: '来源安全组',
  visitor_authorization: '访问设备授权',
  provider: '提供端',
  relay: '工作中继',
  target: '主内网目标',
  direct: 'XTCP 直连与回退',
}
const sources: Record<string, string> = {
  configuration: '当前配置',
  deployment_declaration: '部署声明，外部可达性需从访问网络确认',
  gateway_runtime: '网关运行状态',
  gateway_tls: '网关当前加载的证书',
  active_tcp_probe: '主动 TCP 探测',
}
const statuses: Record<string, [string, string]> = {
  ...publicationStatuses,
  disabled: ['已停用', 'default'],
  not_listening: ['监听未就绪', 'red'],
  listening: ['网关已监听', 'green'],
  configured: ['映射已启用，公网路径待确认', 'blue'],
  expired: ['已过期', 'red'],
  valid_until: ['证书仍在有效期', 'green'],
  unobserved: ['暂无观测', 'default'],
  not_applicable: ['不适用', 'default'],
  source_policy: ['已绑定安全组，需从实际来源验证', 'blue'],
  source_denied: ['来源策略拒绝全部来源', 'red'],
  unbound: ['未绑定', 'default'],
  granted: ['存在未吊销的已授权设备', 'green'],
  visit_not_granted: ['缺少有效的访问授权', 'orange'],
  online: ['正式设备已连接', 'green'],
  offline: ['未上线', 'orange'],
  revoked: ['设备已吊销', 'red'],
  capability_unavailable: ['映射需要的设备能力不可用', 'orange'],
  entry_unavailable: ['入口未就绪，已跳过拨号', 'orange'],
  certificate_unavailable: ['证书不可用，待检查证书状态', 'orange'],
  provider_unavailable: ['提供端未就绪，已跳过拨号', 'orange'],
  probe_unsupported: ['当前业务类型或 PROXY 配置需通过业务连接验证', 'default'],
  observed: ['此前观察到成功的转发', 'blue'],
  unprobed: ['未探测', 'default'],
  unconfirmed: ['未收到确认', 'orange'],
  connected: ['连接成功', 'green'],
  dial_failed: ['提供端报告 TCP 拨号失败', 'red'],
  cancelled: ['映射或设备授权发生变更', 'orange'],
  direct: ['最近走 QUIC 直连', 'green'],
  relay: ['最近回落到中继', 'orange'],
  relay_provider_unsupported: ['提供端未声明所需的工作中继协议', 'orange'],
  relay_gateway_unavailable: ['网关未启用所需的工作中继协议', 'orange'],
  relay_compression_unsupported: ['提供端未声明逐映射压缩能力', 'orange'],
  capacity_available: ['当前有可用名额', 'blue'],
  capacity_exhausted: ['当前名额已用完', 'orange'],
}

function stageName(stage: string) {
  return Object.hasOwn(names, stage) ? names[stage] : '未知检查项'
}

function stageStatus(status: string) {
  return Object.hasOwn(statuses, status) ? statuses[status] : undefined
}

function stageSource(source: string) {
  return Object.hasOwn(sources, source) ? sources[source] : '未知数据来源'
}

const report = ref<Report>()
const busy = ref(false)
const active = ref(false)
const error = ref('')
const lifecycle = new AbortController()

function time(seconds: number) {
  return new Date(seconds * 1000).toLocaleString('zh-CN', { hour12: false })
}

async function diagnose(probe: boolean) {
  if (busy.value || (probe && !props.canProbe)) return
  busy.value = true
  active.value = probe
  error.value = ''
  try {
    const query = new URLSearchParams({ path: props.path })
    report.value = await api<Report>(`/proxy-diagnostics/link?${query}`, probe ? 'POST' : 'GET', undefined, lifecycle.signal)
  } catch (reason) {
    if (!lifecycle.signal.aborted) {
      report.value = undefined
      error.value = reason instanceof Error ? reason.message : '读取链路诊断失败'
    }
  } finally {
    busy.value = false
  }
}

function download() {
  if (!report.value) return
  const url = URL.createObjectURL(new Blob([JSON.stringify(report.value, null, 2)], { type: 'application/json' }))
  const link = document.createElement('a')
  link.href = url
  link.download = 'tunnel-link-diagnostics.json'
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

onMounted(() => { void diagnose(false) })
onUnmounted(() => lifecycle.abort())
</script>

<template>
  <section class="link-diagnostics" aria-label="分段链路诊断" :aria-busy="busy">
    <div class="actions">
      <a-button v-if="canProbe" type="primary" :loading="busy && active" :disabled="busy && !active" @click="diagnose(true)">运行链路诊断</a-button>
      <a-button :loading="busy && !active" :disabled="busy && active" @click="diagnose(false)">刷新状态</a-button>
      <a-button :disabled="busy || !report" @click="download">下载脱敏报告</a-button>
    </div>
    <p v-if="busy" class="hint" role="status">{{ active ? '正在检查工作中继与主内网目标。' : '正在读取网关状态。' }}</p>
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <template v-if="report">
      <p class="hint">
        诊断时间 {{ time(report.completed_at) }}
        <span v-if="report.probe_elapsed_ms != null"> · 主动探测 {{ report.probe_elapsed_ms }} ms</span>
      </p>
      <a-descriptions :column="1" size="small" bordered>
        <a-descriptions-item v-for="stage in report.stages" :key="stage.stage" :label="stageName(stage.stage)">
          <a-tag :color="stageStatus(stage.status)?.[1]">{{ stageStatus(stage.status)?.[0] ?? '未知状态' }}</a-tag>
          <div class="hint">
            {{ stageSource(stage.source) }}
            <span v-if="stage.stage === 'certificate' && report.gateway_expires_at != null"> · 到期 {{ time(report.gateway_expires_at) }}</span>
            <span v-if="stage.stage === 'provider' && report.provider_expires_at != null"> · 设备证书到期 {{ time(report.provider_expires_at) }}</span>
            <span v-if="stage.stage === 'relay' && report.relay_protocol"> · {{ relayLabels[report.relay_protocol] }}</span>
          </div>
        </a-descriptions-item>
      </a-descriptions>
    </template>
  </section>
</template>

<style scoped>
.link-diagnostics { margin-top: 16px; }
.actions { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; }
.hint { color: var(--console-muted); font-size: 0.875rem; }
</style>
