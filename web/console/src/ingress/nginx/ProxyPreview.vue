<script setup lang="ts">
import { computed } from 'vue'
import type { NginxCandidate } from './syntax'
import { hostModes, timeoutFields } from './proxy-options'

const props = defineProps<{ candidate: NginxCandidate }>()
const config = computed(() => props.candidate.config)
const settings = computed(() => {
  const route = config.value
  const options = route.web_proxy
  const rows: [string, string][] = []
  if (route.label) rows.push(['路由名称', route.label])
  const protocols = [route.web_tls ? 'HTTPS' : 'HTTP']
  if (route.web_http3) protocols.push('HTTP/3')
  if (route.force_https) protocols.push('强制 HTTPS')
  rows.push(['监听', protocols.join(' · ') + (route.listen_port ? ' · ' + route.listen_port : ' · 待选端口')])
  rows.push(['域名与路径', (route.host || '待选域名') + (route.path || '/')])
  if (options?.host_mode) rows.push(['上游 Host', hostModes[options.host_mode]])
  if (options?.ssl_name) rows.push(['证书域名', options.ssl_name])
  for (const { key, label } of timeoutFields) {
    if (options?.[key] != null) rows.push([label, options[key] + ' 毫秒'])
  }
  if (options?.client_max_body_size != null) {
    rows.push(['请求体上限', options.client_max_body_size ? options.client_max_body_size + ' 字节' : '不限'])
  }
  // 预览只列出头名称，避免把访问凭据等固定值展示到摘要中。
  if (route.request_header_rules?.length) rows.push(['设置请求头', route.request_header_rules.map(r => r.name).join('、')])
  if (route.response_header_rules?.length) rows.push(['设置响应头', route.response_header_rules.map(r => r.name).join('、')])
  if (options?.clear_request_headers?.length) rows.push(['清除请求头', options.clear_request_headers.join('、')])
  if (options?.hide_headers?.length) rows.push(['隐藏响应头', options.hide_headers.join('、')])
  if (options?.redirect) rows.push(['重定向前缀', options.redirect.from + ' → ' + (options.redirect.to || '移除')])
  return rows
})
</script>

<template>
  <section aria-label="路由预览" class="preview">
    <strong>路由预览 · 第 {{ candidate.line }} 行</strong>
    <dl>
      <template v-for="[name, value] in settings" :key="name">
        <dt>{{ name }}</dt>
        <dd>{{ value }}</dd>
      </template>
      <dt>上游地址</dt>
      <dd>
        <div v-for="target in candidate.targets" :key="target">{{ target }}</div>
        <span v-if="!candidate.targets.length">待填写</span>
      </dd>
    </dl>
  </section>
</template>

<style scoped>
.preview { border-radius: 6px; padding: 12px; background: var(--console-surface-muted); font-size: 13px; }
.preview dl { margin: 8px 0 0; display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 5px 12px; }
.preview dt { color: var(--console-muted); font-weight: 400; }
.preview dd { overflow-wrap: anywhere; margin: 0; }
</style>
