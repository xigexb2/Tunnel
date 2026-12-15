<script setup lang="ts">
import { computed, ref, shallowRef, useId, watch } from 'vue'
import type { PublicRouteConfig } from '../public-api'

const props = defineProps<{ config: PublicRouteConfig }>()
const emit = defineEmits<{ close: [] }>()
const id = useId()
const format = ref<'nginx' | 'pingora'>('nginx')
const formats = [{ value: 'nginx', label: 'Nginx' }, { value: 'pingora', label: 'Pingora YAML' }]
const result = shallowRef<{ content: string; warnings: string[] }>()
const error = ref('')
const status = ref('')
const copying = ref(false)
const preview = ref<HTMLTextAreaElement>()
const filename = computed(() => {
  const host = props.config.host.replace(/[^a-z0-9.-]/gi, '_').slice(0, 120)
  return 'tunnel-' + host + '-' + props.config.listen_port + (format.value === 'nginx' ? '.conf' : '.yaml')
})

// 切换格式时取消旧结果，防止异步模块加载顺序改变最终下载内容。
watch([format, () => props.config], async ([type, config], _, onCleanup) => {
  let active = true
  onCleanup(() => { active = false })
  status.value = error.value = ''
  result.value = undefined
  try {
    const output = type === 'nginx' ? (await import('./exportNginx')).exportNginx(config)
      : (await import('./pingora')).exportPingora(config)
    if (active) result.value = output
  } catch (reason) {
    if (active) error.value = reason instanceof Error ? reason.message : '配置生成失败，请检查路由。'
  }
}, { immediate: true })

async function copy() {
  const current = result.value
  if (!current || copying.value) return
  copying.value = true
  try {
    await navigator.clipboard.writeText(current.content)
    if (current === result.value) status.value = '已复制配置。'
  } catch {
    if (current === result.value) {
      preview.value?.select()
      status.value = '无法自动复制，已选中配置，请手动复制。'
    }
  } finally {
    copying.value = false
  }
}

function download() {
  if (!result.value) return
  const url = URL.createObjectURL(new Blob([result.value.content], { type: 'text/plain;charset=utf-8' }))
  try {
    const link = document.createElement('a')
    link.href = url
    link.download = filename.value
    link.click()
    status.value = '已请求下载 ' + filename.value
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
}
</script>

<template>
  <a-modal open title="导出路由配置" :width="720" centered @cancel="emit('close')">
    <div class="export-panel">
      <div class="format">
        <label :for="id + '-format'">导出格式</label>
        <a-select :id="id + '-format'" v-model:value="format" :options="formats" />
      </div>
      <p>入口证书与私钥由「域名与证书」管理。导出文件不含私钥，请在目标环境配置证书。</p>
      <p v-if="error" role="alert" class="error">{{ error }}</p>
      <template v-else-if="result">
        <section v-if="result.warnings.length" class="warnings">
          <strong>需要手动核对</strong>
          <ul>
            <li v-for="(warning, index) in result.warnings" :key="index">{{ warning }}</li>
          </ul>
        </section>
        <label :for="id + '-preview'">{{ filename }}</label>
        <textarea :id="id + '-preview'" ref="preview" :value="result.content" readonly aria-label="导出内容预览"
          spellcheck="false" wrap="off" rows="14" />
      </template>
      <p v-else role="status">正在生成配置…</p>
      <p v-if="status" role="status">{{ status }}</p>
    </div>
    <template #footer>
      <div class="actions">
        <a-button @click="emit('close')">关闭</a-button>
        <a-button :disabled="!result" :loading="copying" @click="copy">复制配置</a-button>
        <a-button type="primary" :disabled="!result" @click="download">下载文件</a-button>
      </div>
    </template>
  </a-modal>
</template>

<style scoped>
.export-panel { display: grid; grid-template-columns: minmax(0, 1fr); gap: 12px; max-height: 65dvh; overflow: auto; overflow-wrap: anywhere; }
.format, .actions { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.actions { justify-content: flex-end; }
.actions :deep(.ant-btn) { margin: 0; }
.format :deep(.ant-select) { min-width: 160px; }
p { margin: 0; color: var(--console-muted); }
.error { color: var(--console-danger); }
.warnings { padding: 10px 12px; color: var(--console-warning); background: var(--console-warning-bg); border-radius: 6px; }
.warnings ul { margin: 4px 0 0; padding-left: 18px; }
textarea { width: 100%; color: var(--console-text); background: var(--console-surface-muted); font: 13px/20px monospace;
  padding: 10px; border: 1px solid var(--console-control-border); border-radius: 6px; resize: vertical; }
textarea:focus-visible { outline: 2px solid var(--console-focus); }
</style>
