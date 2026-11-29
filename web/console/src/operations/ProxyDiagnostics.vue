<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import type { Device } from '../api'
import { loadDiagnostics, type ProxyDiagnostic } from './api'

const props = defineProps<{ devices: Device[] }>()
const rows = ref<ProxyDiagnostic[]>([])
const filter = ref('')
const busy = ref(false)
const error = ref('')
const checked = ref('')
const labels: Record<string, [string, string]> = {
  disabled: ['已停用', 'default'],
  listen_unavailable: ['监听未就绪', 'red'],
  provider_offline: ['提供端离线', 'orange'],
  provider_unsupported: ['提供端版本不支持', 'orange'],
  visitor_required: ['缺少访问授权', 'orange'],
  active: ['正在转发', 'green'],
  past_failures: ['曾有连接失败', 'orange'],
  ready: ['就绪', 'green'],
}
const names = computed(() => new Map(props.devices.map(device => [device.id, device.label])))
const visible = computed(() => {
  const term = filter.value.trim().toLowerCase()
  return rows.value.filter(row => [row.path, row.label, row.target, names.value.get(row.provider) ?? '']
    .some(value => value.toLowerCase().includes(term)))
})

async function refresh() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    rows.value = await loadDiagnostics()
    checked.value = new Date().toLocaleTimeString('zh-CN')
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '获取诊断失败'
  } finally {
    busy.value = false
  }
}

onMounted(refresh)
</script>

<template>
  <section class="table-panel">
    <div class="tools diagnostics-tools">
      <a-input-search v-model:value="filter" aria-label="筛选诊断" placeholder="搜索映射、目标或提供端" allow-clear />
      <a-button :loading="busy" @click="refresh">刷新诊断</a-button>
      <span v-if="checked" class="checked" aria-live="polite">更新于 {{ checked }}</span>
    </div>
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <vxe-table :data="visible" :loading="busy" stripe :row-config="{ keyField: 'path' }" empty-text="暂无映射诊断">
      <vxe-column title="映射" min-width="150" show-overflow>
        <template #default="{ row }">{{ row.label }} <code>{{ row.port ?? row.path }}</code></template>
      </vxe-column>
      <vxe-column title="提供端 / 目标" min-width="195" show-overflow>
        <template #default="{ row }">{{ names.get(row.provider) ?? row.provider }} / {{ row.target }}</template>
      </vxe-column>
      <vxe-column title="状态" min-width="135">
        <template #default="{ row }"><a-tag :color="labels[row.state]?.[1]">{{ labels[row.state]?.[0] ?? row.state }}</a-tag></template>
      </vxe-column>
      <vxe-column title="连接（活跃 / 成功 / 失败）" min-width="193">
        <template #default="{ row }">{{ row.active }} / {{ row.established }} / {{ row.failed }}</template>
      </vxe-column>
      <vxe-column title="诊断详情" min-width="250" show-overflow>
        <template #default="{ row }">
          <span>{{ row.detail }}</span>
          <div v-if="row.p2p" class="checked">
            <template v-if="!row.p2p.enabled">未启用 UDP 探测，使用中继</template>
            <template v-else-if="!row.p2p.provider_ready">提供端直连能力未就绪，可用时走中继</template>
            <template v-else>直连活跃 {{ row.p2p.active }}，成功 {{ row.p2p.established }}，协商失败 {{ row.p2p.failed }}</template>
          </div>
        </template>
      </vxe-column>
    </vxe-table>
  </section>
</template>

<style scoped>
.diagnostics-tools { display: flex; align-items: center; flex-wrap: wrap; gap: 0.625rem; }
.diagnostics-tools :deep(.ant-input-search) { width: min(100%, 21rem); }
.checked { color: var(--muted, #59677b); font-size: 0.875rem; }
</style>
