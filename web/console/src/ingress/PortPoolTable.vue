<script setup lang="ts">
import { computed, ref } from 'vue'
import { Checkbox, Tooltip, message } from 'ant-design-vue'
import { testPort, type PortEntry, type PortUsage } from './api'

const props = defineProps<{
  rows: PortEntry[]
  busy: boolean
  canManage: boolean
  firstRow: number
  selected: ReadonlySet<number>
}>()
const emit = defineEmits<{
  selectPort: [port: number, selected: boolean]
  selectPage: [selected: boolean]
  tested: [entry: PortEntry]
  testing: [active: boolean]
}>()

const testing = ref<number>()
const pageSelection = computed(() => props.rows.filter(row => props.selected.has(row.port)).length)
const allPageSelected = computed(() => props.rows.length > 0 && pageSelection.value === props.rows.length)
const usageLabels: Record<PortUsage, string> = {
  available: '可用', allocated: '已分配', used: '已使用', occupied: '已占用',
}
const usageColors: Record<PortUsage, string> = {
  available: 'default', allocated: 'blue', used: 'green', occupied: 'red',
}
const usageDescriptions: Record<PortUsage, string> = {
  available: '端口未分配，且当前可以绑定',
  allocated: '端口已分配到穿透业务，但当前尚未由 Tunnel 监听',
  used: '端口正在由 Tunnel 监听使用',
  occupied: '端口无法绑定，已被其他程序占用',
}

function protocolStatus(entry: PortEntry) {
  const tcp = `TCP ${usageLabels[entry.tcp_usage]}`
  return entry.udp_usage ? `${tcp} · UDP ${usageLabels[entry.udp_usage]}` : tcp
}

async function check(port: number) {
  if (testing.value !== undefined) return
  testing.value = port
  emit('testing', true)
  try {
    const entry = await testPort(port)
    emit('tested', entry)
    const detail = `端口 ${port} ${usageLabels[entry.usage]}（${protocolStatus(entry)}）`
    if (entry.usage === 'occupied') message.warning(detail)
    else if (entry.usage === 'allocated' || entry.usage === 'used') message.info(detail)
    else message.success(detail)
  } catch (reason) {
    message.error(reason instanceof Error ? reason.message : '端口测试失败，请重试')
  } finally {
    testing.value = undefined
    emit('testing', false)
  }
}
</script>

<template>
  <business-table auto-resize :data="rows" :loading="busy" :row-config="{ keyField: 'port' }" empty-text="暂无匹配的端口"
    custom-selection :first-row="firstRow">
    <template #selection>
      <vxe-column v-if="canManage" title="选择" width="66">
        <template #header>
          <Checkbox aria-label="选择当前页全部端口" :checked="allPageSelected" :disabled="busy || !rows.length"
            :indeterminate="pageSelection > 0 && !allPageSelected" @update:checked="emit('selectPage', Boolean($event))" />
        </template>
        <template #default="{ row }">
          <Checkbox :aria-label="`选择端口 ${row.port}`" :checked="selected.has(row.port)" :disabled="busy"
            @update:checked="emit('selectPort', row.port, Boolean($event))" />
        </template>
      </vxe-column>
    </template>
    <vxe-column title="端口" field="port" width="86" />
    <vxe-column field="group_name" title="端口组" min-width="130" />
    <vxe-column title="登记状态" width="105">
      <template #default="{ row }">
        <a-tag :color="row.enabled && row.group_enabled ? 'green' : 'default'">
          {{ !row.group_enabled ? '组已停用' : row.enabled ? '已启用' : '已停用' }}
        </a-tag>
      </template>
    </vxe-column>
    <vxe-column title="实际状态" width="112">
      <template #default="{ row }">
        <Tooltip :title="usageDescriptions[(row as PortEntry).usage]">
          <a-tag :color="usageColors[(row as PortEntry).usage]">{{ usageLabels[(row as PortEntry).usage] }}</a-tag>
        </Tooltip>
      </template>
    </vxe-column>
    <vxe-column title="TCP 状态" width="102">
      <template #default="{ row }">
        <a-tag :color="usageColors[(row as PortEntry).tcp_usage]">{{ usageLabels[(row as PortEntry).tcp_usage] }}</a-tag>
      </template>
    </vxe-column>
    <vxe-column title="UDP 状态" width="102">
      <template #default="{ row }">
        <a-tag v-if="row.udp_usage" :color="usageColors[row.udp_usage as PortUsage]">{{ usageLabels[row.udp_usage as PortUsage] }}</a-tag>
        <span v-else>—</span>
      </template>
    </vxe-column>
    <vxe-column title="操作" width="90">
      <template #default="{ row }">
        <a-button size="small" type="link" :loading="testing === row.port" :disabled="busy || (testing !== undefined && testing !== row.port)"
          :aria-label="`测试端口 ${row.port}`" @click="check(row.port)">测试</a-button>
      </template>
    </vxe-column>
  </business-table>
</template>
