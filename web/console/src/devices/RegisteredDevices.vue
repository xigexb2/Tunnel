<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { Device } from '../api'
import { useCompactContent } from '../layout/useCompactContent'
import { useConsole } from '../store'
import DeviceDeleteDialog from './DeviceDeleteDialog.vue'
import DeviceKeyDialog from './DeviceKeyDialog.vue'

defineProps<{ devices: Device[]; busy: boolean }>()
const emit = defineEmits<{
  runtime: [device: Device]
  bandwidth: [device: Device]
  rotation: [device: Device]
  access: [device: Device]
  extensions: [device: Device]
  logs: [device: Device]
  changed: []
}>()

const state = useConsole()
const compact = useCompactContent()
const canDelete = computed(() => state.can('devices.delete'))
const canViewKey = computed(() => state.can('devices.key'))
const canRotate = computed(() => state.can('page.rotation'))
const canReadLogs = computed(() => state.can('devices.logs'))
const selected = ref<Device>()
const keyDevice = ref<Device>()
const empty = '注册第一个设备后即可创建映射'

// 项目、账号或权限变化后，确认窗口必须重新选择设备
watch([() => state.project, () => state.account?.username, canDelete], () => { selected.value = undefined })
watch([() => state.project, () => state.account?.username, canViewKey], () => { keyDevice.value = undefined })
</script>

<template>
  <section class="table-panel" aria-label="注册设备">
    <template v-if="compact">
      <ul v-if="devices.length" class="compact-list">
        <li v-for="row in devices" :key="row.id" class="compact-card">
          <div class="compact-card__header">
            <h2 class="compact-card__title">{{ row.label }}</h2>
            <a-button type="link" size="small" :aria-label="`查看 ${row.label} 运行状态`" @click="emit('runtime', row)">
              <a-tag :color="row.online ? 'green' : undefined">{{ row.online ? '在线' : '离线' }}</a-tag>
            </a-button>
          </div>
          <p class="compact-card__description">{{ row.role === 'provider' ? '提供端' : '访问端' }} · <code>{{ row.id }}</code></p>
          <div class="compact-card__actions">
            <a-button type="link" @click="emit('access', row)">接入管理</a-button>
            <a-button v-if="canViewKey" type="link" :aria-label="`查看设备 key · ${row.label}`"
              @click="keyDevice = row">查看设备 key</a-button>
            <a-button v-if="row.role === 'provider'" type="link" @click="emit('bandwidth', row)">默认限速</a-button>
            <a-button v-if="canRotate" type="link" @click="emit('rotation', row)">查看证书</a-button>
            <a-button type="link" @click="emit('extensions', row)">插件与虚拟网络</a-button>
            <a-button v-if="canReadLogs" type="link" @click="emit('logs', row)">设备日志</a-button>
            <a-button v-if="canDelete" type="link" danger :disabled="busy"
              :aria-label="`删除设备 ${row.label}`" @click="selected = row">删除设备</a-button>
          </div>
        </li>
      </ul>
      <p v-else class="compact-empty">{{ empty }}</p>
    </template>
    <vxe-table v-else :data="devices" stripe :row-config="{ keyField: 'id' }" :empty-text="empty">
      <vxe-column field="label" title="设备名称" min-width="140" />
      <vxe-column field="id" title="设备 ID" min-width="220" show-overflow />
      <vxe-column title="角色" width="100">
        <template #default="{ row }">{{ row.role === 'provider' ? '提供端' : '访问端' }}</template>
      </vxe-column>
      <vxe-column title="连接" width="94">
        <template #default="{ row }">
          <a-button type="link" :aria-label="`查看 ${row.label} 运行状态`" @click="emit('runtime', row)">
            <a-tag :color="row.online ? 'green' : undefined">{{ row.online ? '在线' : '离线' }}</a-tag>
          </a-button>
        </template>
      </vxe-column>
      <vxe-column title="流量限速" width="120">
        <template #default="{ row }">
          <a-button v-if="row.role === 'provider'" type="link" @click="emit('bandwidth', row)">默认限速</a-button>
          <span v-else>—</span>
        </template>
      </vxe-column>
      <vxe-column v-if="canRotate" title="证书" width="140">
        <template #default="{ row }"><a-button type="link" @click="emit('rotation', row)">查看证书</a-button></template>
      </vxe-column>
      <vxe-column title="接入" width="115">
        <template #default="{ row }"><a-button type="link" @click="emit('access', row)">接入管理</a-button></template>
      </vxe-column>
      <vxe-column v-if="canViewKey" title="设备 key" width="130">
        <template #default="{ row }">
          <a-button type="link" :aria-label="`查看设备 key · ${row.label}`"
            @click="keyDevice = row">查看设备 key</a-button>
        </template>
      </vxe-column>
      <vxe-column title="扩展" width="140">
        <template #default="{ row }"><a-button type="link" @click="emit('extensions', row)">插件与虚拟网络</a-button></template>
      </vxe-column>
      <vxe-column v-if="canReadLogs" title="日志" width="96">
        <template #default="{ row }"><a-button type="link" @click="emit('logs', row)">设备日志</a-button></template>
      </vxe-column>
      <vxe-column v-if="canDelete" title="操作" width="112" fixed="right">
        <template #default="{ row }">
          <a-button type="link" danger :disabled="busy"
            :aria-label="`删除设备 ${row.label}`" @click="selected = row">删除设备</a-button>
        </template>
      </vxe-column>
    </vxe-table>
    <DeviceDeleteDialog v-if="selected && canDelete" :key="selected.id" :device="selected"
      @changed="emit('changed')" @close="selected = undefined" />
    <DeviceKeyDialog v-if="keyDevice && canViewKey" :key="keyDevice.id" :device="keyDevice"
      @close="keyDevice = undefined" />
  </section>
</template>
