<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { Modal, message } from 'ant-design-vue'
import type { Device, Mapping } from '../api'
import { exportVisitors, listVisitors, removeVisitor, saveVisitor, type VisitorAccess, type VisitorDraft } from './api'
import PrivateGrants from './PrivateGrants.vue'

const props = defineProps<{ canConfigure: boolean; devices: Device[]; mappings: Mapping[] }>()
const rows = ref<VisitorAccess[]>([])
const filter = ref('')
const busy = ref(false)
const error = ref('')
const formError = ref('')
const dialog = ref(false)
const editing = ref(false)
const exportDevice = ref<string>()
const draft = reactive<VisitorDraft>({ path: '', device: '', enabled: true, listen: null })
const visitors = computed(() => props.devices.filter(device => device.role === 'visitor')
  .map(device => ({ value: device.id, label: device.label })))
const routes = computed(() => props.mappings.filter(mapping => mapping.port == null)
  .map(mapping => ({ value: mapping.path, label: `${mapping.label} · ${mapping.path}` })))
const names = computed(() => new Map(props.devices.map(device => [device.id, device.label])))
const visible = computed(() => {
  const term = filter.value.trim().toLowerCase()
  return rows.value.filter(row => [row.path, row.label, names.value.get(row.device) ?? '', row.listen ?? '']
    .some(value => value.toLowerCase().includes(term)))
})

async function reload() {
  rows.value = await listVisitors()
}

async function run(action: () => Promise<void>, inForm = false) {
  if (busy.value) return
  busy.value = true
  const target = inForm ? formError : error
  target.value = ''
  try {
    await action()
  } catch (reason) {
    target.value = reason instanceof Error ? reason.message : '请求失败，请重试'
  } finally {
    busy.value = false
  }
}

function open(row?: VisitorAccess) {
  editing.value = row !== undefined
  Object.assign(draft, {
    path: row?.path ?? '', device: row?.device ?? '', enabled: row?.enabled ?? true, listen: row?.listen ?? null,
  })
  formError.value = ''
  dialog.value = true
}

function save() {
  return run(async () => {
    if (!draft.path || !draft.device) throw new Error('请选择映射和访问设备')
    await saveVisitor({ ...draft, listen: draft.listen?.trim() || null })
    dialog.value = false
    message.success('访问授权已保存')
    await reload()
  }, true)
}

function revoke(row: VisitorAccess) {
  Modal.confirm({
    title: `撤销「${names.value.get(row.device) ?? row.device}」的访问授权？`,
    content: `该设备将无法连接 ${row.path}，已建立的会话也会结束。`,
    okText: '撤销授权', okType: 'danger',
    onOk: () => run(async () => {
      if (row.primary) await saveVisitor({ path: row.path, device: row.device, listen: row.listen, enabled: false })
      else await removeVisitor(row)
      await reload()
      message.success('访问授权已撤销')
    }),
  })
}

function download() {
  const device = exportDevice.value
  if (!device) return
  return run(async () => {
    const data = await exportVisitors(device)
    if (!data.visitors.length) throw new Error('先为设备设置至少一个本地监听地址')
    const file = new Blob([JSON.stringify(data, null, 2) + '\n'], { type: 'application/json' })
    const url = URL.createObjectURL(file)
    const link = document.createElement('a')
    link.href = url
    link.download = 'visitors.json'
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  })
}

onMounted(() => run(reload))
</script>

<template>
  <section class="table-panel">
    <div class="tools visitors-tools">
      <a-input-search v-model:value="filter" aria-label="搜索访问者" placeholder="搜索映射、设备或监听地址" allow-clear />
      <a-button :loading="busy" @click="run(reload)">刷新</a-button>
      <a-button v-if="canConfigure" type="primary" :disabled="busy || !routes.length || !visitors.length" @click="open()">添加访问授权</a-button>
    </div>
    <div class="tools export-tools">
      <a-select v-model:value="exportDevice" :options="visitors" aria-label="导出配置的设备" placeholder="选择访问设备" allow-clear />
      <a-button :disabled="!exportDevice || busy" @click="download">下载配置片段</a-button>
      <span>将片段放在客户端配置目录并加入主配置的 includes 列表。</span>
    </div>
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <vxe-table :data="visible" :loading="busy" stripe empty-text="暂无访问授权">
      <vxe-column title="映射" min-width="175" show-overflow>
        <template #default="{ row }">{{ row.label }} <code>{{ row.path }}</code></template>
      </vxe-column>
      <vxe-column title="协议" width="100">
        <template #default="{ row }">{{ row.kind.toUpperCase() }}</template>
      </vxe-column>
      <vxe-column title="访问设备" min-width="150" show-overflow>
        <template #default="{ row }">{{ names.get(row.device) ?? row.device }}</template>
      </vxe-column>
      <vxe-column title="本地监听" min-width="155">
        <template #default="{ row }">{{ row.listen ?? '未配置' }}</template>
      </vxe-column>
      <vxe-column title="状态" min-width="130">
        <template #default="{ row }">
          <a-tag :color="row.enabled && row.mapping_enabled ? 'green' : 'default'">
            {{ !row.enabled ? '授权已停用' : row.mapping_enabled ? '已授权' : '映射已停用' }}
          </a-tag>
        </template>
      </vxe-column>
      <vxe-column v-if="canConfigure" title="操作" min-width="150">
        <template #default="{ row }">
          <a-button type="link" :disabled="busy" @click="open(row)">编辑</a-button>
          <a-button v-if="row.enabled || !row.primary" type="link" danger :disabled="busy" @click="revoke(row)">撤销</a-button>
        </template>
      </vxe-column>
    </vxe-table>
    <a-modal v-model:open="dialog" :title="editing ? '编辑访问授权' : '添加访问授权'" :confirm-loading="busy" @ok="save">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-form layout="vertical" :model="draft" @finish="save">
        <a-form-item label="映射" name="path" required>
          <a-select v-model:value="draft.path" :options="routes" :disabled="editing" placeholder="选择映射" />
        </a-form-item>
        <a-form-item label="访问设备" name="device" required>
          <a-select v-model:value="draft.device" :options="visitors" :disabled="editing" placeholder="选择访问设备" />
        </a-form-item>
        <a-form-item label="本地监听地址" name="listen" extra="回环地址与端口。配置片段只包含填写了此地址的授权。">
          <a-input :value="draft.listen ?? ''" placeholder="127.0.0.1:18080" @update:value="draft.listen = $event || null" />
        </a-form-item>
        <a-form-item label="允许访问" name="enabled"><a-switch v-model:checked="draft.enabled" /></a-form-item>
      </a-form>
    </a-modal>
    <PrivateGrants :can-configure="canConfigure" :devices="devices" :mappings="mappings" />
  </section>
</template>

<style scoped>
.visitors-tools, .export-tools { display: flex; align-items: center; flex-wrap: wrap; gap: 0.625rem; }
.visitors-tools :deep(.ant-input-search), .export-tools :deep(.ant-select) { width: min(100%, 20rem); }
.export-tools span { font-size: 0.875rem; }
</style>
