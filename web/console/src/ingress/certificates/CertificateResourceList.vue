<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Modal } from 'ant-design-vue'
import type { PublicCertificate } from './certificate-api'

const props = defineProps<{ certificates: PublicCertificate[]; busy: boolean; canManage: boolean }>()
const emit = defineEmits<{ refresh: []; edit: [certificate: PublicCertificate]; create: []; remove: [ids: string[]] }>()
const keyword = ref('')
const selected = ref(new Set<string>())
const visibleRows = computed(() => props.certificates.filter(item => [item.name, item.owner, ...item.domain_hosts]
  .join(' ').toLowerCase().includes(keyword.value.trim().toLowerCase())))
const selectedRows = computed(() => props.certificates.filter(item => selected.value.has(item.id)))
const allSelected = computed(() => visibleRows.value.length > 0 && visibleRows.value.every(item => selected.value.has(item.id)))

watch(() => props.certificates, rows => {
  const available = new Set(rows.map(row => row.id))
  for (const id of selected.value) if (!available.has(id)) selected.value.delete(id)
})

function selectAll(checked: boolean) {
  for (const row of visibleRows.value) {
    if (checked) selected.value.add(row.id)
    else selected.value.delete(row.id)
  }
}

function remove(ids: string[]) {
  if (!ids.length || props.busy) return
  const rows = props.certificates.filter(item => ids.includes(item.id))
  const occupied = rows.filter(item => item.domain_hosts.length)
  Modal.confirm({
    title: `删除 ${ids.length} 个证书资源？`,
    content: occupied.length
      ? `其中 ${occupied.length} 个证书仍关联域名。请先解除域名关联，服务端会拒绝占用中的证书删除。`
      : '删除后将无法从此资源查看历史证书，请确认已经完成备份。',
    centered: true, maskClosable: false, okText: '删除', cancelText: '取消', okType: 'danger',
    onOk: () => emit('remove', ids),
  })
}

const statusLabels: Record<PublicCertificate['status'], string> = {
  missing: '未配置', valid: '有效', expiring: '即将到期', expired: '已过期', running: '签发中', failed: '签发失败',
}
function statusLabel(status: PublicCertificate['status']) {
  return statusLabels[status]
}
</script>

<template>
  <section class="table-panel" aria-label="证书资源列表">
    <div class="tools">
      <a-input-search v-model:value="keyword" aria-label="搜索证书" placeholder="搜索证书名称、账号或域名" allow-clear />
      <a-button :loading="busy" @click="emit('refresh')">刷新</a-button>
      <a-button v-if="canManage" type="primary" :disabled="busy" @click="emit('create')">新建证书</a-button>
    </div>
    <div v-if="canManage && selectedRows.length" class="certificate-selection">
      <span aria-live="polite">已选 {{ selectedRows.length }} 个证书</span>
      <a-button danger type="primary" :disabled="busy" @click="remove(selectedRows.map(item => item.id))">批量删除</a-button>
      <a-button type="link" :disabled="busy" @click="selected.clear()">取消选择</a-button>
    </div>
    <business-table :data="visibleRows" :loading="busy" :custom-selection="canManage" :row-config="{ keyField: 'id' }" empty-text="暂无证书资源">
      <template v-if="canManage" #selection>
        <vxe-column width="48" align="center">
          <template #header><input type="checkbox" :checked="allSelected" :disabled="busy" aria-label="选择当前证书" @change="selectAll(($event.target as HTMLInputElement).checked)" /></template>
          <template #default="{ row }"><input type="checkbox" :checked="selected.has(row.id)" :disabled="busy" :aria-label="`选择证书 ${row.name}`" @change="selected.has(row.id) ? selected.delete(row.id) : selected.add(row.id)" /></template>
        </vxe-column>
      </template>
      <vxe-column title="证书名称" field="name" min-width="170" class-name="wrap-table-cell" />
      <vxe-column title="使用账号" field="owner" min-width="130" />
      <vxe-column title="来源" width="120"><template #default="{ row }">{{ row.source === 'acme' ? 'ACME 自动签发' : '手动上传' }}</template></vxe-column>
      <vxe-column title="关联域名" min-width="260" class-name="wrap-table-cell"><template #default="{ row }">{{ row.domain_hosts.join('、') }}</template></vxe-column>
      <vxe-column title="状态" width="110"><template #default="{ row }"><a-tag :color="row.status === 'valid' ? 'green' : row.status === 'expired' || row.status === 'failed' ? 'red' : undefined">{{ statusLabel(row.status) }}</a-tag></template></vxe-column>
      <vxe-column title="操作" width="150"><template #default="{ row }"><a-button v-if="canManage" type="link" size="small" :disabled="busy" @click="emit('edit', row)">编辑</a-button><a-button v-if="canManage" danger type="link" size="small" :disabled="busy" @click="remove([row.id])">删除</a-button></template></vxe-column>
    </business-table>
  </section>
</template>

<style scoped>
.certificate-selection { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-block: 8px; }
</style>
