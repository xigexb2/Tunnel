<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Modal } from 'ant-design-vue'
import RecordTime from '../../lists/RecordTime.vue'
import CertificateArchive from './CertificateArchive.vue'
import type { PublicCertificate } from './certificate-api'

const props = defineProps<{ certificates: PublicCertificate[]; busy: boolean; canManage: boolean }>()
const emit = defineEmits<{ refresh: []; edit: [certificate: PublicCertificate]; issuance: [certificate: PublicCertificate]; create: []; remove: [ids: string[]] }>()
const keyword = ref('')
const archive = ref<PublicCertificate>()
const selected = ref(new Set<string>())
const visibleRows = computed(() => props.certificates.filter(item => [item.name, item.owner]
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
  Modal.confirm({
    title: `删除 ${ids.length} 张SSL证书？`,
    content: '已被域名或路由使用的证书会由服务端拒绝删除。删除后将无法查看此SSL证书的历史版本，请确认已经完成备份。',
    centered: true, maskClosable: false, okText: '删除', cancelText: '取消', okType: 'danger',
    onOk: () => emit('remove', ids),
  })
}

const statuses: Record<PublicCertificate['status'], { label: string; color?: string }> = {
  missing: { label: '未配置' },
  configured: { label: '已配置待签发', color: 'blue' },
  queued: { label: '已排队', color: 'processing' },
  running: { label: '签发中', color: 'processing' },
  valid: { label: '有效', color: 'green' },
  expiring: { label: '即将到期', color: 'orange' },
  expired: { label: '已过期', color: 'red' },
  failed: { label: '签发失败', color: 'red' },
}
function statusTag(status: PublicCertificate['status']) {
  return statuses[status] ?? { label: '未知状态' }
}
</script>

<template>
  <section class="table-panel" aria-label="SSL证书列表">
    <div class="tools">
      <a-input-search v-model:value="keyword" aria-label="搜索证书" placeholder="搜索证书名称或账号" allow-clear />
      <a-button :loading="busy" @click="emit('refresh')">刷新</a-button>
      <a-button v-if="canManage" type="primary" :disabled="busy" @click="emit('create')">新建SSL证书</a-button>
    </div>
    <div v-if="canManage && selectedRows.length" class="certificate-selection">
      <span aria-live="polite">已选 {{ selectedRows.length }} 个证书</span>
      <a-button danger type="primary" :disabled="busy" @click="remove(selectedRows.map(item => item.id))">批量删除</a-button>
      <a-button type="link" :disabled="busy" @click="selected.clear()">取消选择</a-button>
    </div>
    <business-table :data="visibleRows" :loading="busy" :custom-selection="canManage" :row-config="{ keyField: 'id' }" empty-text="暂无SSL证书">
      <template v-if="canManage" #selection>
        <vxe-column width="48" align="center">
          <template #header><input type="checkbox" :checked="allSelected" :disabled="busy" aria-label="选择当前证书" @change="selectAll(($event.target as HTMLInputElement).checked)" /></template>
          <template #default="{ row }"><input type="checkbox" :checked="selected.has(row.id)" :disabled="busy" :aria-label="`选择证书 ${row.name}`" @change="selected.has(row.id) ? selected.delete(row.id) : selected.add(row.id)" /></template>
        </vxe-column>
      </template>
      <vxe-column title="证书名称" field="name" min-width="170" class-name="wrap-table-cell" />
      <vxe-column title="使用账号" field="owner" min-width="130" />
      <vxe-column title="来源" width="146"><template #default="{ row }">{{ row.source === 'acme' ? 'ACME 自动签发' : '手动上传' }}</template></vxe-column>
      <vxe-column title="可关联" width="100"><template #default="{ row }"><a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '允许' : '已禁用' }}</a-tag></template></vxe-column>
      <vxe-column title="状态" width="132">
        <template #default="{ row }"><a-tag :color="statusTag(row.status).color">{{ statusTag(row.status).label }}</a-tag></template>
      </vxe-column>
      <vxe-column title="证书有效期" field="expires_at" width="190">
        <template #default="{ row }"><RecordTime :seconds="row.expires_at" /></template>
      </vxe-column>
      <vxe-column title="续签时间" field="renewal_at" width="190">
        <template #default="{ row }"><RecordTime :seconds="row.renewal_at" /></template>
      </vxe-column>
      <vxe-column v-if="canManage" title="操作" width="275">
        <template #default="{ row }">
          <a-button type="link" size="small" :disabled="busy" @click="emit('issuance', row)">签发配置</a-button>
          <a-button v-if="row.downloadable && row.fingerprint" type="link" size="small"
            :disabled="busy || !!archive" @click="archive = row">下载证书</a-button>
          <a-button type="link" size="small" :disabled="busy" @click="emit('edit', row)">编辑</a-button>
          <a-button danger type="link" size="small" :disabled="busy" @click="remove([row.id])">删除</a-button>
        </template>
      </vxe-column>
    </business-table>
    <CertificateArchive v-if="canManage && archive" :certificate="archive"
      @close="archive = undefined" @refresh="emit('refresh')" />
  </section>
</template>

<style scoped>
.certificate-selection { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-block: 8px; }
</style>
