<script setup lang="ts">
import { ref } from 'vue'
import ListPagination from '../../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../../lists/useListPage'
import type { PublicDomain, PublicDomainCertificate } from '../public-api'

const props = defineProps<{ domains: PublicDomain[]; busy: boolean; canManageDomains: boolean }>()
const emit = defineEmits<{ add: []; edit: [row: PublicDomain]; certificate: [row: PublicDomain]; remove: [row: PublicDomain]; refresh: [] }>()
const keyword = ref('')
const certificateFilter = ref<string>()
const day = 86_400
const date = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium' })
const states = {
  missing: { label: '未配置', color: undefined },
  valid: { label: '有效', color: 'green' },
  expiring: { label: '即将到期', color: 'orange' },
  expired: { label: '已过期', color: 'red' },
}
const stateOptions = Object.entries(states).map(([value, { label }]) => ({ value, label }))
function certificateState(certificate?: PublicDomainCertificate | null): keyof typeof states {
  if (!certificate) return 'missing'
  const remaining = certificate.expires_at - Date.now() / 1000
  return remaining <= 0 ? 'expired' : remaining <= 14 * day ? 'expiring' : 'valid'
}
function expiry(certificate?: PublicDomainCertificate | null) {
  return certificate ? date.format(certificate.expires_at * 1000) : '—'
}
const { page, pageSize, total, visibleRows, setPage } = useListPage(
  () => props.domains.filter(row => (!certificateFilter.value || certificateState(row.certificate) === certificateFilter.value)
    && matchesKeyword(keyword.value, row.host, row.owner)), () => [keyword.value, certificateFilter.value])
</script>

<template>
  <section class="table-panel" aria-label="域名与证书列表">
    <div class="tools">
      <a-input-search v-model:value="keyword" aria-label="搜索域名" placeholder="搜索域名或使用账号" allow-clear />
      <a-select v-model:value="certificateFilter" aria-label="按证书状态筛选" placeholder="全部证书状态" :options="stateOptions" allow-clear />
      <a-button :loading="busy" @click="emit('refresh')">刷新</a-button>
      <slot name="settings" />
      <a-button v-if="canManageDomains" type="primary" :disabled="busy" @click="emit('add')">添加域名</a-button>
    </div>
    <business-table :data="visibleRows" :loading="busy" stripe empty-text="暂无域名" :first-row="(page - 1) * pageSize">
      <vxe-column title="域名" field="host" min-width="180" class-name="wrap-table-cell" />
      <vxe-column title="使用账号" field="owner" min-width="128" class-name="wrap-table-cell" />
      <vxe-column title="证书" width="118"><template #default="{ row }">
        <a-tag :color="states[certificateState(row.certificate)].color">{{ states[certificateState(row.certificate)].label }}</a-tag>
      </template></vxe-column>
      <vxe-column title="证书到期" min-width="120"><template #default="{ row }">{{ expiry(row.certificate) }}</template></vxe-column>
      <vxe-column title="操作" :width="canManageDomains ? 208 : 105"><template #default="{ row }">
        <a-button type="link" size="small" :disabled="busy" @click="emit('certificate', row)">
          {{ canManageDomains ? '管理证书' : '查看证书' }}
        </a-button>
        <a-button v-if="canManageDomains" type="link" size="small" :disabled="busy" @click="emit('edit', row)">编辑</a-button>
        <a-button v-if="canManageDomains" danger type="link" size="small" :disabled="busy" @click="emit('remove', row)">删除</a-button>
      </template></vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
  </section>
</template>
