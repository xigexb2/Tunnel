<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import ListPagination from '../../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../../lists/useListPage'
import type { PublicDomain, PublicDomainCertificate } from '../public-api'

const props = defineProps<{ domains: PublicDomain[]; busy: boolean; canManageDomains: boolean }>()
const emit = defineEmits<{
  add: []; edit: [row: PublicDomain]; certificate: [row: PublicDomain]; remove: [row: PublicDomain]
  removeMany: [rows: PublicDomain[]]; refresh: []
}>()
const keyword = ref('')
const certificateFilter = ref<string>()
const selected = ref(new Set<string>())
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
    && matchesKeyword(keyword.value, row.host, row.owner, row.certificate_name ?? '')),
  () => [keyword.value, certificateFilter.value],
)
const selectedRows = computed(() => props.domains.filter(row => selected.value.has(row.host)))
const allSelected = computed(() => visibleRows.value.length > 0 && visibleRows.value.every(row => selected.value.has(row.host)))

watch(() => props.domains, rows => {
  const hosts = new Set(rows.map(row => row.host))
  for (const host of selected.value) if (!hosts.has(host)) selected.value.delete(host)
})
watch([keyword, certificateFilter], () => selected.value.clear())

function selectAll(checked: boolean) {
  for (const row of visibleRows.value) {
    if (checked) selected.value.add(row.host)
    else selected.value.delete(row.host)
  }
}
</script>

<template>
  <section class="table-panel" aria-label="域名与证书列表">
    <div class="tools">
      <a-input-search v-model:value="keyword" aria-label="搜索域名" placeholder="搜索域名、账号或证书" allow-clear />
      <a-select v-model:value="certificateFilter" aria-label="按证书状态筛选" placeholder="全部证书状态" :options="stateOptions" allow-clear />
      <a-button :loading="busy" @click="emit('refresh')">刷新</a-button>
      <slot name="settings" />
      <a-button v-if="canManageDomains" type="primary" :disabled="busy" @click="emit('add')">添加域名</a-button>
    </div>
    <div v-if="canManageDomains && selectedRows.length" class="domain-selection">
      <span aria-live="polite">已选 {{ selectedRows.length }} 个域名</span>
      <a-button danger type="primary" :disabled="busy" @click="emit('removeMany', selectedRows)">批量删除</a-button>
      <a-button type="link" :disabled="busy" @click="selected.clear()">取消选择</a-button>
    </div>
    <business-table :data="visibleRows" :loading="busy" stripe empty-text="暂无域名" :custom-selection="canManageDomains" :first-row="(page - 1) * pageSize">
      <template v-if="canManageDomains" #selection>
        <vxe-column width="48" align="center">
          <template #header>
            <input type="checkbox" :checked="allSelected" :disabled="busy" aria-label="选择当前页全部域名"
              @change="selectAll(($event.target as HTMLInputElement).checked)" />
          </template>
          <template #default="{ row }">
            <input type="checkbox" :checked="selected.has(row.host)" :disabled="busy" :aria-label="`选择域名 ${row.host}`"
              @change="selected.has(row.host) ? selected.delete(row.host) : selected.add(row.host)" />
          </template>
        </vxe-column>
      </template>
      <vxe-column title="域名" field="host" min-width="180" class-name="wrap-table-cell" />
      <vxe-column title="使用账号" field="owner" min-width="128" class-name="wrap-table-cell" />
      <vxe-column title="证书" min-width="150" class-name="wrap-table-cell"><template #default="{ row }">
        <div>{{ row.certificate_name ?? (row.certificate_id ? '已关联证书' : '未关联证书') }}</div>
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

<style scoped>
.domain-selection { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-block: 8px; }
</style>
