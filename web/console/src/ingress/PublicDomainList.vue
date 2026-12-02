<script setup lang="ts">
import { ref } from 'vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import type { PublicDomain } from './public-api'

const props = defineProps<{ domains: PublicDomain[]; busy: boolean; canManageDomains: boolean }>()
const emit = defineEmits<{ add: []; remove: [row: PublicDomain] }>()
const keyword = ref('')
const { page, pageSize, total, visibleRows, setPage } = useListPage(
  () => props.domains.filter(row => matchesKeyword(keyword.value, row.host, row.owner)), () => keyword.value)
</script>

<template>
  <section class="table-panel">
    <div class="toolbar">
      <h2>域名授权</h2>
      <a-button v-if="canManageDomains" :disabled="busy" @click="emit('add')">分配域名</a-button>
    </div>
    <div class="tools">
      <a-input-search v-model:value="keyword" aria-label="搜索域名授权" placeholder="搜索域名或使用账号" allow-clear />
    </div>
    <vxe-table :data="visibleRows" stripe max-height="420" empty-text="尚未分配公网域名">
      <vxe-column title="域名" field="host" min-width="230" />
      <vxe-column title="使用账号" field="owner" width="170" />
      <vxe-column v-if="canManageDomains" title="操作" width="105"><template #default="{ row }">
        <a-button danger type="link" size="small" :disabled="busy" @click="emit('remove', row)">删除</a-button>
      </template></vxe-column>
    </vxe-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
  </section>
</template>

<style scoped>
.toolbar { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; margin-bottom: 12px; }
.toolbar h2 { margin: 0; font-size: 16px; }
</style>
