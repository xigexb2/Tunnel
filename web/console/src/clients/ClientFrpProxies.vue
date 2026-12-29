<!--
  展示当前 FRP 实例实际注册的代理及对外地址。
  author: xigexb
  data: 2026-12-12T13:37:33+08:00
  since: 0.0.2
-->
<script setup lang="ts">
import ListPagination from '../lists/ListPagination.vue'
import { useListPage } from '../lists/useListPage'
import { onMounted, onScopeDispose, ref } from 'vue'
import { api } from '../api'

const props = defineProps<{ clientId: string }>()
type Proxy = { name: string; proxy_type: string; remote_addr: string }
const rows = ref<Proxy[]>([])
const busy = ref(false)
const error = ref('')
const lifetime = new AbortController()

async function load() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    const path = '/clients/' + encodeURIComponent(props.clientId) + '/frp-proxies'
    rows.value = (await api<{ items: Proxy[] }>(path, 'GET', undefined, lifetime.signal)).items
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取 FRP 代理失败'
  } finally {
    busy.value = false
  }
}

onMounted(load)
onScopeDispose(() => lifetime.abort())
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => rows.value)
</script>

<template>
  <a-button :loading="busy" @click="load">刷新代理</a-button>
  <a-alert v-if="error" type="error" show-icon :message="error" />
  <business-table v-else :data="visibleRows" :first-row="(page - 1) * pageSize" :loading="busy" :row-config="{ keyField: 'name' }" custom-selection empty-text="暂无已注册的代理">
    <vxe-column field="name" title="代理名称" min-width="120" />
    <vxe-column field="proxy_type" title="类型" width="95" />
    <vxe-column title="远端地址" min-width="140">
      <template #default="{ row }">{{ row.remote_addr || '—' }}</template>
    </vxe-column>
  </business-table>
  <ListPagination v-if="!error && total > 10" :page="page" :page-size="pageSize" :total="total" @change="setPage" />
</template>
