<script setup lang="ts">
import ListPagination from '../../lists/ListPagination.vue'
import { useListPage } from '../../lists/useListPage'
import { formatLatency } from '../../display/quantities'
import { computed } from 'vue'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { proxyAddress, proxyCountry, proxyQuality, type DownloadProxy } from './api'

const props = defineProps<{ row: DownloadProxy }>()
const emit = defineEmits<{ close: [] }>()
const checks = computed(() => props.row.report?.checks ?? [])
const passed = computed(() => checks.value.filter(check => check.ok).length)
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => checks.value)
</script>

<template>
  <BusinessDrawer title="代理质量检测报告" @close="emit('close')">
    <a-descriptions bordered :column="{ xs: 1, sm: 2 }" size="small">
      <a-descriptions-item label="代理">{{ row.name }}</a-descriptions-item>
      <a-descriptions-item label="地址"><code>{{ proxyAddress(row) }}</code></a-descriptions-item>
      <a-descriptions-item label="通过">{{ passed }} / {{ checks.length }}</a-descriptions-item>
      <a-descriptions-item label="连接耗时">{{ formatLatency(row.latency_ms) }}</a-descriptions-item>
      <a-descriptions-item v-if="row.report?.quality" label="等级">{{ proxyQuality(row.report.quality) }}</a-descriptions-item>
      <a-descriptions-item v-if="row.report?.exit_ip" label="出口 IP">{{ row.report.exit_ip }}</a-descriptions-item>
      <a-descriptions-item v-if="row.report?.country_code" label="出口地区">{{ proxyCountry(row.report.country_code) }}</a-descriptions-item>
    </a-descriptions>
    <business-table class="checks" :data="visibleRows" :first-row="(page - 1) * pageSize" empty-text="暂无检测结果" custom-selection>
      <vxe-column field="name" title="检测项" min-width="110" />
      <vxe-column title="状态" width="75"><template #default="{ row: check }">
        <a-tag :color="check.ok ? 'green' : 'red'">{{ check.ok ? '通过' : '失败' }}</a-tag>
      </template></vxe-column>
      <vxe-column title="延迟" width="90"><template #default="{ row: check }">
        {{ formatLatency(check.latency_ms) }}
      </template></vxe-column>
      <vxe-column field="message" title="说明" min-width="130" class-name="wrap-table-cell" />
    </business-table>
    <ListPagination v-if="total > 10" :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <template #footer><a-button @click="emit('close')">关闭</a-button></template>
  </BusinessDrawer>
</template>

<style scoped>
.checks { margin-block-start: 16px; }
</style>
