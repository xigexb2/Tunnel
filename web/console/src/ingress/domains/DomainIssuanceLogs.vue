<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import { Checkbox } from 'ant-design-vue'
import ListPagination from '../../lists/ListPagination.vue'
import { useListPage } from '../../lists/useListPage'
import { readIssuanceLogs, resultOptions, type IssuanceRecord } from './issuance-log'

const props = defineProps<{ host: string; active: boolean; pending: boolean }>()
const emit = defineEmits<{ issued: [] }>()
const rows = shallowRef<IssuanceRecord[]>([])
const filter = ref<IssuanceRecord['status']>()
const warningsOnly = ref(false)
const warningCount = computed(() => rows.value.filter(row => row.warning).length)
const running = computed(() => rows.value.some(row => row.status === 'running'))
const polling = computed(() => props.pending || running.value)
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => rows.value.filter(row =>
  (!filter.value || row.status === filter.value) && (!warningsOnly.value || row.warning)),
  () => [filter.value, warningsOnly.value, props.host])
const refresh = ref(0)
const loading = ref(false)
const error = ref(false)
const loaded = ref(false)

watch([() => props.active, () => props.host, refresh, () => props.pending], ([active, host], _, cleanup) => {
  if (!active) return
  const request = new AbortController()
  let timer: number | undefined
  cleanup(() => {
    request.abort()
    window.clearTimeout(timer)
  })
  async function load(background: boolean) {
    if (!background) loading.value = true
    try {
      const next = await readIssuanceLogs(host, request.signal)
      if (request.signal.aborted) return
      if (running.value && next.some(item => item.status === 'issued'
        && !rows.value.some(row => row.status === 'issued' && row.started === item.started))) emit('issued')
      rows.value = next
      loaded.value = true
      error.value = false
      if (polling.value) timer = window.setTimeout(() => void load(true), 5000)
    } catch {
      if (request.signal.aborted) return
      // 访问权限可能已变更，失败时连同清理异常数量一起清空。
      rows.value = []
      loaded.value = false
      error.value = true
    } finally {
      if (!request.signal.aborted) loading.value = false
    }
  }
  void load(false)
}, { immediate: true })
</script>

<template>
  <section class="issuance-logs" aria-label="签发日志" :aria-busy="loading">
    <div class="filters">
      <a-select v-model:value="filter" :options="resultOptions" aria-label="筛选签发结果" placeholder="全部结果" allow-clear />
      <Checkbox v-model:checked="warningsOnly">只看 TXT 清理异常（{{ warningCount }}）</Checkbox>
      <a-button :loading="loading" @click="refresh++">刷新日志</a-button>
    </div>
    <p class="hint" role="status">最近 50 次签发，按开始时间倒序排列。{{ polling && !error ? '任务处理中，每 5 秒刷新。' : '' }}</p>
    <a-alert v-if="error" type="error" show-icon message="签发日志加载失败，请刷新重试。" />
    <a-spin v-else-if="loading && !loaded" />
    <template v-else-if="loaded">
      <a-alert v-if="visibleRows.some(row => row.warning)" type="warning" show-icon
        message="请在 DNS 服务商处核对本次订单的 TXT 记录。仅清理确认属于本次验证的记录，保留同名的其他记录。" />
      <p v-if="!visibleRows.length" class="compact-empty">
        {{ rows.length ? '暂无符合条件的记录' : pending ? '任务已排期，开始签发后将显示日志。' : '暂无签发记录' }}
      </p>
      <details v-for="(row, index) in visibleRows" :key="row.started + '-' + index">
        <summary>
          <span>{{ row.started }}</span>
          <a-tag :color="row.outcome.color">{{ row.outcome.label }}</a-tag>
          <span>{{ row.stage }}</span>
          <span v-if="row.warning" class="warning">{{ row.warning }}</span>
        </summary>
        <div class="detail">
          <dl class="compact-card__facts">
            <div><dt>签发机构</dt><dd>{{ row.issuer }}</dd></div>
            <div><dt>验证方式</dt><dd>{{ row.provider }}</dd></div>
            <div><dt>域名数量</dt><dd>{{ row.domains }}</dd></div>
            <div><dt>私钥算法</dt><dd>{{ row.algorithm }}</dd></div>
            <div><dt>结束时间</dt><dd>{{ row.finished }}</dd></div>
            <div><dt>下次尝试</dt><dd>{{ row.retry }}</dd></div>
            <div><dt>TXT 记录</dt><dd :class="{ warning: row.warning }">{{ row.cleanup }}</dd></div>
          </dl>
          <p v-if="row.reason" class="reason">{{ row.reason }}</p>
        </div>
      </details>
      <ListPagination v-if="rows.length" :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    </template>
  </section>
</template>

<style scoped>
.issuance-logs { display: grid; grid-template-columns: minmax(0, 1fr); gap: 10px; }
.filters { display: flex; align-items: center; gap: 10px 14px; flex-wrap: wrap; }
.filters :deep(.ant-select) { min-width: 132px; }
.filters :deep(.ant-btn) { margin-inline-start: auto; }
.hint { color: var(--console-muted); margin: 0 0 4px; }
details { border: 1px solid var(--console-border); border-radius: 8px; }
summary { padding: 12px; cursor: pointer; line-height: 26px; }
summary > span { display: inline-block; margin-inline-end: 8px; }
.detail { padding: 12px; border-block-start: 1px solid var(--console-border); }
dl { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); margin: 0; gap: 12px; }
dd { margin: 3px 0 0; overflow-wrap: anywhere; }
.warning { color: var(--console-warning); }
.reason { margin: 12px 0 0; }
@media (max-width: 480px) {
  .filters :deep(.ant-checkbox-wrapper) { order: 3; width: 100%; }
  summary > span:first-child { width: calc(100% - 32px); }
}
</style>
