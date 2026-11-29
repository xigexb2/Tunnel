<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { Pagination } from 'ant-design-vue'
import { api, type Account, type Device } from '../api'
import { dateTime, exportReport, reportPath, type Period, type Report, type ReportQuery } from './api'

const props = defineProps<{ accounts: Account[]; devices: Device[]; account: Account }>()
const shanghaiDate = new Intl.DateTimeFormat('sv-SE', { timeZone: 'Asia/Shanghai', dateStyle: 'short' })
const now = Date.now()
const day = 86_400_000
const filters = reactive({
  period: 'day' as Period,
  dimension: 'account' as ReportQuery['dimension'],
  source: 'relay' as ReportQuery['source'],
  owner: undefined as string | undefined,
  device: undefined as string | undefined,
  from: shanghaiDate.format(now - 6 * day),
  until: shanghaiDate.format(now),
})
const periods = [
  { label: '分钟', value: 'minute' }, { label: '小时', value: 'hour' },
  { label: '日', value: 'day' }, { label: '月', value: 'month' },
]
const dimensions = [{ label: '账号', value: 'account' }, { label: '设备', value: 'device' }]
const sources = [{ label: '服务端中继', value: 'relay' }, { label: '客户端直连', value: 'direct' }]
const ownerOptions = computed(() => props.accounts.map(row => ({ label: row.username, value: row.username })))
const deviceOptions = computed(() => props.devices.map(row => ({ label: row.label, value: row.id })))
const showDevices = computed(() => filters.dimension === 'device' && (!filters.owner || filters.owner === props.account.username))
const report = ref<Report>()
const lastQuery = ref<ReportQuery>()
const loading = ref(false)
const downloading = ref(false)
const error = ref('')
const page = ref(1)
const size = 40
const rows = computed(() => report.value?.rows ?? [])
const visible = computed(() => rows.value.slice((page.value - 1) * size, page.value * size))
const directReport = computed(() => lastQuery.value?.source === 'direct')
const number = new Intl.NumberFormat('zh-CN')
const formatCount = (value: string | null) => value === null ? '未收到' : number.format(BigInt(value))

function query(): ReportQuery {
  let from = Date.parse(filters.from + 'T00:00:00+08:00')
  const endOfDay = Date.parse(filters.until + 'T00:00:00+08:00')
  if (!Number.isFinite(from) || !Number.isFinite(endOfDay) || from > endOfDay) {
    throw new Error('请选择有效的开始与结束日期')
  }
  let until = endOfDay + day
  if (filters.period === 'month') {
    // 月度结果按上海月初存储，查询覆盖所选日期触及的完整月份
    from = Date.parse(filters.from.slice(0, 7) + '-01T00:00:00+08:00')
    const [year, month] = filters.until.split('-').map(Number)
    until = Date.UTC(year!, month!, 1) - 8 * 3_600_000
  }
  return {
    period: filters.period,
    dimension: filters.dimension,
    source: filters.source,
    owner: filters.owner,
    device: showDevices.value ? filters.device : undefined,
    from,
    until,
  }
}

async function load() {
  if (loading.value) return
  error.value = ''
  loading.value = true
  try {
    const submitted = query()
    report.value = await api<Report>(reportPath(submitted))
    lastQuery.value = submitted
    page.value = 1
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '报表查询失败'
  } finally {
    loading.value = false
  }
}

async function download() {
  if (!lastQuery.value || report.value?.truncated || downloading.value) return
  downloading.value = true
  error.value = ''
  try {
    await exportReport(lastQuery.value)
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '报表下载失败'
  } finally {
    downloading.value = false
  }
}

onMounted(load)
</script>

<template>
  <section class="table-panel" :aria-busy="loading">
    <a-alert v-if="error" :message="error" show-icon type="error" />
    <a-form :model="filters" class="filters" layout="vertical" @finish="load">
      <a-form-item label="统计维度">
        <a-select v-model:value="filters.dimension" aria-label="统计维度" :options="dimensions" />
      </a-form-item>
      <a-form-item label="流量来源">
        <a-select v-model:value="filters.source" aria-label="流量来源" :options="sources" />
      </a-form-item>
      <a-form-item label="统计周期">
        <a-select v-model:value="filters.period" aria-label="统计周期" :options="periods" />
      </a-form-item>
      <a-form-item v-if="account.role === 'admin'" label="账号">
        <a-select v-model:value="filters.owner" aria-label="筛选账号" :options="ownerOptions" placeholder="所有账号" allow-clear />
      </a-form-item>
      <a-form-item v-if="showDevices" label="设备">
        <a-select v-model:value="filters.device" aria-label="筛选设备" :options="deviceOptions" placeholder="所有设备" allow-clear show-search option-filter-prop="label" />
      </a-form-item>
      <a-form-item label="开始日期">
        <a-input v-model:value="filters.from" type="date" aria-label="开始日期" />
      </a-form-item>
      <a-form-item label="结束日期">
        <a-input v-model:value="filters.until" type="date" aria-label="结束日期" />
      </a-form-item>
      <a-space wrap class="buttons">
        <a-button html-type="submit" type="primary" :loading="loading">查询</a-button>
        <a-button :disabled="!lastQuery || report?.truncated || loading" :loading="downloading" @click="download">导出当前结果</a-button>
      </a-space>
    </a-form>
    <p class="summary" role="status">
      {{ rows.length }} 条记录 · 时区 {{ report?.timezone ?? 'Asia/Shanghai' }}
      <template v-if="lastQuery?.period === 'month'"> · 按日期范围覆盖的整月统计</template>
    </p>
    <a-alert v-if="report?.truncated" message="结果超过 5,000 条，请缩短时间范围或调整周期后导出。" type="warning" show-icon />
    <a-alert
      v-if="directReport"
      message="直连流量由访问端自报，按提供端设备归属，不用于计费或强制配额。未结算表示在该时间桶内建立、尚未收到完整收尾上报的连接。"
      type="info"
      show-icon
    />
    <vxe-table :data="visible" stripe empty-text="当前范围暂无流量记录">
      <vxe-column title="时间桶起点" min-width="180">
        <template #default="{ row }">{{ dateTime(row.bucket, report?.timezone) }}</template>
      </vxe-column>
      <vxe-column field="owner" title="账号" min-width="110" show-overflow />
      <vxe-column v-if="lastQuery?.dimension === 'device'" title="设备" min-width="180" show-overflow>
        <template #default="{ row }">{{ devices.find(device => device.id === row.device)?.label ?? row.device }}</template>
      </vxe-column>
      <vxe-column title="上行字节" min-width="120" align="right"><template #default="{ row }">{{ formatCount(row.bytes_up) }}</template></vxe-column>
      <vxe-column title="下行字节" min-width="120" align="right"><template #default="{ row }">{{ formatCount(row.bytes_down) }}</template></vxe-column>
      <vxe-column v-if="directReport" title="未结算连接" min-width="110" align="right">
        <template #default="{ row }">{{ formatCount(row.unsettled ?? null) }}</template>
      </vxe-column>
      <vxe-column v-if="!directReport" title="上行报文" min-width="105" align="right"><template #default="{ row }">{{ formatCount(row.datagrams_up) }}</template></vxe-column>
      <vxe-column v-if="!directReport" title="下行报文" min-width="105" align="right"><template #default="{ row }">{{ formatCount(row.datagrams_down) }}</template></vxe-column>
    </vxe-table>
    <Pagination v-if="rows.length > size" v-model:current="page" :page-size="size" :total="rows.length" :show-size-changer="false" />
  </section>
</template>

<style scoped>
.filters { display: grid; grid-template-columns: repeat(auto-fit, minmax(138px, 1fr)); gap: 0 12px; align-items: end; }
.buttons { margin-bottom: 24px; grid-column: span 2; }
.summary { color: #526173; margin: 0 0 10px; }
.ant-alert { margin-bottom: 12px; }
.ant-pagination { margin-top: 12px; }
@media (max-width: 500px) { .buttons { grid-column: auto; } }
</style>
