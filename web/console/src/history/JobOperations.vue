<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { Checkbox, message, TabPane, Tabs } from 'ant-design-vue'
import { api, ApiError } from '../api'
import { formatDuration } from '../display/quantities'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { useConsole } from '../store'
import { dateTime, jobName, jobRunElapsed, jobRunStatus, jobRunTrigger, type Job, type JobRun } from './api'
import HistoryRecords from './HistoryRecords.vue'
import HistoryTimestamp from './HistoryTimestamp.vue'
import JobRunRecords from './JobRunRecords.vue'

const jobs = ref<Job[]>([])
const consoleState = useConsole()
const canManage = computed(() => consoleState.can('jobs.manage'))
const runs = ref<InstanceType<typeof JobRunRecords>>()
const jobRuns = ref<InstanceType<typeof JobRunRecords>>()
const busy = ref(false)
const testing = ref(false)
const editing = ref<Job>()
const executing = ref<Job>()
const detail = ref<JobRun>()
const error = ref('')
const formError = ref('')
const preview = ref<number[]>()
const draft = reactive({ enabled: false, cron: '', timezone: '' })
const scheduleValues = computed(() => ({ cron: draft.cron.trim(), timezone: draft.timezone.trim() }))
const dirty = computed(() => {
  const job = editing.value
  return Boolean(job && (draft.enabled !== Boolean(job.enabled) || scheduleValues.value.cron !== job.cron.trim()
    || scheduleValues.value.timezone !== job.timezone.trim()))
})
const keyword = ref('')
const scheduleStatus = ref<string>()
const jobPage = useListPage(() => jobs.value.filter(row => {
  const status = row.enabled ? '已启用' : '已停用'
  return (!scheduleStatus.value || status === scheduleStatus.value)
    && matchesKeyword(keyword.value, row.id, jobName(row.id), row.cron, row.timezone, status, dateTime(row.next_at, row.timezone))
}), () => [keyword.value, scheduleStatus.value])
const { page: plansPage, pageSize: plansSize, total: plansTotal, visibleRows: visibleJobs, setPage: setPlansPage } = jobPage
const selectedTab = ref('schedule')

async function refresh() {
  jobs.value = await api<Job[]>('/jobs')
}

async function perform(action: () => Promise<void>, target = error) {
  if (busy.value || testing.value) return
  busy.value = true
  target.value = ''
  try {
    await action()
  } catch (reason) {
    target.value = reason instanceof ApiError ? reason.message : '任务操作未完成，请稍后重试'
  } finally {
    busy.value = false
  }
}

function edit(job: Job) {
  editing.value = job
  selectedTab.value = 'schedule'
  formError.value = ''
  preview.value = undefined
  Object.assign(draft, { enabled: Boolean(job.enabled), cron: job.cron, timezone: job.timezone })
}

function closeSchedule() {
  if (busy.value || testing.value) return
  editing.value = undefined
}

function schedule() {
  const { cron, timezone } = scheduleValues.value
  if (!cron || !timezone) {
    formError.value = !cron ? '请输入 Quartz 表达式' : '请输入 IANA 时区，例如 Asia/Shanghai'
    return
  }
  return { cron, timezone }
}

async function previewSchedule() {
  if (!canManage.value || busy.value || testing.value) return
  testing.value = true
  formError.value = ''
  preview.value = undefined
  try {
    const submitted = schedule()
    if (!submitted) return
    const result = await api<{ times: number[] }>('/jobs/preview', 'POST', submitted)
    if (submitted.cron === draft.cron.trim() && submitted.timezone === draft.timezone.trim()) preview.value = result.times
  } catch (reason) {
    formError.value = reason instanceof ApiError ? reason.message : '无法预览任务计划，请稍后重试'
  } finally {
    testing.value = false
  }
}

function save() {
  const job = editing.value
  if (!canManage.value || !job) return
  const submitted = schedule()
  if (!submitted) return
  return perform(async () => {
    await api('/jobs/' + encodeURIComponent(job.id), 'PUT', {
      ...submitted, enabled: draft.enabled, revision: job.revision,
    })
    editing.value = undefined
    message.success('任务计划已保存')
    await refresh()
  }, formError).then(() => {
    if (!editing.value && formError.value) error.value = formError.value
  })
}

function confirmRun(job: Job) {
  if (!canManage.value) return
  formError.value = ''
  executing.value = job
}

function runJob() {
  const job = executing.value
  if (!canManage.value || !job) return
  return perform(async () => {
    const run = await api<JobRun>('/jobs/' + encodeURIComponent(job.id) + '/run', 'POST')
    executing.value = undefined
    detail.value = run
    await Promise.all([refresh(), runs.value?.refresh(), jobRuns.value?.refresh()])
  }, formError).then(() => {
    if (!executing.value && formError.value) error.value = formError.value
  })
}

onMounted(() => perform(refresh))
</script>

<template>
  <div class="jobs">
    <a-alert v-if="error" :message="error" type="error" show-icon closable @close="error = ''" />
    <section class="table-panel" :aria-busy="busy">
      <div class="section-bar">
        <h2>任务计划</h2>
        <a-button :loading="busy && !editing && !executing" @click="perform(refresh)">刷新</a-button>
      </div>
      <div class="tools">
        <a-input-search v-model:value="keyword" allow-clear aria-label="搜索任务计划" placeholder="搜索任务、时间或状态" />
        <a-select v-model:value="scheduleStatus" :options="['已启用', '已停用'].map(value => ({ value }))"
          allow-clear aria-label="计划状态" placeholder="全部计划状态" />
      </div>
      <HistoryRecords :items="visibleJobs" :row-key="row => row.id" :loading="busy && !editing && !executing"
        empty="暂无匹配的任务" :table-min-width="canManage ? 950 : 870">
        <template #table>
          <business-table :data="visibleJobs" :loading="busy && !editing && !executing" custom-selection
            :row-config="{ keyField: 'id' }" empty-text="暂无匹配的任务" :first-row="(plansPage - 1) * plansSize">
            <vxe-column title="任务" min-width="155"><template #default="{ row }">{{ jobName(row.id) }}</template></vxe-column>
            <vxe-column field="cron" title="Quartz 表达式" min-width="145" />
            <vxe-column field="timezone" title="时区" min-width="135" />
            <vxe-column title="下次执行" min-width="170"><template #default="{ row }"><HistoryTimestamp :value="row.next_at" :time-zone="row.timezone" /></template></vxe-column>
            <vxe-column title="计划状态" width="105"><template #default="{ row }"><a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag></template></vxe-column>
            <vxe-column title="操作" :width="canManage ? 160 : 82">
              <template #default="{ row }">
                <a-button type="link" :disabled="busy" @click="edit(row)">详情</a-button>
                <a-button v-if="canManage" type="link" :disabled="busy" @click="confirmRun(row)">运行一次</a-button>
              </template>
            </vxe-column>
          </business-table>
        </template>
        <template #record="{ row }">
          <div class="history-record-header">
            <strong>{{ jobName(row.id) }}</strong>
            <a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag>
            <a-button type="link" size="small" :disabled="busy" @click="edit(row)">详情</a-button>
          </div>
          <dl class="history-record-fields">
            <div><dt>下次执行</dt><dd><HistoryTimestamp :value="row.next_at" :time-zone="row.timezone" /></dd></div>
            <div><dt>时区</dt><dd>{{ row.timezone }}</dd></div>
            <div class="history-record-full"><dt>Quartz 表达式</dt><dd>{{ row.cron }}</dd></div>
          </dl>
          <a-button v-if="canManage" class="job-run-action" type="link" size="small" :disabled="busy" @click="confirmRun(row)">运行一次</a-button>
        </template>
      </HistoryRecords>
      <ListPagination :page="plansPage" :page-size="plansSize" :total="plansTotal" :disabled="busy" @change="setPlansPage" />
    </section>
    <section class="table-panel">
      <div class="section-bar"><h2>执行记录</h2></div>
      <JobRunRecords ref="runs" @detail="detail = $event" />
    </section>
    <BusinessDrawer v-if="editing" :title="jobName(editing.id)" description="任务计划" :busy="busy || testing"
      :dirty="dirty"
      @close="closeSchedule">
      <template #summary>
        <a-descriptions :column="1" size="small">
          <a-descriptions-item label="计划状态">{{ editing.enabled ? '已启用' : '已停用' }}</a-descriptions-item>
          <a-descriptions-item label="下次执行">{{ dateTime(editing.next_at, editing.timezone) }}</a-descriptions-item>
        </a-descriptions>
      </template>
      <Tabs v-model:active-key="selectedTab">
        <TabPane key="schedule" tab="计划配置">
          <a-alert v-if="formError" :message="formError" type="error" show-icon />
          <a-form v-if="canManage" :model="draft" layout="vertical" @finish="save">
            <a-form-item label="Quartz 表达式" html-for="job-schedule-cron" required extra="使用秒字段，日期与星期恰好一处填写问号。">
              <a-input id="job-schedule-cron" v-model:value="draft.cron" maxlength="140" :disabled="busy" @update:value="preview = undefined" />
            </a-form-item>
            <a-form-item label="IANA 时区" html-for="job-schedule-timezone" required>
              <a-input id="job-schedule-timezone" v-model:value="draft.timezone" placeholder="Asia/Shanghai" maxlength="64"
                :disabled="busy" @update:value="preview = undefined" />
            </a-form-item>
            <a-space wrap>
              <Checkbox v-model:checked="draft.enabled" :disabled="busy">启用自动计划</Checkbox>
              <a-button :loading="testing" :disabled="busy" @click="previewSchedule">预览执行时间</a-button>
            </a-space>
          </a-form>
          <a-descriptions v-else :column="1" size="small" bordered>
            <a-descriptions-item label="Quartz 表达式">{{ editing.cron }}</a-descriptions-item>
            <a-descriptions-item label="IANA 时区">{{ editing.timezone }}</a-descriptions-item>
          </a-descriptions>
          <div v-if="preview" role="status" class="preview">
            <p v-if="!preview.length">当前表达式没有未来触发时间。</p>
            <ul v-else><li v-for="time in preview" :key="time">{{ dateTime(time, draft.timezone.trim()) }}</li></ul>
          </div>
        </TabPane>
        <TabPane key="runs" tab="执行记录">
          <JobRunRecords ref="jobRuns" :job-id="editing.id" @detail="detail = $event" />
        </TabPane>
      </Tabs>
      <template #footer="{ requestClose }">
        <a-space wrap>
          <a-button :disabled="busy || testing" @click="requestClose">关闭</a-button>
          <a-button v-if="canManage && selectedTab === 'schedule'" type="primary" :loading="busy" :disabled="testing" @click="save">保存计划</a-button>
        </a-space>
      </template>
    </BusinessDrawer>
    <a-modal :open="Boolean(executing)" :title="'立即运行「' + jobName(executing?.id ?? '') + '」？'" ok-text="运行一次"
      :confirm-loading="busy" :cancel-button-props="{ disabled: busy }" :closable="!busy" :keyboard="!busy"
      :mask-closable="false" @ok="runJob" @cancel="executing = undefined">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <p>{{ executing?.id === 'retention' ? '将按保留规则清理过期历史。' : '将立即归集待入库的流量记录。' }}</p>
    </a-modal>
    <BusinessDrawer v-if="detail" modal :title="jobName(detail.job_id)" description="任务执行详情" @close="detail = undefined">
      <template #summary>
        <a-descriptions :column="1" size="small">
          <a-descriptions-item label="执行 ID">{{ detail.id }}</a-descriptions-item>
          <a-descriptions-item label="结果">{{ jobRunStatus(detail.status) }}</a-descriptions-item>
        </a-descriptions>
      </template>
      <Tabs>
        <TabPane key="detail" tab="执行信息">
          <a-descriptions :column="1" size="small" bordered>
            <a-descriptions-item label="触发方式">{{ jobRunTrigger(detail.trigger_type) }}</a-descriptions-item>
            <a-descriptions-item label="计划触发"><HistoryTimestamp :value="detail.scheduled_at" /></a-descriptions-item>
            <a-descriptions-item label="开始"><HistoryTimestamp :value="detail.started_at" /></a-descriptions-item>
            <a-descriptions-item label="结束"><HistoryTimestamp :value="detail.finished_at" /></a-descriptions-item>
            <a-descriptions-item label="耗时">{{ formatDuration(jobRunElapsed(detail)) }}</a-descriptions-item>
            <a-descriptions-item label="说明">{{ detail.result_text || '—' }}</a-descriptions-item>
          </a-descriptions>
        </TabPane>
      </Tabs>
    </BusinessDrawer>
  </div>
</template>

<style scoped>
.jobs { display: grid; gap: 16px; }
.section-bar { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 12px; }
h2 { margin: 0; font-size: 16px; }
.ant-alert { margin-bottom: 12px; }
.preview { margin-top: 12px; }
.job-run-action { margin-block-start: 4px; padding-inline: 0; }
:deep(.ant-descriptions-item-content) { overflow-wrap: anywhere; white-space: pre-wrap; }
</style>
