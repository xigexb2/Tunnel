<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { Checkbox, message } from 'ant-design-vue'
import { api } from '../api'
import { useConsole } from '../store'
import { dateTime, jobName, type Job, type JobRun } from './api'

const jobs = ref<Job[]>([])
const consoleState = useConsole()
const canManage = computed(() => consoleState.can('jobs.manage'))
const runs = ref<JobRun[]>([])
const busy = ref(false)
const testing = ref(false)
const editing = ref<Job>()
const executing = ref<Job>()
const detail = ref<JobRun>()
const error = ref('')
const formError = ref('')
const preview = ref<number[]>()
const draft = reactive({ enabled: false, cron: '', timezone: '' })
const statusLabel: Record<string, string> = { running: '运行中', success: '已完成', failed: '失败', abandoned: '已中断' }

async function refresh() {
  const [definitions, history] = await Promise.all([api<Job[]>('/jobs'), api<JobRun[]>('/jobs/runs')])
  jobs.value = definitions
  runs.value = history
}

async function perform(action: () => Promise<void>, target = error) {
  if (busy.value || testing.value) return
  busy.value = true
  target.value = ''
  try {
    await action()
  } catch (reason) {
    target.value = reason instanceof Error ? reason.message : '操作未完成，请重试'
  } finally {
    busy.value = false
  }
}

function edit(job: Job) {
  if (!canManage.value) return
  editing.value = job
  formError.value = ''
  preview.value = undefined
  Object.assign(draft, { enabled: Boolean(job.enabled), cron: job.cron, timezone: job.timezone })
}

function schedule() {
  const cron = draft.cron.trim()
  const timezone = draft.timezone.trim()
  if (!cron || !timezone) throw new Error('请填写 Quartz 表达式和 IANA 时区')
  return { cron, timezone }
}

async function previewSchedule() {
  if (!canManage.value || busy.value || testing.value) return
  testing.value = true
  formError.value = ''
  preview.value = undefined
  try {
    const submitted = schedule()
    const result = await api<{ times: number[] }>('/jobs/preview', 'POST', submitted)
    if (submitted.cron === draft.cron.trim() && submitted.timezone === draft.timezone.trim()) preview.value = result.times
  } catch (reason) {
    formError.value = reason instanceof Error ? reason.message : '无法预览计划'
  } finally {
    testing.value = false
  }
}

function save() {
  const job = editing.value
  if (!canManage.value || !job) return
  return perform(async () => {
    await api('/jobs/' + encodeURIComponent(job.id), 'PUT', {
      ...schedule(), enabled: draft.enabled, revision: job.revision,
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
    await refresh()
  }, formError).then(() => {
    if (!executing.value && formError.value) error.value = formError.value
  })
}

onMounted(() => perform(refresh))
watch(canManage, allowed => {
  if (allowed) return
  editing.value = undefined
  executing.value = undefined
})
</script>

<template>
  <div class="jobs">
    <a-alert v-if="error" :message="error" type="error" show-icon closable @close="error = ''" />
    <section class="table-panel" :aria-busy="busy">
      <div class="section-bar">
        <h2>任务计划</h2>
        <a-button :loading="busy && !editing && !executing" @click="perform(refresh)">刷新</a-button>
      </div>
      <vxe-table :data="jobs" stripe :row-config="{ keyField: 'id' }" empty-text="暂无任务">
        <vxe-column title="任务" min-width="155"><template #default="{ row }">{{ jobName(row.id) }}</template></vxe-column>
        <vxe-column field="cron" title="Quartz 表达式" min-width="145" show-overflow />
        <vxe-column field="timezone" title="时区" min-width="135" />
        <vxe-column title="下次执行" min-width="170"><template #default="{ row }">{{ dateTime(row.next_at, row.timezone) }}</template></vxe-column>
        <vxe-column title="计划状态" width="105"><template #default="{ row }"><a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag></template></vxe-column>
        <vxe-column v-if="canManage" title="操作" width="185">
          <template #default="{ row }">
            <a-button type="link" :disabled="busy" @click="edit(row)">编辑计划</a-button>
            <a-button type="link" :disabled="busy" @click="confirmRun(row)">运行一次</a-button>
          </template>
        </vxe-column>
      </vxe-table>
    </section>
    <section class="table-panel">
      <div class="section-bar"><h2>最近 100 次执行</h2></div>
      <vxe-table :data="runs" stripe :row-config="{ keyField: 'id' }" empty-text="暂无执行记录">
        <vxe-column title="任务" min-width="155"><template #default="{ row }">{{ jobName(row.job_id) }}</template></vxe-column>
        <vxe-column title="触发方式" width="105"><template #default="{ row }">{{ row.trigger_type === 'manual' ? '手动' : '定时' }}</template></vxe-column>
        <vxe-column title="开始时间（北京时间）" min-width="195"><template #default="{ row }">{{ dateTime(row.started_at) }}</template></vxe-column>
        <vxe-column title="耗时" width="100"><template #default="{ row }">{{ row.finished_at ? (row.finished_at - row.started_at) + ' 毫秒' : '—' }}</template></vxe-column>
        <vxe-column title="状态" width="100">
          <template #default="{ row }"><a-tag :color="row.status === 'success' ? 'green' : row.status === 'failed' ? 'red' : 'default'">{{ statusLabel[row.status] ?? row.status }}</a-tag></template>
        </vxe-column>
        <vxe-column title="详情" width="90"><template #default="{ row }"><a-button type="link" @click="detail = row">查看</a-button></template></vxe-column>
      </vxe-table>
    </section>
    <a-modal :open="Boolean(editing)" :title="'编辑' + jobName(editing?.id ?? '')" ok-text="保存计划" :confirm-loading="busy"
      :cancel-button-props="{ disabled: busy || testing }" :closable="!busy && !testing" :keyboard="!busy && !testing" :mask-closable="false"
      @ok="save" @cancel="editing = undefined">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-form :model="draft" layout="vertical" @finish="save">
        <a-form-item label="Quartz 表达式" extra="使用秒字段，日期与星期恰好一处填写问号。">
          <a-input v-model:value="draft.cron" aria-label="Quartz 表达式" maxlength="140" @update:value="preview = undefined" />
        </a-form-item>
        <a-form-item label="IANA 时区">
          <a-input v-model:value="draft.timezone" aria-label="IANA 时区" placeholder="Asia/Shanghai" maxlength="64" @update:value="preview = undefined" />
        </a-form-item>
        <a-space wrap>
          <Checkbox v-model:checked="draft.enabled">启用自动计划</Checkbox>
          <a-button :loading="testing" :disabled="busy" @click="previewSchedule">预览执行时间</a-button>
        </a-space>
      </a-form>
      <div v-if="preview" role="status" class="preview">
        <p v-if="!preview.length">当前表达式没有未来触发时间。</p>
        <ul v-else><li v-for="time in preview" :key="time">{{ dateTime(time, draft.timezone.trim()) }}</li></ul>
      </div>
    </a-modal>
    <a-modal :open="Boolean(executing)" :title="'立即运行「' + jobName(executing?.id ?? '') + '」？'" ok-text="运行一次"
      :confirm-loading="busy" :cancel-button-props="{ disabled: busy }" :closable="!busy" :keyboard="!busy"
      :mask-closable="false" @ok="runJob" @cancel="executing = undefined">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <p>{{ executing?.id === 'retention' ? '将按保留规则清理过期历史。' : '将立即归集待入库的流量记录。' }}</p>
    </a-modal>
    <a-modal :open="Boolean(detail)" title="任务执行详情" :footer="null" @cancel="detail = undefined">
      <a-descriptions v-if="detail" :column="1" size="small" bordered>
        <a-descriptions-item label="任务">{{ jobName(detail.job_id) }}</a-descriptions-item>
        <a-descriptions-item label="执行 ID">{{ detail.id }}</a-descriptions-item>
        <a-descriptions-item label="结果">{{ statusLabel[detail.status] ?? detail.status }}</a-descriptions-item>
        <a-descriptions-item label="计划触发">{{ dateTime(detail.scheduled_at) }}</a-descriptions-item>
        <a-descriptions-item label="开始">{{ dateTime(detail.started_at) }}</a-descriptions-item>
        <a-descriptions-item label="结束">{{ dateTime(detail.finished_at) }}</a-descriptions-item>
        <a-descriptions-item label="说明">{{ detail.result_text || '—' }}</a-descriptions-item>
      </a-descriptions>
    </a-modal>
  </div>
</template>

<style scoped>
.jobs { display: grid; gap: 16px; }
.section-bar { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 12px; }
h2 { margin: 0; font-size: 16px; }
.ant-alert { margin-bottom: 12px; }
.preview { margin-top: 12px; }
:deep(.ant-descriptions-item-content) { overflow-wrap: anywhere; }
</style>
