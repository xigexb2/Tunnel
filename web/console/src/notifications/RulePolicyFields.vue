<script setup lang="ts">
import { computed, useId } from 'vue'
import { Switch as ASwitch } from 'ant-design-vue'
import TimeZoneSelect from '../display/TimeZoneSelect.vue'
import type { EventKind, RulePolicy } from './api'
import { clientSampleLimit, clockLabel, clockMinute, isClientMetric, metricSetting, within } from './rule-policy'

const props = defineProps<{ event: EventKind; fireAfter: number; recoverAfter: number }>()
const policy = defineModel<RulePolicy>({ required: true })
const timeZoneId = 'quiet-hours-timezone-' + useId()
let previousQuietHours: RulePolicy['quiet_hours']
const metric = computed(() => metricSetting(props.event))
const clientMetric = computed(() => isClientMetric(props.event))
const sampleLimit = computed(() => clientSampleLimit(policy.value.metric?.window_secs ?? 0))
const recoveryMaximum = computed(() => Math.max(0, (policy.value.metric?.trigger ?? 1) - 1))
const summary = computed(() => {
  const setting = metric.value
  const thresholds = policy.value.metric
  if (!setting || !thresholds || !within(thresholds.trigger, 1, setting.maximum)
    || !within(thresholds.recovery, 0, thresholds.trigger - 1) || !within(thresholds.window_secs, 15, 300)
    || !within(props.fireAfter, 0, 86_400) || !within(props.recoverAfter, 0, 86_400)) return ''
  const timing = (seconds: number) => seconds === 0 ? '即' : `并持续 ${seconds} 秒后`
  if (clientMetric.value && !within(thresholds.min_samples, 0, sampleLimit.value)) return ''
  const basis = clientMetric.value
    ? `各客户端分别取最近 ${thresholds.window_secs} 秒内的有效样本均值。`
    : `按最近 ${thresholds.window_secs} 秒取值。`
  return basis + `达到或超过 ${thresholds.trigger} ${setting.label}${timing(props.fireAfter)}告警，降至 ${thresholds.recovery} ${setting.label}或以下${timing(props.recoverAfter)}恢复。`
})

function setQuiet(enabled: boolean) {
  if (!enabled) {
    previousQuietHours = policy.value.quiet_hours
    policy.value.quiet_hours = null
    return
  }
  policy.value.quiet_hours = previousQuietHours ?? {
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Shanghai',
    start_minute: 1320,
    end_minute: 480,
  }
}
</script>

<template>
  <template v-if="metric && policy.metric">
    <p v-if="metric.hint" class="metric-description">{{ metric.hint }}</p>
    <div class="fields">
      <a-form-item :label="`触发阈值（${metric.label}）`" required>
        <a-input-number v-model:value="policy.metric.trigger" :aria-label="`触发阈值（${metric.label}）`"
          :min="1" :max="metric.maximum" :precision="0" />
      </a-form-item>
      <a-form-item :label="`恢复阈值（${metric.label}）`" required>
        <a-input-number v-model:value="policy.metric.recovery" :aria-label="`恢复阈值（${metric.label}）`"
          :min="0" :max="recoveryMaximum" :precision="0" />
      </a-form-item>
      <a-form-item label="观察窗口（秒）" required>
        <a-input-number v-model:value="policy.metric.window_secs" aria-label="观察窗口（秒）" :min="15" :max="300" :precision="0" />
      </a-form-item>
      <a-form-item v-if="clientMetric" label="最少有效样本" required
        :extra="`每 15 秒采样一次，当前最多 ${sampleLimit} 条。0 表示至少 1 条。样本不足时保持原告警状态。`">
        <a-input-number v-model:value="policy.metric.min_samples" aria-label="最少有效样本" :min="0" :max="sampleLimit" :precision="0" />
      </a-form-item>
      <a-form-item v-else-if="metric.initial.min_samples" label="最少建连样本" required>
        <a-input-number v-model:value="policy.metric.min_samples" aria-label="最少建连样本" :min="1" :max="10000" :precision="0" />
      </a-form-item>
    </div>
    <p v-if="summary" class="metric-description">{{ summary }}</p>
  </template>
  <a-form-item label="每日静默" extra="静默期间记录事件与抑制状态。结束时间早于开始时间时跨午夜。">
    <a-switch :checked="policy.quiet_hours !== null" @change="value => setQuiet(value === true)" />
  </a-form-item>
  <template v-if="policy.quiet_hours">
    <a-form-item label="静默时区" :html-for="timeZoneId" required>
      <TimeZoneSelect :id="timeZoneId" v-model:value="policy.quiet_hours.timezone" />
    </a-form-item>
    <div class="fields">
      <a-form-item label="静默开始" required>
        <a-input type="time" :value="clockLabel(policy.quiet_hours.start_minute)"
          @update:value="policy.quiet_hours.start_minute = clockMinute($event)" />
      </a-form-item>
      <a-form-item label="静默结束" required>
        <a-input type="time" :value="clockLabel(policy.quiet_hours.end_minute)"
          @update:value="policy.quiet_hours.end_minute = clockMinute($event)" />
      </a-form-item>
    </div>
  </template>
  <div class="fields">
    <a-form-item label="重复故障抑制（秒）" required extra="每次持续故障只告警一次。设为 0 时，每次复发都可通知。">
      <a-input-number v-model:value="policy.cooldown_secs" :min="0" :max="86400" :precision="0" />
    </a-form-item>
    <a-form-item v-if="policy.cooldown_secs > 0" label="抑制范围">
      <a-select v-model:value="policy.group_by" :options="[{ value: 'resource', label: '同一资源' }, { value: 'rule', label: '整条规则' }]" />
    </a-form-item>
  </div>
  <a-form-item label="合并短暂告警" extra="故障尚未尝试发送就恢复时，同一渠道的恢复通知一并抑制。">
    <a-switch v-model:checked="policy.skip_unsent_recovery" />
  </a-form-item>
</template>

<style scoped>
.fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(160px, 100%), 1fr)); column-gap: 20px; }
.metric-description { color: var(--console-muted); margin-block-end: 16px; }

@media (max-width: 560px) {
  .fields { grid-template-columns: minmax(0, 1fr); }
}
</style>
