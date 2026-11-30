<script setup lang="ts">
import { computed } from 'vue'
import { Switch as ASwitch } from 'ant-design-vue'
import { eventLabels, type EventKind, type RulePolicy } from './api'
import { clockLabel, clockMinute, metricSetting } from './rule-policy'

const props = defineProps<{ event: EventKind }>()
const policy = defineModel<RulePolicy>({ required: true })
const metric = computed(() => metricSetting(props.event))

function setQuiet(enabled: boolean) {
  policy.value.quiet_hours = enabled ? {
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Shanghai',
    start_minute: 1320,
    end_minute: 480,
  } : null
}
</script>

<template>
  <template v-if="metric && policy.metric">
    <div class="fields">
      <a-form-item :label="`触发阈值（${metric.label}）`" required>
        <a-input-number v-model:value="policy.metric.trigger" :min="1" :max="metric.maximum" :precision="0" />
      </a-form-item>
      <a-form-item :label="`恢复阈值（${metric.label}）`" required>
        <a-input-number v-model:value="policy.metric.recovery" :min="0" :max="metric.maximum - 1" :precision="0" />
      </a-form-item>
      <a-form-item label="观察窗口（秒）" required>
        <a-input-number v-model:value="policy.metric.window_secs" :min="15" :max="300" :precision="0" />
      </a-form-item>
      <a-form-item v-if="metric.initial.min_samples" label="最少建连样本" required>
        <a-input-number v-model:value="policy.metric.min_samples" :min="1" :max="10000" :precision="0" />
      </a-form-item>
    </div>
    <a-form-item label="告警摘要预览">
      <span>{{ eventLabels[event] }}在近 {{ policy.metric.window_secs }} 秒内达到 {{ policy.metric.trigger }} {{ metric.label }}时触发，降至 {{ policy.metric.recovery }} {{ metric.label }}时恢复。</span>
    </a-form-item>
  </template>
  <a-form-item label="每日静默" extra="静默期间记录事件与抑制状态。结束时间早于开始时间时跨午夜。">
    <a-switch :checked="policy.quiet_hours !== null" @change="value => setQuiet(value === true)" />
  </a-form-item>
  <template v-if="policy.quiet_hours">
    <a-form-item label="静默时区" required>
      <a-input v-model:value="policy.quiet_hours.timezone" placeholder="Asia/Shanghai" :maxlength="64" />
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
    <a-form-item label="重复故障抑制（秒）" extra="设为 0 时不合并重复故障。">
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
.fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(164px, 1fr)); gap: 12px; }
</style>
