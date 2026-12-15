<script setup lang="ts">
import { notificationEventLabel, when, type Rule } from './api'
import { defaultExpiryDays, domainCertificateEvent, metricSetting } from './rule-policy'

defineProps<{ rule: Rule; resource: string; canConfigure: boolean }>()
defineEmits<{ edit: []; remove: [] }>()
</script>

<template>
  <div class="history-record-header">
    <strong class="rule-title">{{ rule.name }}</strong>
    <a-tag :color="rule.enabled ? 'green' : 'default'">{{ rule.enabled ? '已启用' : '已停用' }}</a-tag>
  </div>
  <dl class="history-record-fields">
    <div><dt>事件</dt><dd>{{ notificationEventLabel(rule.event_type) }}</dd></div>
    <div><dt>范围</dt><dd>{{ resource }}</dd></div>
    <div v-if="rule.policy?.metric">
      <dt>阈值</dt>
      <dd>触发 {{ rule.policy.metric.trigger }}{{ metricSetting(rule.event_type)?.label }} · 恢复 {{ rule.policy.metric.recovery }}{{ metricSetting(rule.event_type)?.label }}</dd>
    </div>
    <div v-else-if="rule.event_type === domainCertificateEvent">
      <dt>预警</dt><dd>提前 {{ rule.policy?.certificate_expiry_days ?? defaultExpiryDays }} 天</dd>
    </div>
    <div><dt>渠道</dt><dd>{{ rule.channel_ids.length ? rule.channel_ids.length + ' 个' : '仅记录' }}</dd></div>
    <div v-if="rule.mute_until * 1000 > Date.now()"><dt>静默至</dt><dd>{{ when(rule.mute_until) }}</dd></div>
  </dl>
  <div v-if="canConfigure" class="rule-actions">
    <a-button type="link" size="small" :aria-label="'编辑规则 ' + rule.name" @click="$emit('edit')">编辑</a-button>
    <a-button type="link" size="small" danger :aria-label="'删除规则 ' + rule.name" @click="$emit('remove')">删除</a-button>
  </div>
</template>

<style scoped>
.rule-title { min-inline-size: 0; flex: 1 1 130px; overflow-wrap: anywhere; }
.rule-actions { display: flex; justify-content: flex-end; gap: 12px; margin-block-start: 6px; }
.rule-actions .ant-btn { block-size: 36px; min-inline-size: 48px; }
</style>
