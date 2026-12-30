<script setup lang="ts">
import type { WafRule } from './waf-api'
import {
  wafRuleActions,
  wafRuleOperators,
  wafRuleVariables,
  type WafRuleForm,
} from './waf-rule-form'

defineProps<{
  rule: WafRule
  form: WafRuleForm
  advanced: boolean
  formError: string
}>()

const emit = defineEmits<{
  (event: 'update-name', value: string): void
  (event: 'update-enabled', value: boolean): void
  (event: 'update-advanced', value: boolean): void
  (event: 'update-form', key: keyof WafRuleForm, value: WafRuleForm[keyof WafRuleForm]): void
  (event: 'update-text', value: string): void
  (event: 'copy'): void
  (event: 'download'): void
  (event: 'remove'): void
}>()
</script>

<template>
  <div class="rule-editor-head">
    <a-input :value="rule.name" aria-label="规则名称" @update:value="emit('update-name', $event)" />
    <a-switch :checked="rule.enabled" checked-children="启用" un-checked-children="停用"
      aria-label="启用规则" @update:checked="emit('update-enabled', $event === true)" />
    <a-button danger @click="emit('remove')">删除规则</a-button>
  </div>
  <div class="rule-editor-mode">
    <span>编辑方式</span>
    <a-radio-group :value="advanced ? 'advanced' : 'form'" option-type="button" size="small"
      :options="[{ label: '表单生成', value: 'form' }, { label: '高级 SecLang', value: 'advanced' }]"
      @update:value="emit('update-advanced', $event === 'advanced')" />
    <a-button size="small" @click="emit('copy')">复制当前规则</a-button>
    <a-button size="small" @click="emit('download')">下载当前规则</a-button>
  </div>
  <template v-if="!advanced">
    <div class="rule-form-grid">
      <a-form-item label="检查阶段">
        <a-input-number :value="form.phase" :min="1" :max="5" :precision="0"
          @update:value="emit('update-form', 'phase', Number($event ?? 2))" />
      </a-form-item>
      <a-form-item label="检查变量">
        <a-select :value="form.variable" :options="wafRuleVariables"
          @update:value="emit('update-form', 'variable', $event)" />
      </a-form-item>
      <a-form-item label="匹配操作符">
        <a-select :value="form.operator" :options="wafRuleOperators"
          @update:value="emit('update-form', 'operator', $event)" />
      </a-form-item>
      <a-form-item label="规则动作">
        <a-select :value="form.action" :options="wafRuleActions"
          @update:value="emit('update-form', 'action', $event)" />
      </a-form-item>
      <a-form-item label="匹配值" class="form-wide">
        <a-input :value="form.value" @update:value="emit('update-form', 'value', $event)" />
      </a-form-item>
      <a-form-item label="阻断状态码">
        <a-input-number :value="form.status" :min="100" :max="599" :precision="0"
          :disabled="form.action !== 'deny'" @update:value="emit('update-form', 'status', Number($event ?? 403))" />
      </a-form-item>
      <a-form-item label="日志消息" class="form-wide">
        <a-input :value="form.message" @update:value="emit('update-form', 'message', $event)" />
      </a-form-item>
    </div>
    <a-alert v-if="formError" type="warning" show-icon :message="formError" />
    <pre class="generated-seclang">{{ rule.seclang }}</pre>
    <p class="editor-help">表单会生成单条 SecRule。需要 chain、变量集合或 CRS Include 时切换到高级 SecLang。</p>
  </template>
  <template v-else>
    <a-textarea :value="rule.seclang" :rows="12" spellcheck="false" aria-label="SecLang 规则文本"
      placeholder="输入完整 OWASP ModSecurity SecLang 规则" @update:value="emit('update-text', $event)" />
    <p class="editor-help">高级文本在保存时由服务端 Rust WAF 引擎编译校验。保存失败时继续使用旧规则。</p>
  </template>
</template>

<style scoped>
.rule-editor { display: grid; gap: 12px; }
.rule-editor-head { display: grid; grid-template-columns: minmax(0, 1fr) auto auto; gap: 8px; align-items: center; }
.rule-editor-mode { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.rule-form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px 12px; }
.rule-form-grid .ant-form-item { margin: 0; }
.form-wide { grid-column: 1 / -1; }
.generated-seclang { overflow: auto; margin: 0; padding: 12px; border: 1px solid var(--console-border); border-radius: 6px; background: var(--console-surface-muted); color: var(--console-text); white-space: pre-wrap; word-break: break-word; font: 12px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; }
.editor-help { display: block; margin-top: 6px; color: var(--console-muted); font-size: 12px; }
@media (max-width: 760px) { .rule-form-grid, .rule-editor-head { grid-template-columns: 1fr; } .form-wide { grid-column: auto; } }
</style>

