<script setup lang="ts">
import { computed, nextTick, useId } from 'vue'
import type { TemplateContent, TemplateFormat, TemplateLimits, TemplateVariable } from './api'
import { templateFormatHints, templateFormatLabels } from './presentation'

const props = defineProps<{ variables: TemplateVariable[]; limits: TemplateLimits; busy: boolean; format: TemplateFormat }>()
const content = defineModel<TemplateContent>({ required: true })
const baseId = useId()
const encoder = new TextEncoder()
const byteCount = (value: string) => encoder.encode(value).length
const titleTooLong = computed(() => byteCount(content.value.title) > props.limits.title_bytes)
const bodyTooLong = computed(() => byteCount(content.value.body) > props.limits.body_bytes)
const pattern = (name: string) => '{{' + name + '}}'

function setField(field: keyof TemplateContent, value: string) {
  content.value = { ...content.value, [field]: value }
}

async function insertVariable(field: keyof TemplateContent, name: string) {
  const element = document.getElementById(`${baseId}-${field}`)
  if (!(element instanceof HTMLInputElement || element instanceof HTMLTextAreaElement)) return
  const value = content.value[field]
  const start = element.selectionStart ?? value.length
  const end = element.selectionEnd ?? start
  const variable = pattern(name)
  setField(field, value.slice(0, start) + variable + value.slice(end))
  await nextTick()
  element.focus()
  element.setSelectionRange(start + variable.length, start + variable.length)
}
</script>

<template>
  <div class="template-content-editor">
    <div class="template-content-fields">
      <div>
        <label :for="baseId + '-title'"><span class="required-mark" aria-hidden="true">*</span> 标题</label>
        <a-input :id="baseId + '-title'" :value="content.title" :disabled="busy" aria-required="true"
          :aria-describedby="baseId + '-title-count'" :aria-invalid="titleTooLong"
          :status="titleTooLong ? 'error' : undefined" @update:value="(value: string) => setField('title', value)" />
        <span :id="baseId + '-title-count'" class="template-count" :class="{ 'over-limit': titleTooLong }">
          {{ byteCount(content.title) }} / {{ limits.title_bytes }} 字节
        </span>
      </div>
      <div>
        <label :for="baseId + '-body'"><span v-if="format === 'json'" class="required-mark" aria-hidden="true">* </span>{{ templateFormatLabels[format] }} 正文</label>
        <p :id="baseId + '-body-hint'" class="template-hint">{{ templateFormatHints[format] }}</p>
        <a-textarea :id="baseId + '-body'" :value="content.body" :rows="8" :disabled="busy" :aria-required="format === 'json'"
          class="template-source" :spellcheck="format === 'markdown'"
          :aria-describedby="`${baseId}-body-hint ${baseId}-body-count`" :aria-invalid="bodyTooLong"
          :status="bodyTooLong ? 'error' : undefined" @update:value="(value: string) => setField('body', value)" />
        <span :id="baseId + '-body-count'" class="template-count" :class="{ 'over-limit': bodyTooLong }">
          {{ byteCount(content.body) }} / {{ limits.body_bytes }} 字节
        </span>
      </div>
    </div>
    <aside class="template-variable-list" aria-label="可用模板变量">
      <h3>可用变量</h3>
      <ul>
        <li v-for="variable in variables" :key="variable.name">
          <code>{{ pattern(variable.name) }}</code>
          <span>{{ variable.label }}</span>
          <div class="template-variable-actions">
            <a-button v-if="variable.name !== 'body'" size="small" :disabled="busy"
              :aria-label="'将' + variable.label + '插入标题'" @click="insertVariable('title', variable.name)">加到标题</a-button>
            <a-button size="small" :disabled="busy"
              :aria-label="'将' + variable.label + '插入正文'" @click="insertVariable('body', variable.name)">加到正文</a-button>
          </div>
        </li>
      </ul>
    </aside>
  </div>
</template>

<style scoped>
.template-content-editor { display: grid; grid-template-columns: minmax(0, 1.7fr) minmax(0, 1fr); gap: 20px; }
.template-content-fields, .template-variable-list ul { display: grid; align-content: start; gap: 16px; }
.template-content-fields label { display: block; color: var(--console-text); font-weight: 600; margin-block-end: 6px; }
.required-mark { color: var(--console-danger); }
.template-hint { margin-block: 0 8px; color: var(--console-muted); font-size: 12px; }
.template-source { font-family: ui-monospace, Consolas, monospace; }
.template-count { display: block; text-align: end; margin-block-start: 4px; color: var(--console-muted); font-size: 12px; }
.template-count.over-limit { color: var(--console-danger); }
.template-variable-list { padding: 16px; background: var(--console-surface-muted); border-radius: 8px; min-width: 0; }
.template-variable-list h3 { font-size: 14px; margin-block: 0 12px; }
.template-variable-list ul { list-style: none; padding: 0; margin: 0; }
.template-variable-list li { display: grid; gap: 4px; color: var(--console-muted); overflow-wrap: anywhere; }
.template-variable-list code { color: var(--console-link); }
.template-variable-actions { display: flex; flex-wrap: wrap; gap: 6px; }
@media (max-width: 767px) {
  .template-content-editor { grid-template-columns: minmax(0, 1fr); }
  .template-variable-list ul { grid-template-columns: repeat(auto-fit, minmax(min(152px, 100%), 1fr)); }
  .template-variable-actions :deep(.ant-btn) { min-height: 36px; }
}
</style>
