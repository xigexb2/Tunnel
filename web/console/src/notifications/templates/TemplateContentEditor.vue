<script setup lang="ts">
import { computed, useId } from 'vue'
import type { TemplateContent, TemplateLimits, TemplateVariable } from './api'

const props = defineProps<{ variables: TemplateVariable[]; limits: TemplateLimits; busy: boolean }>()
const content = defineModel<TemplateContent>({ required: true })
const baseId = useId()
const encoder = new TextEncoder()
const byteCount = (value: string) => encoder.encode(value).length
const fieldLimit = (field: keyof TemplateContent) => field === 'title' ? props.limits.title_bytes : props.limits.body_bytes
const titleTooLong = computed(() => byteCount(content.value.title) > props.limits.title_bytes)
const bodyTooLong = computed(() => byteCount(content.value.body) > props.limits.body_bytes)
const pattern = (name: string) => '{{' + name + '}}'

function setField(field: keyof TemplateContent, value: string) {
  content.value = { ...content.value, [field]: value }
}

function append(field: keyof TemplateContent, name: string) {
  const next = content.value[field] + pattern(name)
  if (byteCount(next) <= fieldLimit(field)) setField(field, next)
}
</script>

<template>
  <div class="template-content-editor">
    <div class="template-content-fields">
      <div>
        <label :for="baseId + '-title'">标题</label>
        <a-input :id="baseId + '-title'" :value="content.title" :disabled="busy"
          :aria-describedby="baseId + '-title-count'" :aria-invalid="titleTooLong"
          :status="titleTooLong ? 'error' : undefined" @update:value="(value: string) => setField('title', value)" />
        <span :id="baseId + '-title-count'" class="template-count" :class="{ 'over-limit': titleTooLong }">
          {{ byteCount(content.title) }} / {{ limits.title_bytes }} 字节
        </span>
      </div>
      <div>
        <label :for="baseId + '-body'">正文</label>
        <a-textarea :id="baseId + '-body'" :value="content.body" :rows="8" :disabled="busy"
          :aria-describedby="baseId + '-body-count'" :aria-invalid="bodyTooLong"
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
            <a-button v-if="variable.name !== 'body'" size="small" :disabled="busy || byteCount(content.title + pattern(variable.name)) > limits.title_bytes"
              :aria-label="'将' + variable.label + '追加到标题'" @click="append('title', variable.name)">加到标题</a-button>
            <a-button size="small" :disabled="busy || byteCount(content.body + pattern(variable.name)) > limits.body_bytes"
              :aria-label="'将' + variable.label + '追加到正文'" @click="append('body', variable.name)">加到正文</a-button>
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
