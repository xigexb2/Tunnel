<script setup lang="ts">
import { computed, useId } from 'vue'
import type { HttpHeaderRule } from '../../generated/openapi'

const props = withDefaults(defineProps<{
  title: string
  originalRequest?: boolean
  sourceAddress?: boolean
  disabled?: boolean
}>(), { sourceAddress: true })
const rules = defineModel<HttpHeaderRule[]>({ required: true })
const id = useId()
const options = computed(() => [
  { label: '固定值', value: 'fixed' },
  ...(props.originalRequest ? [{ label: '原始请求头', value: 'request_header' }] : []),
  ...(props.sourceAddress ? [
    { label: '原始来源 IP', value: 'source_ip' },
    { label: '原始来源端口', value: 'source_port' },
  ] : []),
])

function replace(index: number, changes: Partial<HttpHeaderRule>) {
  rules.value = rules.value.map((rule, current) => current === index ? { ...rule, ...changes } : rule)
}

function changeSource(index: number, source: HttpHeaderRule['source']) {
  replace(index, { source, value: '' })
}

function add() {
  rules.value = [...rules.value, { name: '', source: 'fixed', value: '' }]
}
</script>

<template>
  <section class="header-rules" :aria-labelledby="id">
    <div class="header-rules-heading">
      <h3 :id="id">{{ title }}</h3>
      <a-button size="small" :disabled="disabled || rules.length >= 24" @click="add">添加头</a-button>
    </div>
    <p v-if="originalRequest && rules.length" class="header-rules-help">
      选择原始请求头时填写要引用的名称。对应请求头缺失时，保留该字段原有的值。
    </p>
    <div v-for="(rule, index) in rules" :key="index" class="header-rule">
      <label class="required-header" :for="id + '-name-' + index">名称</label>
      <a-input :id="id + '-name-' + index" :value="rule.name" :maxlength="64" :disabled="disabled" aria-required="true"
        placeholder="例如 X-Request-ID" @update:value="replace(index, { name: $event })" />
      <label class="required-header" :for="id + '-source-' + index">值来源</label>
      <a-select :id="id + '-source-' + index" :value="rule.source" :options="options" :disabled="disabled" aria-required="true"
        @update:value="changeSource(index, $event as HttpHeaderRule['source'])" />
      <template v-if="rule.source === 'fixed' || rule.source === 'request_header'">
        <label :class="{ 'required-header': rule.source === 'request_header' }" :for="id + '-value-' + index">
          {{ rule.source === 'fixed' ? '固定值' : '原始请求头名称' }}
        </label>
        <a-input :id="id + '-value-' + index" :value="rule.value" :disabled="disabled"
          :aria-required="rule.source === 'request_header'"
          :maxlength="rule.source === 'fixed' ? 1024 : 64"
          :placeholder="rule.source === 'fixed' ? '留空发送空值' : '例如 X-Correlation-ID'"
          @update:value="replace(index, { value: $event })" />
      </template>
      <a-button size="small" type="link" danger class="header-rule-remove" :disabled="disabled"
        :aria-label="'删除第 ' + (index + 1) + ' 条头规则'" @click="rules = rules.filter((_, current) => current !== index)">
        删除
      </a-button>
    </div>
  </section>
</template>

<style scoped>
.header-rules { border: 1px solid var(--console-border); border-radius: 8px; margin-bottom: 16px; padding: 12px; }
.header-rules-heading { display: flex; justify-content: space-between; align-items: center; gap: 12px; }
.header-rules-heading h3 { margin: 0; font-size: 14px; font-weight: 600; }
.header-rules-help { margin: 8px 0 0; color: var(--console-muted); }
.header-rule { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 8px 12px; align-items: center;
  border-top: 1px solid var(--console-border); margin-top: 10px; padding-top: 10px; }
.header-rule-remove { grid-column: 2; justify-self: end; }
.required-header::before { content: '*'; margin-inline-end: 4px; color: var(--ant-color-error, #ff4d4f); }
@media (max-width: 440px) {
  .header-rule { grid-template-columns: minmax(0, 1fr); }
  .header-rule-remove { grid-column: 1; }
}
</style>
