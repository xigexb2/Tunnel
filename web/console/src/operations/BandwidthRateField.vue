<script setup lang="ts">
import { useId } from 'vue'
import { Checkbox } from 'ant-design-vue'
import { maxBurst, maxRate, minBurst, type RateDraft } from './bandwidth-fields'

defineProps<{ label: string; disabled: boolean; choice?: string }>()
const draft = defineModel<RateDraft>({ required: true })
const id = useId()

function setNumber(key: 'rate' | 'burst', value: number | string | null) {
  draft.value = { ...draft.value, [key]: value === null ? null : Number(value) }
}
</script>

<template>
  <div class="bandwidth-direction">
    <Checkbox class="bandwidth-toggle" :checked="draft.enabled" :disabled="disabled"
      @update:checked="draft = { ...draft, enabled: Boolean($event) }">
      {{ choice ?? `限制${label}` }}
    </Checkbox>
    <div v-if="draft.enabled" class="bandwidth-inputs">
      <a-form-item :label="`${label}速率（字节/秒）`" :html-for="`${id}-rate`" required>
        <a-input-number :id="`${id}-rate`" :value="draft.rate ?? undefined" :disabled="disabled"
          :min="1" :max="maxRate" :precision="0" @update:value="setNumber('rate', $event)" />
      </a-form-item>
      <a-form-item :label="`${label}突发容量（字节）`" :html-for="`${id}-burst`" required>
        <a-input-number :id="`${id}-burst`" :value="draft.burst ?? undefined" :disabled="disabled"
          :min="minBurst" :max="maxBurst" :precision="0" @update:value="setNumber('burst', $event)" />
      </a-form-item>
    </div>
  </div>
</template>

<style scoped>
.bandwidth-direction {
  min-inline-size: 0;
  padding: 10px 16px;
  border: 1px solid var(--console-border);
  border-radius: 10px;
  background: var(--console-surface-muted);
}

.bandwidth-toggle {
  display: inline-flex;
  align-items: center;
  min-block-size: 36px;
  font-weight: 600;
}

.bandwidth-inputs {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 14px;
  padding-block: 8px 6px;
}

.bandwidth-inputs :deep(.ant-form-item) { margin-bottom: 0; }
.bandwidth-inputs :deep(.ant-input-number) { inline-size: 100%; }

@media (max-width: 767px) {
  .bandwidth-toggle { min-block-size: 44px; }
  .bandwidth-inputs :deep(.ant-input-number-input) { font-size: 16px; }
}
</style>
