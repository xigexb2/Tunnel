<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, useId, watch } from 'vue'
import { Drawer as ADrawer } from 'ant-design-vue'
import { useCompactContent } from './useCompactContent'

const props = withDefaults(defineProps<{
  open?: boolean
  title: string
  description?: string
  width?: number | string
  busy?: boolean
}>(), { open: true, width: 760 })
const emit = defineEmits<{ close: []; afterOpenChange: [open: boolean] }>()
const compact = useCompactContent()
const panelWidth = computed(() => compact.value ? '100%' : props.width)
const panel = ref<HTMLElement>()
const titleId = 'business-drawer-title-' + useId()
let opener: HTMLElement | undefined

function rememberOpener() {
  if (document.activeElement instanceof HTMLElement) opener = document.activeElement
}

function restoreOpener() {
  const target = opener
  opener = undefined
  void nextTick(() => target?.isConnected && target.focus({ preventScroll: true }))
}

watch(() => props.open, open => { if (open) rememberOpener() }, { immediate: true })

function closeFromOutside(event: KeyboardEvent) {
  if (event.key !== 'Escape' || event.defaultPrevented || !props.open || props.busy) return
  const layers = document.querySelectorAll('.ant-drawer-open')
  const top = layers[layers.length - 1]
  if (!top?.contains(panel.value ?? null) || top.contains(event.target as Node)) return
  event.preventDefault()
  emit('close')
}

onMounted(() => document.addEventListener('keydown', closeFromOutside))
onBeforeUnmount(() => {
  document.removeEventListener('keydown', closeFromOutside)
  restoreOpener()
})

function changed(open: boolean) {
  if (!open) restoreOpener()
  emit('afterOpenChange', open)
}
</script>

<template>
  <a-drawer :open="open" placement="right" :title="title" :width="panelWidth"
    :keyboard="!busy" :closable="!busy" :mask-closable="false" :destroy-on-close="true"
    root-class-name="business-drawer" @close="emit('close')" @after-open-change="changed">
    <template #title><span :id="titleId">{{ title }}</span></template>
    <div ref="panel" role="dialog" aria-modal="true" :aria-labelledby="titleId">
      <div v-if="description || $slots.summary" class="business-drawer-summary">
        <p v-if="description">{{ description }}</p>
        <slot name="summary" />
      </div>
      <slot />
    </div>
    <template v-if="$slots.footer" #footer>
      <div class="business-drawer-actions"><slot name="footer" /></div>
    </template>
  </a-drawer>
</template>

<style>
.business-drawer .ant-drawer-header { padding: 16px 24px; border-block-end-color: var(--console-border); }
.business-drawer .ant-drawer-title { font-size: 17px; font-weight: 650; }
.business-drawer .ant-drawer-body { min-width: 0; padding: 24px; overscroll-behavior: contain; }
.business-drawer .ant-drawer-footer { padding: 14px 24px; border-block-start-color: var(--console-border); }
.business-drawer-summary {
  min-width: 0;
  margin-block-end: 20px;
  padding: 12px 14px;
  border: 1px solid var(--console-border);
  border-radius: 8px;
  background: var(--console-surface-muted);
  overflow-wrap: anywhere;
}
.business-drawer-summary > p { margin: 0; color: var(--console-muted); }
.business-drawer-summary > p:not(:last-child) { margin-block-end: 6px; }
.business-drawer .ant-tabs-nav { margin-block-end: 20px; }
.business-drawer .ant-form-vertical .ant-form-item { margin-block-end: 20px; }
.business-drawer .ant-alert + :is(.ant-form, .ant-tabs, .table-panel) { margin-block-start: 16px; }
.business-drawer-actions { display: flex; justify-content: flex-end; flex-wrap: wrap; gap: 10px; }
@media (max-width: 767px) {
  .business-drawer .ant-drawer-body, .business-drawer .ant-drawer-footer, .business-drawer .ant-drawer-header {
    padding-inline: 16px;
  }
  .business-drawer .ant-drawer-body { padding-block: 18px; }
  .business-drawer-actions .ant-btn { min-block-size: 40px; }
}
</style>
