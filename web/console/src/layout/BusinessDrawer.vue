<script setup lang="ts">
import { computed, inject, nextTick, onBeforeUnmount, onMounted, provide, ref, useSlots, watch, watchEffect } from 'vue'
import { Drawer as ADrawer, Modal as AModal } from 'ant-design-vue'
import { useCompactContent } from './useCompactContent'

const props = withDefaults(defineProps<{
  open?: boolean
  title: string
  description?: string
  width?: number | string
  busy?: boolean
  modal?: boolean
  dirty?: boolean
}>(), { open: true, width: 760, dirty: undefined })
const emit = defineEmits<{ close: []; afterOpenChange: [open: boolean] }>()
const slots = useSlots()
const compact = useCompactContent()
const parentOverlay = inject('business-overlay', false)
provide('business-overlay', true)
const asModal = computed(() => props.modal || parentOverlay)
const panel = ref<HTMLElement>()
const changedForm = ref(false)
const confirming = ref(false)
const dropdownEscapes = new WeakSet<KeyboardEvent>()
let opener: HTMLElement | undefined

function rememberOpener() {
  if (document.activeElement instanceof HTMLElement) opener = document.activeElement
}

function restoreOpener() {
  const target = opener
  opener = undefined
  void nextTick(() => target?.isConnected && target.focus({ preventScroll: true }))
}

function markEdited(event: Event) {
  if (!(event.target instanceof HTMLElement) || !event.target.closest('form')) return
  if (event.target instanceof HTMLInputElement && event.target.type === 'search') return
  changedForm.value = true
}

function requestClose() {
  if (!props.open || props.busy || confirming.value) return
  if (props.dirty ?? changedForm.value) {
    confirming.value = true
    return
  }
  emit('close')
}

function discard() {
  confirming.value = false
  emit('close')
}

watch(() => props.open, open => {
  if (open) rememberOpener()
  else {
    changedForm.value = false
    confirming.value = false
  }
}, { immediate: true })

watchEffect(() => {
  if (asModal.value) return
  // 抽屉的可访问名称和角色覆盖标题、表单及底部操作。
  const content = panel.value?.closest('.ant-drawer-content')
  content?.setAttribute('role', 'dialog')
  content?.setAttribute('aria-modal', 'true')
  content?.setAttribute('aria-label', props.title)
}, { flush: 'post' })

function topDrawer() {
  if (!props.open || asModal.value || !panel.value?.isConnected) return
  const modal = Array.from(document.querySelectorAll<HTMLElement>('.ant-modal-wrap'))
    .some(layer => layer.getClientRects().length > 0)
  if (modal) return
  const layers = document.querySelectorAll('.ant-drawer-open')
  const top = layers[layers.length - 1]
  if (top?.contains(panel.value)) return top
}

function captureDropdownEscape(event: KeyboardEvent) {
  // 下拉框可能在事件冒泡到抽屉前就更新 aria-expanded。
  if (event.key === 'Escape' && event.target instanceof Element
    && event.target.closest('[role="combobox"][aria-expanded="true"]')) dropdownEscapes.add(event)
}

function closeOnEscape(event: KeyboardEvent) {
  if (event.key !== 'Escape' || event.defaultPrevented || event.isComposing || dropdownEscapes.has(event) || !topDrawer()) return
  event.preventDefault()
  requestClose()
}

function closeOnMaskDoubleClick(event: MouseEvent) {
  if (!(event.target instanceof HTMLElement) || !event.target.classList.contains('ant-drawer-mask')) return
  if (event.target.closest('.ant-drawer-open') === topDrawer()) requestClose()
}

onMounted(() => {
  document.addEventListener('keydown', captureDropdownEscape, true)
  document.addEventListener('keydown', closeOnEscape)
  document.addEventListener('dblclick', closeOnMaskDoubleClick)
})
onBeforeUnmount(() => {
  document.removeEventListener('keydown', captureDropdownEscape, true)
  document.removeEventListener('keydown', closeOnEscape)
  document.removeEventListener('dblclick', closeOnMaskDoubleClick)
  restoreOpener()
})

function changed(open: boolean) {
  if (!open) restoreOpener()
  emit('afterOpenChange', open)
}

const layerProps = computed(() => asModal.value ? {
  centered: true,
  width: props.width,
  wrapClassName: 'business-overlay-modal',
  footer: slots.footer ? undefined : null,
  focusTriggerAfterClose: false,
  keyboard: !props.busy && !confirming.value,
  onCancel: requestClose,
  afterClose: () => changed(false),
} : {
  placement: 'right',
  width: compact.value ? 'calc(100% - 20px)' : props.width,
  push: false,
  rootClassName: 'business-drawer',
  keyboard: false,
  onClose: requestClose,
  onAfterOpenChange: changed,
})
</script>

<template>
  <component :is="asModal ? AModal : ADrawer" v-bind="layerProps" :open="open" :title="title"
    :closable="!busy" :mask-closable="false" :destroy-on-close="true">
    <div ref="panel" @input.capture="markEdited" @change.capture="markEdited">
      <div v-if="description || $slots.summary" class="business-drawer-summary">
        <p v-if="description">{{ description }}</p>
        <slot name="summary" />
      </div>
      <slot />
    </div>
    <template v-if="$slots.footer" #footer>
      <div class="business-drawer-actions"><slot name="footer" :request-close="requestClose" /></div>
    </template>
  </component>
  <a-modal v-if="confirming" :open="true" centered title="放弃未保存的修改？" ok-text="放弃修改"
    cancel-text="继续编辑" :ok-button-props="{ danger: true }" :mask-closable="false"
    @ok="discard" @cancel="confirming = false">
    <p>当前表单有未保存的修改，关闭后将丢失。</p>
  </a-modal>
</template>

<style>
.business-drawer .ant-drawer-header { padding: 16px 24px; border-block-end-color: var(--console-border); }
.business-drawer .ant-drawer-title { font-size: 17px; font-weight: 650; }
.business-drawer .ant-drawer-body { min-width: 0; padding: 24px; overscroll-behavior: contain; }
.business-drawer .ant-drawer-footer { padding: 14px 24px; border-block-start-color: var(--console-border); }
.business-drawer .ant-drawer-mask { touch-action: manipulation; }
.business-overlay-modal .ant-modal-body { min-width: 0; max-height: min(70vh, 720px); overflow: auto; overscroll-behavior: contain; }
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
