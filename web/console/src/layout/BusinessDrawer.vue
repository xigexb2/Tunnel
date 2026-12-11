<script setup lang="ts">
import { computed, inject, nextTick, onBeforeUnmount, onMounted, provide, ref, useSlots, watch, watchEffect } from 'vue'
import { Drawer as ADrawer, Modal as AModal } from 'ant-design-vue'

const props = withDefaults(defineProps<{
  open?: boolean
  title: string
  description?: string
  width?: number | string
  busy?: boolean
  modal?: boolean
  dirty?: boolean
}>(), { open: true, width: 760 })
const emit = defineEmits<{ close: []; afterOpenChange: [open: boolean] }>()
const slots = useSlots()
const parentOverlay = inject('business-overlay', false)
provide('business-overlay', true)
const asModal = computed(() => props.modal || parentOverlay)
const panel = ref<HTMLElement>()
const confirming = ref(false)
const dropdownEscapes = new WeakSet<KeyboardEvent>()
// 保留抽屉标题与底部操作的正常 Tab 顺序，跳过隐藏或禁用的控件。
const focusable = 'a[href], button, input, select, textarea, summary, [contenteditable], [tabindex]'
let opener: HTMLElement | undefined
let beforeConfirm: HTMLElement | undefined

function rememberOpener() {
  if (document.activeElement instanceof HTMLElement) opener = document.activeElement
}

function restoreOpener() {
  const target = opener
  opener = undefined
  void nextTick(() => target?.isConnected && target.focus({ preventScroll: true }))
}

function requestClose() {
  if (!props.open || props.busy || confirming.value) return
  if (props.dirty) {
    const content = panel.value?.closest<HTMLElement>(asModal.value ? '.ant-modal' : '.ant-drawer-content')
    const active = document.activeElement
    beforeConfirm = active instanceof HTMLElement && content?.contains(active) ? active : content ?? undefined
    confirming.value = true
    return
  }
  emit('close')
}

function discard() {
  beforeConfirm = undefined
  confirming.value = false
  emit('close')
}

/** 继续编辑时将焦点还给打开确认框前的抽屉控件。 */
function continueEditing() {
  const target = beforeConfirm
  beforeConfirm = undefined
  confirming.value = false
  void nextTick(() => {
    if (props.open && target?.isConnected) target.focus({ preventScroll: true })
  })
}

watch(() => props.open, open => {
  if (open) rememberOpener()
  else {
    beforeConfirm = undefined
    confirming.value = false
  }
}, { immediate: true })

watchEffect(() => {
  if (asModal.value) return
  // 抽屉的可访问名称和角色覆盖标题、表单及底部操作。
  const content = panel.value?.closest('.ant-drawer-content')
  content?.setAttribute('tabindex', '-1')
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

/** 仅在最上层抽屉处理关闭与 Tab 循环，内嵌弹窗沿用自身的焦点管理。 */
function drawerKeys(event: KeyboardEvent) {
  if (event.defaultPrevented || event.isComposing || (event.key !== 'Escape' && event.key !== 'Tab')) return
  if (confirming.value || !topDrawer()) return

  if (event.key === 'Escape') {
    if (dropdownEscapes.has(event)) return
    event.preventDefault()
    requestClose()
    return
  }

  const content = panel.value?.closest<HTMLElement>('.ant-drawer-content')
  if (!content) return
  const targets = Array.from(content.querySelectorAll<HTMLElement>(focusable)).filter(element =>
    element.tabIndex >= 0 && !element.matches(':disabled') && !element.closest('[inert]')
    && element.getClientRects().length > 0 && getComputedStyle(element).visibility === 'visible')
  const first = targets[0]
  const last = targets[targets.length - 1]
  const active = document.activeElement
  const outside = !content.contains(active)
  if (!first || outside || (event.shiftKey ? active === first || active === content : active === last)) {
    event.preventDefault()
    const next = (event.shiftKey ? last : first) ?? content
    next.focus()
  }
}

function closeOnMaskDoubleClick(event: MouseEvent) {
  if (!(event.target instanceof HTMLElement) || !event.target.classList.contains('ant-drawer-mask')) return
  if (event.target.closest('.ant-drawer-open') === topDrawer()) requestClose()
}

onMounted(() => {
  document.addEventListener('keydown', captureDropdownEscape, true)
  document.addEventListener('keydown', drawerKeys)
  document.addEventListener('dblclick', closeOnMaskDoubleClick)
})
onBeforeUnmount(() => {
  document.removeEventListener('keydown', captureDropdownEscape, true)
  document.removeEventListener('keydown', drawerKeys)
  document.removeEventListener('dblclick', closeOnMaskDoubleClick)
  restoreOpener()
})

function changed(open: boolean) {
  if (!open) restoreOpener()
  else if (topDrawer()) {
    const content = panel.value?.closest<HTMLElement>('.ant-drawer-content')
    if (content && !content.contains(document.activeElement)) content.focus({ preventScroll: true })
  }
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
  width: props.width,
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
    <div ref="panel">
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
    :focus-trigger-after-close="false" @ok="discard" @cancel="continueEditing">
    <p>当前表单有未保存的修改，关闭后将丢失。</p>
  </a-modal>
</template>

<style>
.business-drawer .ant-drawer-content-wrapper { max-inline-size: calc(100% - 20px); }
.business-drawer .ant-drawer-header { padding: 16px 24px; border-block-end-color: var(--console-border); }
.business-drawer .ant-drawer-header-title, .business-drawer .ant-drawer-title { min-inline-size: 0; }
.business-drawer .ant-drawer-close { flex: none; }
.business-drawer .ant-drawer-title { font-size: 17px; font-weight: 650; overflow-wrap: anywhere; }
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
