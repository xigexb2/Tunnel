<!--
  编辑当前客户端的名称和备注，保存后通知列表刷新。
  创建时间：2026-12-05T21:23:37+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue'
import { api, consoleSessionSignal, type Client } from '../api'
import { clientLabelError, clientNoteError } from './client-label'

const props = defineProps<{ client: Pick<Client, 'id' | 'label' | 'note'> }>()
type ClientPatch = Partial<Pick<Client, 'label' | 'note'>>
const emit = defineEmits<{ saved: [patch: ClientPatch]; close: [] }>()
const lifetime = new AbortController()
const label = ref(props.client.label)
const note = ref(props.client.note ?? '')
const inputId = 'client-name-' + useId()
const field = ref<{ focus: () => void }>()
const normalized = computed(() => label.value.trim())
const labelError = computed(() => clientLabelError(normalized.value))
const noteError = computed(() => clientNoteError(note.value.trim()))
const validation = computed(() => labelError.value || noteError.value)
const changes = computed(() => {
  const patch: ClientPatch = {}
  if (normalized.value !== props.client.label) patch.label = normalized.value
  if (note.value.trim() !== (props.client.note ?? '')) patch.note = note.value.trim()
  return patch
})
const saving = ref(false)
const disabled = computed(() => saving.value || !!validation.value || !Object.keys(changes.value).length)
const error = ref('')

/** 仅保存本次修改的字段，提交失败时保留输入供用户修正。 */
async function save() {
  if (disabled.value) return
  const patch = changes.value
  const signal = AbortSignal.any([lifetime.signal, consoleSessionSignal()])
  saving.value = true
  error.value = ''
  try {
    await api<{ updated: boolean }>(`/clients/${encodeURIComponent(props.client.id)}`, 'PATCH', patch, signal)
    signal.throwIfAborted()
    emit('saved', patch)
  } catch (reason) {
    if (!signal.aborted) error.value = reason instanceof Error ? reason.message : '保存客户端资料失败'
  } finally {
    saving.value = false
  }
}

/** 提交期间锁定关闭入口，等待服务端返回结果。 */
function close() {
  if (!saving.value) emit('close')
}

// 弹窗内容挂载后直接定位到名称输入框。
watch(field, input => input?.focus(), { flush: 'post' })
onUnmounted(() => lifetime.abort())
</script>

<template>
  <a-modal :open="true" centered title="编辑客户端资料" ok-text="保存" cancel-text="取消"
    :focus-trigger-after-close="true" :confirm-loading="saving" :closable="!saving" :keyboard="!saving"
    :ok-button-props="{ disabled }"
    :cancel-button-props="{ disabled: saving }" @ok="save" @cancel="close">
    <a-form :model="{ label, note }" layout="vertical" @finish="save">
      <a-form-item label="客户端名称" :html-for="inputId" required
        :validate-status="labelError ? 'error' : undefined" :help="labelError || undefined">
        <a-input :id="inputId" ref="field" v-model:value="label" :disabled="saving"
          :aria-invalid="!!labelError" :maxlength="120" />
      </a-form-item>
      <a-form-item label="客户端备注" :html-for="inputId + '-note'"
        :validate-status="noteError ? 'error' : undefined" :help="noteError || undefined">
        <a-input :id="inputId + '-note'" v-model:value="note" :aria-invalid="!!noteError" :disabled="saving" :maxlength="360" />
      </a-form-item>
      <button type="submit" hidden />
    </a-form>
    <a-alert v-if="error" type="error" show-icon :message="error" />
  </a-modal>
</template>
