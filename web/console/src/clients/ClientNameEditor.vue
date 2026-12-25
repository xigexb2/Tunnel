<!--
  编辑当前客户端的名称，保存后通知列表刷新。
  创建时间：2026-12-05T21:23:37+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue'
import { api, consoleSessionSignal, type Client } from '../api'
import { clientLabelError } from './client-label'

const props = defineProps<{ client: Pick<Client, 'id' | 'label' | 'note'> }>()
const emit = defineEmits<{ saved: [label: string, note: string]; close: [] }>()
const lifetime = new AbortController()
const label = ref(props.client.label)
const note = ref(props.client.note ?? '')
const inputId = 'client-name-' + useId()
const field = ref<{ focus: () => void }>()
const normalized = computed(() => label.value.trim())
const validation = computed(() => clientLabelError(normalized.value))
const saving = ref(false)
const error = ref('')

/** 保存规范化的名称，提交失败时保留输入供用户修正。 */
async function save() {
  const name = normalized.value
  if (saving.value || validation.value || (name === props.client.label && note.value.trim() === (props.client.note ?? ''))) return
  const signal = AbortSignal.any([lifetime.signal, consoleSessionSignal()])
  saving.value = true
  error.value = ''
  try {
    await api<{ updated: boolean }>(`/clients/${encodeURIComponent(props.client.id)}`, 'PATCH', { label: name, note: note.value.trim() }, signal)
    signal.throwIfAborted()
    emit('saved', name, note.value.trim())
  } catch (reason) {
    if (!signal.aborted) error.value = reason instanceof Error ? reason.message : '保存客户端名称失败'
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
  <a-modal :open="true" centered title="编辑客户端名称" ok-text="保存" cancel-text="取消"
    :focus-trigger-after-close="true" :confirm-loading="saving" :closable="!saving" :keyboard="!saving"
    :ok-button-props="{ disabled: !!validation || (normalized === client.label && note.trim() === (client.note ?? '')) || saving }"
    :cancel-button-props="{ disabled: saving }" @ok="save" @cancel="close">
    <a-form :model="{ label }" layout="vertical" @finish="save">
      <a-form-item label="客户端名称" :html-for="inputId" required
        :validate-status="validation ? 'error' : undefined" :help="validation || undefined">
        <a-input :id="inputId" ref="field" v-model:value="label" :disabled="saving"
          :aria-invalid="!!validation" :maxlength="120" />
      </a-form-item>
      <a-form-item label="客户端备注" :html-for="inputId + '-note'">
        <a-textarea :id="inputId + '-note'" v-model:value="note" :disabled="saving" :maxlength="360" :rows="3" />
      </a-form-item>
      <button type="submit" hidden />
    </a-form>
    <a-alert v-if="error" type="error" show-icon :message="error" />
  </a-modal>
</template>
