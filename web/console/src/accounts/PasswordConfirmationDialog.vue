<script setup lang="ts">
import { ref, useId, watch } from 'vue'

const props = withDefaults(defineProps<{
  title: string
  confirmText: string
  passwordLabel?: string
  danger?: boolean
  busy?: boolean
  error?: string
}>(), { passwordLabel: '当前账号密码' })

const emit = defineEmits<{ confirm: [password: string]; cancel: [] }>()
const field = ref<{ focus: () => void }>()
const password = ref('')
const passwordId = 'confirm-password-' + useId()

function submit() {
  if (props.busy || !password.value) return
  const input = password.value
  password.value = ''
  emit('confirm', input)
}

function cancel() {
  if (props.busy) return
  password.value = ''
  emit('cancel')
}

watch(field, input => input?.focus(), { flush: 'post' })
watch(() => props.busy, (busy, wasBusy) => {
  if (!busy && wasBusy) field.value?.focus()
}, { flush: 'post' })
</script>

<template>
  <a-modal :open="true" centered :title="title" :ok-text="confirmText" cancel-text="取消"
    :mask-closable="false" :closable="!busy" :keyboard="!busy" :confirm-loading="busy"
    :ok-button-props="{ danger, disabled: !password || busy }" :cancel-button-props="{ disabled: busy }"
    @ok="submit" @cancel="cancel">
    <slot />
    <a-alert v-if="error" class="password-confirmation-error" type="error" :message="error" show-icon />
    <a-form layout="vertical" :model="{ password }" @finish="submit">
      <a-form-item :label="passwordLabel" name="password" :html-for="passwordId" required>
        <a-input-password :id="passwordId" ref="field" v-model:value="password" :maxlength="256"
          autocomplete="current-password" :disabled="busy" />
      </a-form-item>
      <button type="submit" hidden />
    </a-form>
  </a-modal>
</template>

<style scoped>
.password-confirmation-error { margin-block-end: 12px; }
</style>
