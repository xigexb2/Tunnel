<!--
  敏感操作的身份确认弹窗，根据当前会话选择密码或双因素验证码。
  创建时间：2026-12-05T15:56:47+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { ref, useId, watch } from 'vue'
import { useConsole } from '../store'
import VerificationField from './VerificationField.vue'
import { verificationInput, type Verification } from './verification'

/** 调用方通过默认插槽展示操作后果，通过忙碌和错误属性同步请求状态。 */
const props = withDefaults(defineProps<{
  title: string
  confirmText: string
  passwordLabel?: string
  danger?: boolean
  busy?: boolean
  error?: string
}>(), { passwordLabel: '当前账号密码' })

/** 每次确认只派发当前认证方式对应的字段，调用方负责实际请求。 */
const emit = defineEmits<{ confirm: [verification: Verification]; cancel: [] }>()
const state = useConsole()
const field = ref<{ focus: () => void }>()
// 认证输入只保留在当前弹窗中，提交时立即清空。
const response = ref('')
const fieldId = 'confirm-identity-' + useId()

/** 校验输入格式并派发确认事件，供调用方提交受保护的请求。 */
function submit() {
  const input = verificationInput(response.value, state.account?.two_factor_enabled === true)
  if (props.busy || !input) return
  response.value = ''
  emit('confirm', input)
}

/** 空闲时清空认证输入并请求关闭。 */
function cancel() {
  if (props.busy) return
  response.value = ''
  emit('cancel')
}

// 弹窗打开、认证方式切换或一次请求结束后，将焦点交还可用的认证输入。
watch(field, input => input?.focus(), { flush: 'post' })
watch(() => state.account?.two_factor_enabled, () => { response.value = ''; field.value?.focus() }, { flush: 'post' })
watch(() => props.busy, (busy, wasBusy) => {
  if (!busy && wasBusy) field.value?.focus()
}, { flush: 'post' })
</script>

<template>
  <!-- 请求进行期间锁定关闭入口，避免重复确认或提前离开结果反馈。 -->
  <a-modal :open="true" centered :title="title" :ok-text="confirmText" cancel-text="取消"
    :mask-closable="false" :closable="!busy" :keyboard="!busy" :confirm-loading="busy"
    :ok-button-props="{ danger, disabled: !verificationInput(response, state.account?.two_factor_enabled === true) || busy }"
    :cancel-button-props="{ disabled: busy }"
    @ok="submit" @cancel="cancel">
    <slot />
    <a-alert v-if="error" class="password-confirmation-error" type="error" :message="error" show-icon />
    <a-form :model="{ response }" layout="vertical" @finish="submit">
      <VerificationField :id="fieldId" ref="field" v-model="response" :use-code="state.account?.two_factor_enabled"
        :password-label="passwordLabel" :busy="busy" />
      <button type="submit" hidden />
    </a-form>
  </a-modal>
</template>

<style scoped>
.password-confirmation-error { margin-block-end: 12px; }
</style>
