<script setup lang="ts">
import { useId } from 'vue'

defineProps<{ disabled?: boolean }>()
const password = defineModel<string>('password', { required: true })
const code = defineModel<string>('code', { required: true })
const id = useId()
</script>

<template>
  <a-form-item label="当前登录密码" :html-for="id + '-password'" required>
    <a-input-password :id="id + '-password'" v-model:value="password" autocomplete="current-password"
      :maxlength="256" :disabled="disabled" />
  </a-form-item>
  <a-form-item label="认证器验证码" :html-for="id + '-code'" extra="输入独立认证器当前显示的 6 位数字。" required>
    <a-input :id="id + '-code'" v-model:value="code" inputmode="numeric" autocomplete="one-time-code"
      :maxlength="6" :disabled="disabled" />
  </a-form-item>
</template>
