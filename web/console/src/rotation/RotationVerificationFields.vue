<script setup lang="ts">
const password = defineModel<string>('password', { required: true })
const code = defineModel<string>('code', { required: true })
</script>

<template>
  <a-form-item label="当前登录密码">
    <a-input-password v-model:value="password" autocomplete="current-password" aria-label="当前登录密码"
      :maxlength="256" />
  </a-form-item>
  <a-form-item label="认证器验证码" extra="输入独立认证器当前显示的 6 位数字。">
    <a-input v-model:value="code" inputmode="numeric" autocomplete="one-time-code" aria-label="认证器验证码"
      :maxlength="6" />
  </a-form-item>
</template>
