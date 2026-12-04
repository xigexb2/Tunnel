<script setup lang="ts">
defineProps<{ tcpmux: boolean; requiresPassword?: boolean }>()
const routeUser = defineModel<string>('routeUser', { required: true })
const username = defineModel<string>('username', { required: true })
const password = defineModel<string>('password', { required: true })
</script>

<template>
  <a-form-item label="匹配 Basic 用户名（可选）" html-for="public-route-user">
    <a-input id="public-route-user" v-model:value="routeUser" placeholder="留空作为默认路由" />
    <template #extra>
      从请求的 <code>{{ tcpmux ? 'Proxy-Authorization' : 'Authorization' }}</code> 头读取用户名并优先匹配这条路由。
      如需验证密码，请配置 Basic 认证并填写相同的用户名。
    </template>
  </a-form-item>
  <div class="public-authentication">
    <a-form-item label="Basic 认证用户名" html-for="public-user" :required="Boolean(password)">
      <a-input id="public-user" v-model:value="username" placeholder="留空关闭 Basic 认证" />
    </a-form-item>
    <a-form-item label="Basic 认证密码" html-for="public-password" :required="Boolean(username.trim()) && !requiresPassword">
      <a-input-password id="public-password" v-model:value="password" autocomplete="new-password"
        :placeholder="requiresPassword ? '留空保留原密码' : '12–256 字节'" />
    </a-form-item>
  </div>
</template>

<style scoped>
.public-authentication { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
@media (max-width: 560px) { .public-authentication { grid-template-columns: minmax(0, 1fr); gap: 0; } }
</style>
