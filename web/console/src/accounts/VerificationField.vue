<!--
  按认证方式渲染密码或六位动态码输入，并通过标签与公共焦点方法支持键盘交互。
  创建时间：2026-12-05T15:51:00+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { ref } from 'vue'

/** 标签关联指定输入，密码标签可随业务覆盖，忙碌时禁用输入。 */
defineProps<{ id: string; useCode?: boolean; passwordLabel?: string; busy?: boolean }>()
const value = defineModel<string>({ required: true })
const input = ref<{ focus: () => void }>()

/** 由外层弹窗在组件挂载或重试时聚焦当前实际输入。 */
defineExpose({ focus: () => input.value?.focus() })
</script>

<template>
  <a-form-item :label="useCode ? '双因素验证码' : passwordLabel ?? '当前账号密码'" :html-for="id" required>
    <a-input v-if="useCode" :id="id" ref="input" v-model:value="value" inputmode="numeric"
      autocomplete="one-time-code" :maxlength="6" :disabled="busy" />
    <a-input-password v-else :id="id" ref="input" v-model:value="value"
      autocomplete="current-password" :maxlength="256" :disabled="busy" />
  </a-form-item>
</template>
