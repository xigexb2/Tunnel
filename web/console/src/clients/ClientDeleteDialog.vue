<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, api, type Client } from '../api'

const props = defineProps<{ device: Client }>()
const emit = defineEmits<{ changed: []; close: [] }>()
const scope = new AbortController()
const deleting = ref(false)
const error = ref<{ message: string; detail?: string }>()

onBeforeUnmount(() => scope.abort())

async function submit() {
  if (deleting.value) return
  deleting.value = true
  error.value = undefined
  try {
    const result = await api<{ deleted: boolean }>(
      '/clients/' + encodeURIComponent(props.device.id), 'DELETE', undefined, scope.signal,
    )
    if (scope.signal.aborted) return
    if (!result.deleted) throw new Error('客户端删除结果未确认')
    message.success('客户端已删除')
    emit('changed')
    emit('close')
  } catch (reason) {
    if (scope.signal.aborted) return
    if (reason instanceof ApiError && reason.status === 409) {
      error.value = { message: '请先解除客户端关联的映射、路由或其他配置，再删除客户端。', detail: reason.message }
    } else if (reason instanceof ApiError && reason.status === 404) {
      error.value = { message: '当前工作区找不到此客户端，客户端列表已请求刷新。' }
      emit('changed')
    } else if (reason instanceof ApiError) {
      error.value = { message: reason.status === 403 ? '当前账号没有删除此客户端的权限。' : reason.message }
    } else {
      error.value = { message: '未收到客户端删除结果，请刷新客户端列表后核对。' }
    }
  } finally {
    deleting.value = false
  }
}
</script>

<template>
  <a-modal :open="true" :title="`删除客户端 · ${device.label}`" :confirm-loading="deleting"
    :ok-button-props="{ danger: true }" :cancel-button-props="{ disabled: deleting }" :closable="!deleting"
    :keyboard="!deleting" :mask-closable="false" ok-text="确认删除" cancel-text="取消"
    @ok="submit" @cancel="emit('close')">
    <p>删除后该客户端的接入凭据将失效，在线连接会断开。再次使用时需要重新注册。</p>
    <p>客户端 ID <code class="device-id">{{ device.id }}</code></p>
    <a-alert v-if="error" :message="error.message" :description="error.detail" type="error" show-icon />
  </a-modal>
</template>

<style scoped>
.device-id { overflow-wrap: anywhere; }
</style>
