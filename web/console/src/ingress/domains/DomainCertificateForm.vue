<script setup lang="ts">
import { ref } from 'vue'
import { removeDomainCertificate, type PublicDomain } from '../public-api'

const props = defineProps<{ domain: PublicDomain; disabled: boolean }>()
const emit = defineEmits<{ busy: [busy: boolean]; changed: [] }>()
const open = ref(false)
const busy = ref(false)
const error = ref('')

// 只允许清理原来由域名单独持有的证书。独立 SSL 证书通过域名编辑解除关联。
async function remove() {
  if (props.disabled || busy.value || props.domain.certificate_id) return
  busy.value = true
  emit('busy', true)
  error.value = ''
  try {
    const result = await removeDomainCertificate(props.domain.host)
    if (!result.deleted) throw new Error('域名证书已变化，请重新打开核对。')
    emit('changed')
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '移除失败，请重试。'
  } finally {
    busy.value = false
    emit('busy', false)
  }
}
</script>

<template>
  <a-button danger type="text" :disabled="disabled" @click="open = true; error = ''">移除当前证书</a-button>
  <a-modal :open="open" centered :title="`移除「${domain.host}」的当前证书？`"
    ok-text="移除证书" cancel-text="取消" :ok-button-props="{ danger: true }" :confirm-loading="busy"
    :mask-closable="false" :keyboard="!busy" :closable="!busy" :cancel-button-props="{ disabled: busy }"
    @ok="remove" @cancel="open = false">
    <p>移除后依赖该证书的 HTTPS 和 WSS 入口将无法接收新连接。</p>
    <a-alert v-if="error" type="error" show-icon :message="error" />
  </a-modal>
</template>
