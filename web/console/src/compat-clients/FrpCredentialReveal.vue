<!--
  按需显示已保存的 FRP 凭据并支持下载公开的 PEM 材料。
  创建时间：2026-12-11T22:35:29+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref } from 'vue'
import { revealFrpCompatSettings } from './api'
import type { FrpRevealableCredential } from './frp-form'

const props = defineProps<{ field: FrpRevealableCredential }>()
const emit = defineEmits<{ close: [] }>()
const lifetime = new AbortController()
const revealed = ref<string | null>()
const error = ref('')

/** 区分用于验证服务端的证书和服务端用于验证客户端证书的 CA。 */
const pemName = computed(() => {
  if (props.field.key === 'tls_cert_pem') return 'frp-ca.pem'
  if (props.field.key === 'tls_trusted_ca_pem') return 'frp-client-ca.pem'
})

/** 弹窗只保留所选材料，取消后中止读取并释放显示状态。 */
onMounted(async () => {
  try {
    const current = await revealFrpCompatSettings(lifetime.signal)
    if (!lifetime.signal.aborted) revealed.value = current[props.field.key]
  } catch (reason) {
    if (!lifetime.signal.aborted) {
      error.value = reason instanceof Error ? reason.message : '无法查看已保存的配置，请重试。'
    }
  }
})
onScopeDispose(() => lifetime.abort())

/** 下载当前显示的公开 PEM 材料。 */
function download() {
  if (!pemName.value || !revealed.value) return
  const url = URL.createObjectURL(new Blob([revealed.value], { type: 'application/x-pem-file' }))
  const link = document.createElement('a')
  link.href = url
  link.download = pemName.value
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1_000)
}
</script>

<template>
  <a-modal :open="true" :title="'已保存的' + field.label" centered @cancel="emit('close')">
    <a-alert v-if="error" type="error" :message="error" show-icon />
    <a-spin v-else-if="revealed === undefined" aria-label="正在读取已保存的配置" />
    <p v-else-if="revealed === null">当前未配置。</p>
    <pre v-else class="frp-revealed" tabindex="0">{{ revealed }}</pre>
    <template #footer>
      <a-button v-if="pemName && revealed" type="primary" @click="download">下载 PEM</a-button>
      <a-button @click="emit('close')">关闭</a-button>
    </template>
  </a-modal>
</template>

<style scoped>
.frp-revealed {
  max-block-size: 60vh;
  overflow: auto;
  overflow-wrap: anywhere;
  white-space: pre-wrap;
  user-select: text;
  margin: 0;
  padding: 12px;
  background: var(--console-surface-muted);
  border-radius: 8px;
}
</style>
