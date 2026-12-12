<!--
  按需显示已保存的 FRP 凭据并支持下载公开的 PEM 材料。
  创建时间：2026-12-11T22:35:29+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { revealFrpCompatSettings } from './api'
import type { FrpRevealableCredential } from './frp-form'

const props = defineProps<{ field: FrpRevealableCredential; revision: number }>()
const emit = defineEmits<{ close: []; conflict: [] }>()
const lifetime = new AbortController()
const revealed = ref<string | null>()
const error = ref('')
const closeButton = ref<{ focus: () => void }>()
let opener: HTMLElement | undefined

/** 区分用于验证服务端的证书和服务端用于验证客户端证书的 CA。 */
const pemName = computed(() => {
  if (props.field.key === 'tls_cert_pem') return 'frp-ca.pem'
  if (props.field.key === 'tls_trusted_ca_pem') return 'frp-client-ca.pem'
})

/** 弹窗只保留所选材料，取消后中止读取并释放显示状态。 */
onMounted(async () => {
  if (document.activeElement instanceof HTMLElement) opener = document.activeElement
  await nextTick()
  if (lifetime.signal.aborted) return
  // 将焦点移入弹窗，使入场时也能按 Escape 关闭。
  closeButton.value?.focus()
  try {
    const current = await revealFrpCompatSettings(lifetime.signal)
    if (lifetime.signal.aborted) return
    if (current.revision !== props.revision) {
      emit('conflict')
      error.value = 'FRP 设置已更新。请关闭窗口并重新加载设置。'
      return
    }
    revealed.value = current[props.field.key]
  } catch (reason) {
    if (!lifetime.signal.aborted) {
      error.value = reason instanceof Error ? reason.message : '无法查看已保存的配置，请重试。'
    }
  }
})
onBeforeUnmount(() => {
  lifetime.abort()
  // 父组件会卸载已关闭的弹窗，需在弹窗移除后重置原控件的焦点。
  void nextTick(() => opener?.isConnected && opener.focus({ preventScroll: true }))
})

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
    <a-alert v-if="error" type="error" :message="error" show-icon role="alert" />
    <a-spin v-else-if="revealed === undefined" aria-label="正在读取已保存的配置" />
    <p v-else-if="revealed === null">当前未配置。</p>
    <pre v-else class="frp-revealed" tabindex="0">{{ revealed }}</pre>
    <template #footer>
      <a-button v-if="pemName && revealed" type="primary" @click="download">下载 PEM</a-button>
      <a-button ref="closeButton" @click="emit('close')">关闭</a-button>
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
