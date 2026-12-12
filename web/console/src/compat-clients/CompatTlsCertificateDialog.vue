<!--
  收集兼容客户端的 TLS 证书备用名称，触发服务端生成证书。
  创建时间：2026-12-11T22:34:41+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, useId, watch } from 'vue'
import { validAddress } from '../security/source-rules'

/** 调用方负责提交与关闭，弹窗同步生成状态和服务端错误。 */
const props = defineProps<{ busy: boolean; error?: string }>()
const emit = defineEmits<{ generate: [names: string[]]; cancel: [] }>()
const fieldId = 'compat-tls-san-' + useId()
const field = ref<{ focus: () => void }>()
const raw = ref('')
const invalid = ref('')
let opener: HTMLElement | undefined

// 接受逐行输入和粘贴的逗号分隔列表。
const names = computed(() => raw.value.trim().split(/[\s,，]+/u).filter(Boolean))

/** 核对 IP 地址或 ASCII DNS 名称，兼容通配域名和尾随根域分隔符。 */
function validCertificateName(name: string) {
  if (name.length > 253) return false
  if (validAddress(name.replace(/^\[([^\]]+)\]$/, '$1'))) return true
  const wildcard = name.startsWith('*.')
  const host = name.replace(/^\*\./, '').replace(/\.$/, '')
  const labels = host.split('.')
  if (wildcard && (labels.length < 2 || validAddress(host))) return false
  return labels.length <= 32 && labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
}

/** 校验名称范围后更新调用方，失败时让焦点回到输入。 */
function submit() {
  if (props.busy) return
  invalid.value = ''
  if (names.value.length < 1 || names.value.length > 32) {
    invalid.value = '请填写 1 至 32 个 DNS 名称或 IP 地址。'
  } else if (names.value.some(name => !validCertificateName(name))) {
    invalid.value = '请输入有效的 DNS 名称或 IP 地址。'
  }
  if (invalid.value) {
    field.value?.focus()
    return
  }
  emit('generate', names.value)
}

// 弹窗挂载后将焦点交给名称输入。
watch(field, input => input?.focus(), { flush: 'post' })
onMounted(() => {
  if (document.activeElement instanceof HTMLElement) opener = document.activeElement
})
onBeforeUnmount(() => {
  // 调用方卸载弹窗后，把焦点还给证书生成入口。
  void nextTick(() => opener?.isConnected && opener.focus({ preventScroll: true }))
})
</script>

<template>
  <a-modal :open="true" centered title="生成自签 TLS 证书" ok-text="生成证书" cancel-text="取消"
    :confirm-loading="busy" :mask-closable="false" :keyboard="!busy" :closable="!busy"
    :cancel-button-props="{ disabled: busy }" :ok-button-props="{ disabled: !raw.trim() }"
    @ok="submit" @cancel="emit('cancel')">
    <p>生成证书会替换已保存的服务端证书和私钥。</p>
    <a-alert v-if="error" class="compat-certificate-error" type="error" show-icon :message="error" />
    <a-form layout="vertical">
      <a-form-item label="证书备用名称（SAN）" :html-for="fieldId" required
        :validate-status="invalid ? 'error' : undefined" :help="invalid || undefined"
        extra="填写客户端连接时使用的 DNS 名称或 IP 地址，以换行或逗号分隔。最多 32 个。">
        <a-textarea :id="fieldId" ref="field" v-model:value="raw" :rows="4" :maxlength="8192"
          :aria-invalid="Boolean(invalid)" :disabled="busy" spellcheck="false" @change="invalid = ''" />
      </a-form-item>
    </a-form>
  </a-modal>
</template>

<style scoped>
.compat-certificate-error { margin-block-end: 12px; }
</style>
