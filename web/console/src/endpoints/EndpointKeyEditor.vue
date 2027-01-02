<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue'
import { consoleSessionSignal } from '../api'
import { credentialApi } from '../accounts/credential-api'
import IdentityConfirmationDialog from '../accounts/IdentityConfirmationDialog.vue'
import type { Verification } from '../accounts/verification'

const props = defineProps<{ endpoint: Pick<{ id: string; name: string }, 'id' | 'name'> }>()
const emit = defineEmits<{ saved: []; close: [] }>()
const lifetime = new AbortController()
const endpointKey = ref('')
const normalized = computed(() => endpointKey.value.trim())
const valid = computed(() => /^[0-9a-f]{64}$/.test(normalized.value))
const confirming = ref(false)
const saving = ref(false)
const generatorError = ref('')
const confirmError = ref('')
const inputId = 'replacement-endpoint-key-' + useId()
const field = ref<{ focus: () => void }>()

function generate() {
  if (typeof globalThis.crypto?.getRandomValues !== 'function') {
    generatorError.value = '当前浏览器无法生成安全随机数，请手动填写密钥'
    return
  }
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(32))
  endpointKey.value = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
  bytes.fill(0)
  generatorError.value = ''
  field.value?.focus()
}

function next() {
  if (!valid.value || confirming.value || saving.value) return
  confirmError.value = ''
  confirming.value = true
}

function back() {
  if (saving.value) return
  confirming.value = false
  confirmError.value = ''
}

async function save(verification: Verification) {
  if (!valid.value || !confirming.value || saving.value) return
  const signal = AbortSignal.any([lifetime.signal, consoleSessionSignal()])
  saving.value = true
  confirmError.value = ''
  try {
    const result = await credentialApi<{ updated: boolean }>(`/endpoints/${encodeURIComponent(props.endpoint.id)}/key`, 'PUT', { client_key: normalized.value, ...verification }, signal, 30_000)
    signal.throwIfAborted()
    if (result.updated !== true) throw new Error('服务端未确认密钥已更新，请核对当前密钥后重试')
    endpointKey.value = ''
    emit('saved')
  } catch (reason) {
    if (!signal.aborted) confirmError.value = reason instanceof Error ? reason.message : '保存 Endpoint 密钥失败'
  } finally {
    saving.value = false
  }
}

function close() {
  endpointKey.value = ''
  emit('close')
}

watch(field, input => input?.focus(), { flush: 'post' })
onUnmounted(() => {
  lifetime.abort()
  endpointKey.value = ''
})
</script>

<template>
  <IdentityConfirmationDialog v-if="confirming" title="确认修改 Endpoint 密钥" confirm-text="保存"
    :busy="saving" :error="confirmError" @confirm="save" @cancel="back">
    <p>保存后，Endpoint「{{ endpoint.name }}」的旧密钥将失效。现有控制连接会全部断开，请同步更新 Endpoint 配置。</p>
    <p>Endpoint 需要使用新密钥和 root.pem 重新申领设备证书。</p>
  </IdentityConfirmationDialog>
  <a-modal v-else :open="true" centered title="编辑 Endpoint 密钥" ok-text="下一步" cancel-text="取消"
    :ok-button-props="{ disabled: !valid }" @ok="next" @cancel="close">
    <a-form :model="{ endpointKey }" layout="vertical" @finish="next">
      <a-form-item label="新 Endpoint 密钥" :html-for="inputId" required
        :validate-status="endpointKey && !valid ? 'error' : undefined" help="请输入 64 位小写十六进制字符">
        <a-input-password :id="inputId" ref="field" v-model:value="endpointKey" autocomplete="new-password"
          :spellcheck="false" :maxlength="128" :aria-invalid="!!endpointKey && !valid" />
      </a-form-item>
      <a-button html-type="button" @click="generate">生成随机密钥</a-button>
      <button type="submit" hidden />
    </a-form>
    <a-alert v-if="generatorError" class="key-generator-error" type="error" show-icon :message="generatorError" />
  </a-modal>
</template>

<style scoped>
.key-generator-error { margin-block-start: 8px; }
</style>
