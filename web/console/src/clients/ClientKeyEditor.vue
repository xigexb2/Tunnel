<!--
  录入新的客户端密钥并通过二次身份验证后提交。
  创建时间：2026-12-05T21:23:37+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue'
import { consoleSessionSignal, type Client } from '../api'
import { credentialApi } from '../accounts/credential-api'
import IdentityConfirmationDialog from '../accounts/IdentityConfirmationDialog.vue'
import type { Verification } from '../accounts/verification'

const props = defineProps<{ client: Pick<Client, 'id' | 'label' | 'client_type'> }>()
const emit = defineEmits<{ saved: []; close: [] }>()
const lifetime = new AbortController()
const clientKey = ref('')
const normalized = computed(() => clientKey.value.trim())
const valid = computed(() => /^[0-9a-f]{64}$/.test(normalized.value))
const confirming = ref(false)
const saving = ref(false)
const generatorError = ref('')
const confirmError = ref('')
const inputId = 'replacement-client-key-' + useId()
const field = ref<{ focus: () => void }>()

/** 生成 32 字节安全随机数并编码成客户端要求的格式。 */
function generate() {
  if (typeof globalThis.crypto?.getRandomValues !== 'function') {
    generatorError.value = '当前浏览器无法生成安全随机数，请手动填写密钥'
    return
  }
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(32))
  clientKey.value = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
  bytes.fill(0)
  generatorError.value = ''
  field.value?.focus()
}

/** 通过格式校验后打开身份确认，暂存新值供下一步提交。 */
function next() {
  if (!valid.value || confirming.value || saving.value) return
  confirmError.value = ''
  confirming.value = true
}

/** 取消二次确认后返回密钥输入，以便核对或修改。 */
function back() {
  if (saving.value) return
  confirming.value = false
  confirmError.value = ''
}

/** 只通过路径绑定的凭据挑战发送密钥和验证码或密码。 */
async function save(verification: Verification) {
  if (!valid.value || !confirming.value || saving.value) return
  const signal = AbortSignal.any([lifetime.signal, consoleSessionSignal()])
  const path = `/clients/${encodeURIComponent(props.client.id)}/key`
  saving.value = true
  confirmError.value = ''
  try {
    const result = await credentialApi<{ updated: boolean }>(path, 'PUT', { client_key: normalized.value, ...verification }, signal, 30_000)
    signal.throwIfAborted()
    if (result.updated !== true) throw new Error('服务端未确认密钥已更新，请核对当前密钥后重试')
    clientKey.value = ''
    emit('saved')
  } catch (reason) {
    if (!signal.aborted) confirmError.value = reason instanceof Error ? reason.message : '保存客户端密钥失败'
  } finally {
    saving.value = false
  }
}

/** 退出编辑时丢弃暂存密钥。 */
function close() {
  clientKey.value = ''
  emit('close')
}

// 首次挂载和退回编辑时，焦点落在密钥字段上。
watch(field, input => input?.focus(), { flush: 'post' })
onUnmounted(() => {
  lifetime.abort()
  clientKey.value = ''
})
</script>

<template>
  <IdentityConfirmationDialog v-if="confirming" title="确认修改客户端密钥" confirm-text="验证并保存"
    :busy="saving" :error="confirmError" @confirm="save" @cancel="back">
    <p>保存后，客户端「{{ client.label }}」的旧密钥将失效。该客户端的现有连接将全部断开，请同步更新客户端配置。</p>
    <p v-if="client.client_type === 'native'">旧设备证书会失效。直连客户端可用新密钥和根证书重新领证，使用证书包的客户端请重新下载并部署。</p>
  </IdentityConfirmationDialog>
  <a-modal v-else :open="true" centered title="编辑客户端密钥" ok-text="下一步" cancel-text="取消"
    :ok-button-props="{ disabled: !valid }" @ok="next" @cancel="close">
    <a-form :model="{ clientKey }" layout="vertical" @finish="next">
      <a-form-item label="新客户端密钥" :html-for="inputId" required
        :validate-status="clientKey && !valid ? 'error' : undefined" help="请输入 64 位小写十六进制字符">
        <a-input-password :id="inputId" ref="field" v-model:value="clientKey" autocomplete="new-password"
          :spellcheck="false" :maxlength="128" :aria-invalid="!!clientKey && !valid" />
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
