<!--
  以加密请求发送信任库密码并下载中微子客户端所需的 JKS 文件。
  创建时间：2026-12-11T22:40:24+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { onScopeDispose, ref, useId, watch } from 'vue'
import { credentialAttachment } from '../accounts/credential-api'
import { ApiError } from '../api'

const props = defineProps<{ configured: boolean; disabled: boolean; revision: number }>()
const emit = defineEmits<{ conflict: [] }>()
const id = useId()
const lifetime = new AbortController()
const opened = ref(false)
const busy = ref(false)
const password = ref('')
const error = ref('')
const field = ref<{ focus: () => void }>()
let staleRevision = false

/** 关闭弹窗时立即释放密码。 */
function close() {
  if (busy.value) return
  opened.value = false
  password.value = ''
  error.value = ''
}

// 密码控件在弹窗打开时才挂载。
watch(field, input => input?.focus(), { flush: 'post' })

/** 弹窗离场后把焦点还给下载入口。 */
function restoreFocus() {
  if (staleRevision) {
    staleRevision = false
    emit('conflict')
    return
  }
  document.getElementById(`${id}-download`)?.focus({ preventScroll: true })
}

/** 请求服务端导出 JKS，完成后释放本地下载链接。 */
async function download() {
  if (busy.value || props.disabled || !props.configured || !password.value || password.value.length > 1024) return
  busy.value = true
  error.value = ''
  try {
    const blob = await credentialAttachment('/settings/compat-clients/neutrino/truststore', {
      password: password.value,
      revision: props.revision,
    }, lifetime.signal)
    if (lifetime.signal.aborted) return
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = 'neutrino-trust.jks'
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
    busy.value = false
    close()
  } catch (reason) {
    if (lifetime.signal.aborted) return
    if (reason instanceof ApiError && reason.status === 409) {
      staleRevision = true
      busy.value = false
      close()
      return
    }
    error.value = reason instanceof Error ? reason.message : '无法下载 JKS 信任库。'
  } finally {
    busy.value = false
  }
}

onScopeDispose(() => lifetime.abort())
</script>

<template>
  <a-button :id="`${id}-download`" :disabled="disabled || !configured" :aria-describedby="configured ? undefined : `${id}-missing`"
    @click="opened = true">下载 JKS 信任库</a-button>
  <span v-if="!configured" :id="`${id}-missing`" class="truststore-hint">保存 TLS 证书后可下载信任库。</span>
  <a-modal :open="opened" centered destroy-on-close title="下载中微子 JKS 信任库"
    ok-text="下载" cancel-text="取消" :confirm-loading="busy" :keyboard="!busy" :closable="!busy" :mask-closable="!busy"
    :after-close="restoreFocus" :focus-trigger-after-close="false"
    :ok-button-props="{ disabled: !password || disabled || !configured }" :cancel-button-props="{ disabled: busy }"
    @ok="download" @cancel="close">
    <a-alert v-if="error" class="truststore-error" type="error" show-icon :message="error" role="alert" />
    <a-form :model="{ password }" layout="vertical" @finish="download">
      <a-form-item label="信任库密码" :html-for="`${id}-password`" required extra="客户端配置须使用相同的信任库密码。">
        <a-input-password :id="`${id}-password`" ref="field" v-model:value="password" :maxlength="1024"
          :disabled="busy" aria-required="true" autocomplete="new-password" spellcheck="false" />
      </a-form-item>
      <button type="submit" hidden />
    </a-form>
  </a-modal>
</template>

<style scoped>
.truststore-hint { color: var(--console-muted); }
.truststore-error { margin-block-end: 12px; }
</style>
