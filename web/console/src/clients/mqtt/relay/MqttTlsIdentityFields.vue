<script setup lang="ts">
import { computed, useId } from 'vue'
import { certificateLimit, newTlsIdentity, privateKeyLimit, type TlsIdentityDraft } from './tls-identity'

const draft = defineModel<TlsIdentityDraft>({ required: true })
const props = defineProps<{ label: string; stored?: boolean; readonly?: boolean; pqc: boolean }>()
const fieldId = 'mqtt-broker-identity-' + useId()
const options = computed(() => [
  { value: 'keep', label: props.stored ? '保留已保存的客户端证书' : '不配置客户端证书' },
  { value: 'replace', label: props.stored ? '替换客户端证书和私钥' : '配置客户端证书和私钥' },
  ...(props.stored ? [{ value: 'remove', label: '移除已保存的客户端证书' }] : []),
])

function changeMode(mode: TlsIdentityDraft['mode']) {
  draft.value = newTlsIdentity(mode)
}
</script>

<template>
  <details v-if="!readonly" class="broker-identity">
    <summary>{{ label }}的 Broker 客户端证书</summary>
    <div class="identity-fields">
      <a-form-item label="双向 TLS" :html-for="fieldId"
        :extra="pqc ? '填写 ML-DSA-87 客户端证书链和匹配的未加密 PKCS #8 私钥。' : 'Broker 要求双向认证时，填写客户端证书链和匹配的未加密私钥。'">
        <a-select :id="fieldId" :value="draft.mode" :options="options" @update:value="changeMode" />
      </a-form-item>
      <template v-if="draft.mode === 'replace'">
        <a-form-item label="PEM 客户端证书链" :html-for="fieldId + '-cert'" required>
          <a-textarea :id="fieldId + '-cert'" :value="draft.certificate" :rows="4" :maxlength="certificateLimit"
            :spellcheck="false" @update:value="(certificate: string) => draft = { ...draft, certificate }" />
        </a-form-item>
        <a-form-item label="PEM 客户端私钥" :html-for="fieldId + '-key'" required>
          <a-textarea :id="fieldId + '-key'" :value="draft.key" :rows="4" :maxlength="privateKeyLimit"
            :spellcheck="false" autocomplete="off" @update:value="(key: string) => draft = { ...draft, key }" />
        </a-form-item>
      </template>
    </div>
  </details>
  <p v-else class="broker-identity-status">Broker 客户端证书{{ stored ? '已配置' : '未配置' }}</p>
</template>

<style scoped>
.broker-identity { margin-block: 0 16px; }
.broker-identity summary { cursor: pointer; color: var(--console-link, var(--ant-color-primary)); }
.broker-identity summary:focus-visible { outline-offset: 2px; }
.identity-fields { padding: 12px 12px 0; }
.broker-identity-status { color: var(--console-muted); }
</style>
