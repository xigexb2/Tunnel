<!--
  中微子穿透管理页，统一保存监听设置、客户端凭据、TLS 材料和业务映射。
  创建时间：2026-12-11T22:37:03+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { computed, defineAsyncComponent, nextTick, onMounted, onScopeDispose, reactive, ref, useId } from 'vue'
import { Switch } from 'ant-design-vue'
import { ApiError } from '../api'
import {
  generateNeutrinoCompatTlsCertificate, getNeutrinoCompatSettings, revealNeutrinoCompatSettings, saveNeutrinoCompatSettings,
  type NeutrinoCompatSettings, type NeutrinoCompatUpdate, type NeutrinoCredential, type NeutrinoMapping,
} from './api'
import CompatRuntimeStatus from './CompatRuntimeStatus.vue'
import CompatTlsCertificateDialog from './CompatTlsCertificateDialog.vue'
import NeutrinoCredentials from './NeutrinoCredentials.vue'
import NeutrinoMappings from './NeutrinoMappings.vue'
import NeutrinoTlsFields from './NeutrinoTlsFields.vue'
import NeutrinoTruststore from './NeutrinoTruststore.vue'
import { checkNeutrinoPayload, neutrinoListen } from './neutrino-fields'

const ClientConfigPreview = defineAsyncComponent(() => import('./ClientConfigPreview.vue'))
const id = useId()
const lifetime = new AbortController()
const settings = ref<NeutrinoCompatSettings>()
const draft = reactive({ enabled: false, plain_listen: '', tls_listen: '', mappings: [] as NeutrinoMapping[] })
const credentials = ref<NeutrinoCredential[] | null>()
const certificate = ref<string | null>()
const privateKey = ref<string | null>()
const loading = ref(false)
const reloadButton = ref<{ focus: () => void }>()
const checkingRuntime = ref(false)
const saving = ref(false)
const generating = ref(false)
const generationOpen = ref(false)
const generationError = ref('')
const conflict = ref(false)
const error = ref('')
const feedback = ref('')
const busy = computed(() => loading.value || checkingRuntime.value || saving.value || generating.value)
const disabled = computed(() => busy.value || conflict.value)
const clearTls = computed(() => certificate.value === null && privateKey.value === null)
const tlsChanged = computed(() => certificate.value !== undefined || privateKey.value !== undefined)
const dirty = computed(() => !!settings.value && (draft.enabled !== settings.value.enabled
  || draft.plain_listen !== settings.value.plain_listen || draft.tls_listen !== (settings.value.tls_listen ?? '')
  || JSON.stringify(draft.mappings) !== JSON.stringify(settings.value.mappings)
  || credentials.value !== undefined || tlsChanged.value))

/** 用服务端返回的摘要初始化表单，释放上一次保存或编辑的凭据。 */
function applySettings(value: NeutrinoCompatSettings) {
  settings.value = value
  draft.enabled = value.enabled
  draft.plain_listen = value.plain_listen
  draft.tls_listen = value.tls_listen ?? ''
  draft.mappings = value.mappings.map(mapping => ({ ...mapping }))
  credentials.value = undefined
  certificate.value = undefined
  privateKey.value = undefined
  conflict.value = false
}

/** 加载设置，读取失败时保留当前草稿。 */
async function load() {
  if (busy.value) return
  loading.value = true
  error.value = ''
  feedback.value = ''
  try {
    applySettings(await getNeutrinoCompatSettings(lifetime.signal))
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取中微子设置失败。'
  } finally {
    loading.value = false
  }
}

/** 刷新运行状态，配置发生并发更新时保留待保存的修改。 */
async function refreshRuntime() {
  const current = settings.value
  if (!current || disabled.value) return
  checkingRuntime.value = true
  error.value = ''
  try {
    const latest = await getNeutrinoCompatSettings(lifetime.signal)
    if (latest.revision === current.revision) settings.value = latest
    else if (dirty.value) conflict.value = true
    else applySettings(latest)
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取中微子运行状态失败。'
  } finally {
    checkingRuntime.value = false
  }
}

/** 防止编辑器将读取的凭据与其他版本的配置混用。 */
async function reveal(signal: AbortSignal) {
  const latest = await revealNeutrinoCompatSettings(AbortSignal.any([signal, lifetime.signal]))
  if (latest.revision !== settings.value?.revision) {
    conflict.value = true
    throw new Error('中微子设置已更新。请关闭编辑器，重新加载后再修改。')
  }
  return latest
}

/** 导出的证书版本已过期时，保留草稿并将焦点移到重新加载操作。 */
async function truststoreConflict() {
  conflict.value = true
  await nextTick()
  reloadButton.value?.focus()
}

/** 汇总公开字段及明确修改的凭据与证书，校验组合状态。 */
function submission(current: NeutrinoCompatSettings): NeutrinoCompatUpdate {
  const plain = neutrinoListen(draft.plain_listen, '明文监听地址')
  const tls = !clearTls.value && draft.tls_listen.trim() ? neutrinoListen(draft.tls_listen, 'TLS 监听地址') : null
  const hasCertificate = certificate.value === undefined ? current.tls_cert_pem_configured : Boolean(certificate.value)
  const hasKey = privateKey.value === undefined ? current.tls_key_pem_configured : Boolean(privateKey.value)
  if (hasCertificate !== hasKey || (tls && !hasCertificate)) throw new Error('使用 TLS 监听须同时配置 PEM 证书链和私钥。')
  if (hasCertificate && plain === (tls ?? '0.0.0.0:9656')) throw new Error('明文与 TLS 监听地址须使用不同的监听端点。')
  const hasCredentials = credentials.value === undefined ? current.credentials_configured : !!credentials.value?.length
  if (draft.enabled && !hasCredentials) throw new Error('启用中微子穿透前请至少配置一条客户端凭据。')
  const input: NeutrinoCompatUpdate = {
    revision: current.revision, enabled: draft.enabled, plain_listen: plain, tls_listen: tls, mappings: draft.mappings,
  }
  if (credentials.value !== undefined) input.credentials = credentials.value
  if (certificate.value !== undefined) input.tls_cert_pem = certificate.value
  if (privateKey.value !== undefined) input.tls_key_pem = privateKey.value
  checkNeutrinoPayload(input)
  return input
}

/** 保存已校验的完整配置，冲突时仍保留草稿供操作人核对。 */
async function save() {
  const current = settings.value
  if (!current || disabled.value || !dirty.value) return
  saving.value = true
  error.value = ''
  feedback.value = ''
  try {
    applySettings(await saveNeutrinoCompatSettings(submission(current), lifetime.signal))
    feedback.value = '中微子穿透设置已保存。'
  } catch (reason) {
    if (!lifetime.signal.aborted) {
      conflict.value = reason instanceof ApiError && reason.status === 409
      error.value = reason instanceof Error ? reason.message : '保存中微子设置失败。'
    }
  } finally {
    saving.value = false
  }
}

/** 生成并立即保存证书链和私钥，同时保留其他设置的未保存修改。 */
async function generate(subject_alt_names: string[]) {
  const current = settings.value
  if (!current || disabled.value) return
  generating.value = true
  error.value = ''
  feedback.value = ''
  generationError.value = ''
  try {
    settings.value = await generateNeutrinoCompatTlsCertificate({ revision: current.revision, subject_alt_names }, lifetime.signal)
    certificate.value = undefined
    privateKey.value = undefined
    feedback.value = 'TLS 证书已生成并保存。'
    generationOpen.value = false
  } catch (reason) {
    if (!lifetime.signal.aborted) {
      conflict.value = reason instanceof ApiError && reason.status === 409
      if (conflict.value) generationOpen.value = false
      else generationError.value = reason instanceof Error ? reason.message : '无法生成 TLS 证书。'
    }
  } finally {
    generating.value = false
  }
}

onMounted(load)
onScopeDispose(() => lifetime.abort())
</script>

<template>
  <div class="neutrino-settings" :aria-busy="busy">
    <a-alert v-if="conflict" type="warning" message="中微子设置已被其他操作更新。" show-icon role="alert">
      <template #action><a-button ref="reloadButton" size="small" :loading="loading" @click="load">放弃草稿并重新加载</a-button></template>
    </a-alert>
    <a-alert v-if="error" type="error" show-icon :message="error" role="alert">
      <template v-if="!settings" #action><a-button size="small" :loading="loading" @click="load">重试加载</a-button></template>
    </a-alert>
    <a-spin v-if="!settings && loading" aria-label="正在加载中微子设置" />
    <template v-if="settings">
      <a-form :model="draft" layout="vertical" class="neutrino-form" @finish="save">
        <section class="neutrino-card" :aria-labelledby="`${id}-listeners`">
          <div class="neutrino-listener-header">
            <h2 :id="`${id}-listeners`">监听设置</h2>
            <a-button size="small" :disabled="disabled && !checkingRuntime" :loading="checkingRuntime" @click="refreshRuntime">刷新运行状态</a-button>
          </div>
          <CompatRuntimeStatus :settings="settings" />
          <a-form-item label="启用中微子穿透" :html-for="`${id}-enabled`">
            <Switch :id="`${id}-enabled`" v-model:checked="draft.enabled" :disabled="disabled" aria-label="启用中微子穿透" />
          </a-form-item>
          <div class="neutrino-listeners">
            <a-form-item label="明文监听地址" :html-for="`${id}-plain`" required>
              <a-input :id="`${id}-plain`" v-model:value="draft.plain_listen" :disabled="disabled"
                placeholder="0.0.0.0:9655" autocomplete="off" aria-required="true" spellcheck="false" />
            </a-form-item>
            <a-form-item label="TLS 监听地址" :html-for="`${id}-tls`"
              :extra="clearTls ? '保存清除证书时将同时清除 TLS 监听地址。' : '配置证书后，留空使用 0.0.0.0:9656。'">
              <a-input :id="`${id}-tls`" v-model:value="draft.tls_listen" :disabled="disabled || clearTls"
                placeholder="0.0.0.0:9656" autocomplete="off" spellcheck="false" />
            </a-form-item>
          </div>
        </section>
        <NeutrinoCredentials v-model="credentials" class="neutrino-card" :configured="settings.credentials_configured"
          :disabled="disabled" :reveal="reveal" />
        <NeutrinoTlsFields v-model:certificate="certificate" v-model:private-key="privateKey" class="neutrino-card"
          :cert-configured="settings.tls_cert_pem_configured" :key-configured="settings.tls_key_pem_configured"
          :disabled="disabled" :reveal="reveal">
          <template #actions>
            <a-button :disabled="disabled || tlsChanged" @click="generationError = ''; generationOpen = true">生成 TLS 证书</a-button>
          </template>
        </NeutrinoTlsFields>
        <NeutrinoMappings v-model="draft.mappings" class="neutrino-card" :disabled="disabled" />
        <div class="neutrino-save">
          <a-button type="primary" html-type="submit" :disabled="disabled || !dirty" :loading="saving">保存设置</a-button>
          <span role="status">{{ feedback }}</span>
        </div>
      </a-form>
      <section class="neutrino-card neutrino-downloads" :aria-labelledby="`${id}-downloads`">
        <h2 :id="`${id}-downloads`">客户端配置</h2>
        <div class="neutrino-download-actions">
          <ClientConfigPreview kind="neutrino" :settings="settings" :disabled="disabled" />
          <NeutrinoTruststore :configured="settings.tls_cert_pem_configured" :disabled="disabled" :revision="settings.revision"
            @conflict="truststoreConflict" />
        </div>
      </section>
      <CompatTlsCertificateDialog v-if="generationOpen" :busy="generating" :error="generationError"
        @generate="generate" @cancel="generationOpen = false" />
    </template>
  </div>
</template>

<style scoped>
.neutrino-settings, .neutrino-form { display: grid; gap: 16px; min-inline-size: 0; }
.neutrino-form :deep(.neutrino-card), .neutrino-card {
  min-inline-size: 0;
  padding: clamp(16px, 3vw, 24px);
  border: 1px solid var(--console-border);
  border-radius: 12px;
  background: var(--console-surface);
}
.neutrino-card > h2 { margin: 0 0 12px; font-size: 16px; }
.neutrino-listener-header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
.neutrino-listener-header h2 { margin: 0; font-size: 16px; }
.neutrino-listener-header + :deep(.ant-alert) { margin-block-end: 12px; }
.neutrino-listeners { display: grid; gap: 12px; }
.neutrino-listeners :deep(.ant-form-item) { margin-block-end: 0; }
.neutrino-save, .neutrino-download-actions { display: flex; align-items: center; flex-wrap: wrap; gap: 12px; }
.neutrino-save > span { color: var(--console-muted); }
@media (min-width: 760px) { .neutrino-listeners { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
</style>
