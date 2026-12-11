<!--
  管理中微子凭据，按需读取已保存的凭据并在抽屉内编辑完整列表。
  创建时间：2026-12-11T22:31:58+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { nextTick, onScopeDispose, ref, useId } from 'vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import type { NeutrinoCompatSecrets, NeutrinoCredential } from './api'
import { checkedCredentials, maxCredentialRows } from './neutrino-fields'

defineOptions({ inheritAttrs: false })

const props = defineProps<{
  configured: boolean
  disabled: boolean
  reveal: (signal: AbortSignal) => Promise<NeutrinoCompatSecrets>
}>()

/** 未编辑时省略字段，清空操作显式提交 null。 */
const credentials = defineModel<NeutrinoCredential[] | null>()
const id = useId()
const editor = ref(false)
const entries = ref<{ id: number; credential: NeutrinoCredential }[]>([])
const dirty = ref(false)
const error = ref('')
const loading = ref(false)
const adding = ref(false)
let request: AbortController | undefined
let nextId = 0

/** 添加可独立定位的表单行，便于删除后保持其他字段焦点。 */
function row(credential = { license_key: '', client_id: '', provider_id: '' }) {
  return { id: nextId++, credential: { ...credential } }
}

/** 展开编辑器，只在需要时读取已保存的凭据。 */
async function open() {
  editor.value = true
  dirty.value = false
  error.value = ''
  if (credentials.value !== undefined || !props.configured) {
    entries.value = credentials.value?.map(row) ?? [row()]
    return
  }
  const pending = new AbortController()
  request = pending
  loading.value = true
  try {
    const result = await props.reveal(pending.signal)
    if (!pending.signal.aborted) entries.value = result.credentials?.map(row) ?? [row()]
  } catch (reason) {
    if (!pending.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法读取客户端凭据。'
  } finally {
    if (!pending.signal.aborted) loading.value = false
  }
}

/** 丢弃抽屉内的明文凭据和未完成的请求。 */
function close() {
  request?.abort()
  request = undefined
  loading.value = false
  editor.value = false
  entries.value = []
  error.value = ''
  dirty.value = false
}

/** 追加凭据并将焦点移至新行的 License Key。 */
async function add() {
  if (adding.value || entries.value.length >= maxCredentialRows) return
  adding.value = true
  const added = row()
  entries.value.push(added)
  dirty.value = true
  await nextTick()
  document.getElementById(`${id}-license-${added.id}`)?.focus()
  adding.value = false
}

/** 删除指定行，并将键盘焦点移至相邻行或添加按钮。 */
async function remove(index: number) {
  entries.value.splice(index, 1)
  dirty.value = true
  await nextTick()
  const adjacent = entries.value[Math.min(index, entries.value.length - 1)]
  document.getElementById(adjacent ? `${id}-license-${adjacent.id}` : `${id}-add`)?.focus()
}

/** 验证全部凭据，留待主设置页统一保存。 */
function apply() {
  if (!dirty.value || loading.value || !entries.value.length) return
  try {
    credentials.value = checkedCredentials(entries.value.map(entry => entry.credential))
    close()
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '客户端凭据格式有误。'
  }
}

onScopeDispose(close)
</script>

<template>
  <section v-bind="$attrs" :aria-labelledby="`${id}-heading`">
    <h2 :id="`${id}-heading`">客户端凭据</h2>
    <p class="credential-status" role="status">
      {{ credentials === null ? '保存后清空凭据' : credentials ? `待保存 ${credentials.length} 条凭据` : configured ? '已保存凭据' : '尚未配置凭据' }}
    </p>
    <p class="credential-hint">将中微子客户端与已登记的 Tunnel 提供端关联。客户端 ID 留空时允许客户端自动生成。</p>
    <div class="credential-actions">
      <a-button :disabled="disabled" @click="open">{{ configured ? '查看或编辑凭据' : '配置凭据' }}</a-button>
      <a-button v-if="credentials || (configured && credentials === undefined)" :disabled="disabled" danger
        @click="credentials = configured ? null : undefined">{{ configured ? '清空凭据' : '撤销凭据修改' }}</a-button>
      <a-button v-if="configured && credentials !== undefined" :disabled="disabled" @click="credentials = undefined">撤销凭据修改</a-button>
    </div>
  </section>

  <BusinessDrawer v-if="editor" title="中微子客户端凭据" :dirty="dirty" @close="close">
    <a-spin v-if="loading" aria-label="正在读取客户端凭据" />
    <a-alert v-if="error" class="credential-error" type="error" show-icon :message="error" role="alert" />
    <a-form v-if="!loading && (entries.length || dirty)" :id="`${id}-form`" :model="{ entries }" layout="vertical" @finish="apply">
      <fieldset v-for="(entry, index) in entries" :key="entry.id" class="credential-row" @input="dirty = true">
        <legend>凭据 {{ index + 1 }}</legend>
        <a-form-item label="License Key" :html-for="`${id}-license-${entry.id}`" required>
          <a-input-password :id="`${id}-license-${entry.id}`" v-model:value="entry.credential.license_key"
            autocomplete="new-password" :maxlength="256" aria-required="true" spellcheck="false" />
        </a-form-item>
        <a-form-item label="客户端 ID" :html-for="`${id}-client-${entry.id}`">
          <a-input :id="`${id}-client-${entry.id}`" v-model:value="entry.credential.client_id"
            autocomplete="off" :maxlength="256" spellcheck="false" />
        </a-form-item>
        <a-form-item label="提供端 ID" :html-for="`${id}-provider-${entry.id}`" required>
          <a-input :id="`${id}-provider-${entry.id}`" v-model:value="entry.credential.provider_id"
            autocomplete="off" :maxlength="256" aria-required="true" spellcheck="false" />
        </a-form-item>
        <a-button danger type="text" :aria-label="`删除第 ${index + 1} 条凭据`" @click="remove(index)">删除</a-button>
      </fieldset>
      <a-button :id="`${id}-add`" :disabled="entries.length >= maxCredentialRows" @click="add">添加凭据</a-button>
    </a-form>
    <a-button v-else-if="!loading && error" @click="open">重试读取</a-button>
    <template #footer="{ requestClose }">
      <a-button @click="requestClose">关闭</a-button>
      <a-button type="primary" html-type="submit" :form="`${id}-form`" :disabled="!dirty || !entries.length || loading">应用修改</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
h2 { margin: 0; font-size: 16px; }
.credential-status { margin: 8px 0 0; }
.credential-hint { margin: 4px 0 12px; color: var(--console-muted); }
.credential-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.credential-error { margin-block-end: 12px; }
.credential-row { display: grid; min-inline-size: 0; padding: 12px; gap: 12px; margin: 0 0 12px; border: 1px solid var(--console-border); border-radius: 8px; }
.credential-row legend { float: none; width: auto; padding: 0 4px; margin: 0; font-size: 14px; }
.credential-row :deep(.ant-form-item) { min-inline-size: 0; margin: 0; }
.credential-row > button { justify-self: start; align-self: end; }
@media (min-width: 680px) {
  .credential-row { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) minmax(0, 1fr) auto; }
}
</style>
