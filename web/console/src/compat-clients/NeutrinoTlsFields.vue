<!--
  查看并更新中微子 TLS 证书链，写入或清空证书私钥。
  创建时间：2026-12-11T22:33:40+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { nextTick, onScopeDispose, ref, useId } from 'vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import type { NeutrinoCompatSecrets } from './api'
import { checkedPem, maxPemBytes } from './neutrino-fields'

defineOptions({ inheritAttrs: false })

const props = defineProps<{
  certConfigured: boolean
  keyConfigured: boolean
  disabled: boolean
  reveal: (signal: AbortSignal) => Promise<NeutrinoCompatSecrets>
}>()

/** 双字段写入允许独立更新，清除操作同时移除证书链及私钥。 */
const certificate = defineModel<string | null>('certificate')
const privateKey = defineModel<string | null>('privateKey')
const id = useId()
const editor = ref<'cert' | 'key'>()
const input = ref('')
const savedCertificate = ref('')
const fileName = ref('')
const typing = ref(false)
const dirty = ref(false)
const error = ref('')
const reading = ref(false)
const revealing = ref(false)
let request: AbortController | undefined

/** 打开 PEM 编辑器，私钥默认显示上传入口与写入状态。 */
function open(kind: 'cert' | 'key') {
  input.value = (kind === 'cert' ? certificate.value : privateKey.value) ?? ''
  typing.value = kind === 'cert'
  editor.value = kind
}

/** 释放编辑器暂存内容以及尚未完成的证书读取。 */
function close() {
  request?.abort()
  request = undefined
  revealing.value = false
  editor.value = undefined
  input.value = ''
  savedCertificate.value = ''
  fileName.value = ''
  error.value = ''
  dirty.value = false
  typing.value = false
}

/** 读取管理 API 返回的证书链，私钥只能从本地文件或表单写入。 */
async function revealCertificate() {
  if (reading.value || revealing.value) return
  const pending = new AbortController()
  request = pending
  revealing.value = true
  error.value = ''
  try {
    const result = await props.reveal(pending.signal)
    if (!pending.signal.aborted) {
      if (!result.tls_cert_pem) throw new Error('当前设置没有保存证书链。')
      savedCertificate.value = result.tls_cert_pem
      input.value = savedCertificate.value
      typing.value = true
      fileName.value = ''
      // 读取按钮会隐藏，将焦点移到已读取的证书内容。
      revealing.value = false
      await nextTick()
      if (!pending.signal.aborted) document.getElementById(`${id}-pem`)?.focus()
    }
  } catch (reason) {
    if (!pending.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法读取证书链。'
  } finally {
    if (!pending.signal.aborted) revealing.value = false
  }
}

/** 导出明确读取的公开证书链，在下载触发后释放对象 URL。 */
function downloadCertificate() {
  if (!savedCertificate.value) return
  const blob = new Blob([savedCertificate.value], { type: 'application/x-pem-file' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = 'neutrino-server.pem'
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

/** 在浏览器内读取并验证本地文件，使用主设置页统一加密保存。 */
async function importPem(event: Event) {
  const chooser = event.currentTarget as HTMLInputElement
  const file = chooser.files?.[0]
  const kind = editor.value
  chooser.value = ''
  if (!file || !kind || reading.value || revealing.value) return
  reading.value = true
  error.value = ''
  try {
    if (file.size > maxPemBytes) throw new Error('单个 PEM 文件不能超过 64 KiB。')
    const pem = checkedPem(await file.text(), kind)
    if (editor.value !== kind) return
    input.value = pem
    fileName.value = file.name
    typing.value = kind === 'cert'
    dirty.value = true
  } catch (reason) {
    if (editor.value === kind) error.value = reason instanceof Error ? reason.message : '无法读取 PEM 文件。'
  } finally {
    reading.value = false
  }
}

/** 打开私钥输入时将焦点移入多行文本框。 */
async function showKeyInput() {
  typing.value = true
  await nextTick()
  document.getElementById(`${id}-pem`)?.focus()
}

/** 校验当前 PEM 并暂存至主表单。 */
function apply() {
  const kind = editor.value
  if (!kind || !dirty.value || reading.value || revealing.value) return
  try {
    const value = checkedPem(input.value, kind)
    if (kind === 'cert') certificate.value = value
    else privateKey.value = value
    close()
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : 'PEM 格式有误。'
  }
}

/** 将两项标为待清除，或恢复保存原值。 */
function changeRemoval(clear: boolean) {
  certificate.value = clear ? null : undefined
  privateKey.value = clear ? null : undefined
}

onScopeDispose(close)
</script>

<template>
  <section v-bind="$attrs" :aria-labelledby="`${id}-heading`">
    <h2 :id="`${id}-heading`">TLS 证书</h2>
    <div class="material-row">
      <div>
        <strong>证书链</strong>
        <span role="status">{{ certificate === null ? '待清除' : certificate ? '待保存' : certConfigured ? '已保存' : '未配置' }}</span>
      </div>
      <a-button :disabled="disabled" @click="open('cert')">{{ certConfigured ? '查看或更换证书链' : '添加证书链' }}</a-button>
    </div>
    <div class="material-row">
      <div>
        <strong>私钥</strong>
        <span role="status">{{ privateKey === null ? '待清除' : privateKey ? '待保存' : keyConfigured ? '已保存' : '未配置' }}</span>
      </div>
      <a-button :disabled="disabled" @click="open('key')">{{ keyConfigured ? '更换私钥' : '添加私钥' }}</a-button>
    </div>
    <div class="material-actions">
      <slot name="actions" />
      <a-button v-if="(certConfigured || keyConfigured) && (certificate !== null || privateKey !== null)"
        :disabled="disabled" danger @click="changeRemoval(true)">清除 TLS 证书和私钥</a-button>
      <a-button v-if="certificate !== undefined || privateKey !== undefined" :disabled="disabled"
        @click="changeRemoval(false)">撤销 TLS 修改</a-button>
    </div>
  </section>

  <BusinessDrawer v-if="editor" :title="editor === 'cert' ? '中微子 TLS 证书链' : '中微子 TLS 私钥'"
    :busy="reading || revealing" :dirty="dirty" @close="close">
    <a-alert v-if="error" class="pem-error" type="error" show-icon :message="error" role="alert" />
    <a-form :model="{ input }" layout="vertical" :id="`${id}-form`" @finish="apply">
      <a-form-item label="PEM 文件" :html-for="`${id}-file`" extra="单个文件最大 64 KiB。">
        <input :id="`${id}-file`" type="file" :accept="editor === 'cert' ? '.pem,.crt,.cer,text/plain' : '.pem,.key,text/plain'"
          :disabled="reading || revealing" @change="importPem" />
        <p v-if="fileName" class="file-name" role="status">{{ fileName }}</p>
      </a-form-item>
      <div v-if="editor === 'cert' && certConfigured && !input && !dirty" class="pem-action">
        <a-button :disabled="reading" :loading="revealing" @click="revealCertificate">读取已保存的证书链</a-button>
      </div>
      <div v-if="editor === 'cert' && savedCertificate" class="pem-action">
        <a-button @click="downloadCertificate">下载已保存的证书链</a-button>
      </div>
      <div v-if="editor === 'key'" class="pem-action">
        <a-button v-if="!typing" :disabled="reading" @click="showKeyInput">{{ input ? '展开本次录入的私钥' : '粘贴 PEM 私钥' }}</a-button>
        <a-button v-else @click="typing = false">收起私钥输入</a-button>
      </div>
      <a-form-item v-if="typing" label="PEM 内容" :html-for="`${id}-pem`">
        <a-textarea :id="`${id}-pem`" v-model:value="input" :disabled="reading || revealing"
          :rows="8" autocomplete="off" spellcheck="false" @input="dirty = true; fileName = ''" />
      </a-form-item>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="reading || revealing" @click="requestClose">关闭</a-button>
      <a-button type="primary" html-type="submit" :form="`${id}-form`" :disabled="!dirty || reading || revealing">应用修改</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
h2 { margin: 0 0 2px; font-size: 16px; }
.material-row { display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px; align-items: center; padding: 12px 0; }
.material-row + .material-row { border-block-start: 1px solid var(--console-border); }
.material-row span { margin-inline-start: 8px; color: var(--console-muted); }
.material-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.pem-error, .pem-action { margin-block-end: 12px; }
.file-name { margin: 8px 0 0; color: var(--console-muted); overflow-wrap: anywhere; }
input[type='file'] { max-inline-size: 100%; }
</style>
