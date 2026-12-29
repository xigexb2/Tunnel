<script setup lang="ts">
import { computed, nextTick, ref, useId, watch } from 'vue'
import type { CertificateIssuanceProvider } from './certificate-api'

const props = defineProps<{ provider: CertificateIssuanceProvider; disabled: boolean }>()
const domains = defineModel<string[]>({ required: true })
const pending = defineModel<string>('pending', { required: true })
const inputId = 'certificate-domains-' + useId()
const editor = ref<HTMLElement>()
const error = ref('')
const invalidRow = ref<number>()
const limit = 100
const wildcard = computed(() => props.provider === 'http01' && domains.value.some(name => name.startsWith('*.')))

function resetError() {
  error.value = ''
  invalidRow.value = undefined
}
watch([pending, domains, () => props.provider], resetError, { flush: 'sync' })

function focusRow(index: number) {
  void nextTick(() => {
    const row = editor.value?.querySelectorAll('li')[index]
    row?.focus({ preventScroll: true })
    row?.scrollIntoView({ block: 'nearest' })
  })
}

function focusInput(start?: number, length = 0) {
  void nextTick(() => {
    const input = editor.value?.querySelector('textarea')
    input?.focus({ preventScroll: true })
    if (start != null) input?.setSelectionRange(start, start + length)
    input?.scrollIntoView({ block: 'center' })
  })
}

function domainProblem(name: string) {
  const host = name.replace(/^\*\./, '')
  const parts = host.split('.')
  if (name.length > 253 || parts.length < 2 || parts.length > 32
    || parts.some(part => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))
    || !/[a-z]/.test(parts.at(-1) ?? '')) {
    return '请输入完整域名，不含协议、端口或路径。国际化域名请使用 Punycode'
  }
  if (props.provider === 'http01' && name.startsWith('*.')) return '通配域名需要使用 DNS-01 验证'
}

/** 整批校验成功后才追加，错误时保留原文并选中有问题的域名。 */
function validate(): string[] | undefined {
  resetError()
  const names: string[] = []
  const seen = new Map<string, number>()
  function append(value: string, start?: number) {
    const name = value.trim().toLowerCase().replace(/\.$/, '')
    const previous = seen.get(name)
    const issue = names.length >= limit ? '每张证书最多签发 100 个域名'
      : previous ? `与第 ${previous} 个域名重复` : domainProblem(name)
    if (issue) {
      error.value = `第 ${names.length + 1} 个域名：${issue}`
      if (start == null) {
        invalidRow.value = names.length
        focusRow(names.length)
      } else focusInput(start, value.length)
      return false
    }
    names.push(name)
    seen.set(name, names.length)
    return true
  }
  for (const name of domains.value) if (!append(name)) return
  for (const match of pending.value.matchAll(/[^\s,，;；、]+/gu)) {
    if (!append(match[0], match.index)) return
  }
  if (!names.length) {
    error.value = '请至少填写一个签发域名'
    focusInput()
    return
  }
  domains.value = names
  pending.value = ''
  return names
}

function makePrimary(index: number) {
  const next = domains.value.slice()
  next.unshift(...next.splice(index, 1))
  domains.value = next
  focusRow(0)
}

function remove(index: number) {
  const next = domains.value.filter((_, position) => position !== index)
  domains.value = next
  if (next.length) focusRow(Math.min(index, next.length - 1))
  else focusInput()
}

defineExpose({ validate })
</script>

<template>
  <section ref="editor" class="domain-editor" aria-label="签发域名">
    <div class="heading">
      <label :for="inputId">签发域名</label>
      <span aria-live="polite">{{ domains.length }} / {{ limit }}</span>
    </div>
    <p>证书名称仅用于显示。第一项为主域名，其余域名也会写入同一张证书。</p>
    <a-textarea :id="inputId" v-model:value="pending" :disabled="disabled" :rows="3" autocomplete="off"
      autocapitalize="off" :spellcheck="false" :aria-invalid="!!error && invalidRow == null"
      :aria-describedby="inputId + '-hint'" placeholder="例如 example.com，批量粘贴时每行一个域名" />
    <div class="heading">
      <p :id="inputId + '-hint'">支持换行、逗号或空格分隔。保存时自动添加输入框中的域名。</p>
      <a-button html-type="button" :disabled="disabled || !pending.trim()" @click="validate">添加域名</a-button>
    </div>
    <p v-if="error || wildcard" class="problem" role="alert">{{ error || '通配域名需要使用 DNS-01 验证' }}</p>
    <ol v-if="domains.length" aria-label="已添加的签发域名">
      <li v-for="(name, index) in domains" :key="name" tabindex="-1" :class="{ invalid: invalidRow === index }">
        <span class="name">{{ name }}</span>
        <a-tag v-if="index === 0" color="blue">主域名</a-tag>
        <a-button v-else type="link" size="small" :disabled="disabled" html-type="button"
          :aria-label="'设为主域名 ' + name" @click="makePrimary(index)">设为主域名</a-button>
        <a-button type="link" danger size="small" :disabled="disabled" html-type="button"
          :aria-label="'删除域名 ' + name" @click="remove(index)">删除</a-button>
      </li>
    </ol>
  </section>
</template>

<style scoped>
.domain-editor { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; }
.heading, li { display: flex; align-items: center; gap: 8px; }
.heading { justify-content: space-between; flex-wrap: wrap; }
.heading p { flex: 1 1 190px; }
.heading label { font-weight: 600; }
p, .heading span { color: var(--console-muted); font-size: 12px; margin: 0; }
ol { margin: 0; padding: 0; list-style: none; max-block-size: min(30vh, 230px); overflow: auto; }
li { padding: 6px 2px; border-bottom: 1px solid var(--console-border); }
li:focus { outline: 2px solid var(--console-accent); outline-offset: -2px; }
.name { flex: 1; min-inline-size: 0; overflow-wrap: anywhere; }
.problem, .invalid { color: var(--console-danger, #c12e31); }
@media (max-width: 420px) { li { flex-wrap: wrap; } .name { flex-basis: 100%; } }
</style>
