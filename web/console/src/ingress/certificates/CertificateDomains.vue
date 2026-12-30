<script setup lang="ts">
import { computed, nextTick, ref, useId, watch } from 'vue'
import type { CertificateIssuanceProvider } from './certificate-api'
import { domainProblem, normalizeDomain, useCertificateCoverage } from './useCertificateCoverage'

const props = defineProps<{
  certificateId: string
  fingerprint?: string | null
  provider: CertificateIssuanceProvider
  disabled: boolean
}>()
const emit = defineEmits<{ refresh: []; invalid: [] }>()
const domains = defineModel<string[]>({ required: true })
const pending = defineModel<string>('pending', { required: true })
const inputId = 'certificate-domains-' + useId()
const editor = ref<HTMLElement>()
const error = ref('')
const invalidRow = ref<number>()
const limit = 100
const wildcard = computed(() => props.provider === 'http01' && domains.value.some(name => name.startsWith('*.')))
const keyword = ref('')
const unmatchedOnly = ref(false)
const { verifying, verificationError, coverage, resetVerification, verify } =
  useCertificateCoverage(props, () => emit('refresh'))
const uncoveredCount = computed(() => domains.value.filter(domain => coverage.value?.get(domain) === '未覆盖').length)
const visibleDomains = computed(() => {
  const query = keyword.value.trim().toLowerCase()
  return domains.value.map((name, index) => ({ name, index, matched: coverage.value?.get(name) }))
    .filter(item => item.name.includes(query) && (!coverage.value || !unmatchedOnly.value || item.matched === '未覆盖'))
})

function clearFilter() {
  keyword.value = ''
  unmatchedOnly.value = false
}

// 只核对已添加的域名，批量输入草稿与主域名排序不触发请求。
let timer: number | undefined
function verifyList() {
  window.clearTimeout(timer)
  void verify(domains.value.slice())
}
watch([() => props.certificateId, () => props.fingerprint, () => domains.value.slice().sort().join('\n')],
  (_, __, cleanup) => {
    resetVerification()
    unmatchedOnly.value = false
    if (!props.fingerprint || !domains.value.length) return
    timer = window.setTimeout(verifyList, 350)
    cleanup(() => window.clearTimeout(timer))
  }, { immediate: true, flush: 'sync' })

function resetError() {
  error.value = ''
  invalidRow.value = undefined
}
watch([pending, domains, () => props.provider], resetError, { flush: 'sync' })

function focusRow(index: number, showAll = false) {
  if (showAll) clearFilter()
  void nextTick(() => {
    const row = editor.value?.querySelector<HTMLElement>('[data-position="' + index + '"]')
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

/** 整批校验成功后才追加，错误时保留原文并选中有问题的域名。 */
function validate(): string[] | undefined {
  resetError()
  const names: string[] = []
  const seen = new Map<string, number>()
  function append(value: string, start?: number) {
    const name = normalizeDomain(value)
    const previous = seen.get(name)
    const issue = names.length >= limit ? '每张证书最多签发 100 个域名'
      : previous ? `与第 ${previous} 个域名重复` : domainProblem(name)
        ?? (props.provider === 'http01' && name.startsWith('*.') ? '通配域名需要使用 DNS-01 验证' : undefined)
    if (issue) {
      emit('invalid')
      error.value = `第 ${names.length + 1} 个域名：${issue}`
      if (start == null) {
        invalidRow.value = names.length
        focusRow(names.length, true)
      } else focusInput(start, value.length)
      return false
    }
    names.push(name)
    seen.set(name, names.length)
    return true
  }
  for (const name of domains.value) if (!append(name)) return
  for (const match of pending.value.matchAll(/[^\s,，;；、|｜]+/gu)) {
    if (!append(match[0], match.index)) return
  }
  if (!names.length) {
    emit('invalid')
    error.value = '请至少填写一个签发域名'
    focusInput()
    return
  }
  if (pending.value.trim()) clearFilter()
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

// 已经包含的域名和暂时无法判断的域名均需确认。按名称再次定位，避免清单变更后误删其他项。
const removal = ref<string>()
watch([domains, () => props.fingerprint, () => props.disabled], () => { removal.value = undefined })

function requestRemoval(name: string) {
  if (props.disabled) return
  if (props.fingerprint && coverage.value?.get(name) !== '未覆盖') {
    removal.value = name
    return
  }
  remove(name)
}

function remove(name?: string) {
  removal.value = undefined
  if (!name || props.disabled) return
  const index = domains.value.indexOf(name)
  if (index < 0) return
  const position = visibleDomains.value.findIndex(item => item.index === index)
  const adjacent = visibleDomains.value[position + 1] ?? visibleDomains.value[position - 1]
  const next = domains.value.filter((_, position) => position !== index)
  domains.value = next
  if (adjacent) focusRow(next.indexOf(adjacent.name))
  else if (next.length) focusRow(Math.min(index, next.length - 1), true)
  else focusInput()
}

/** 保存前立即核对包含尚未点击添加的整批输入，避免使用上一次请求的结果。 */
async function checkForSave(names: string[]) {
  if (!props.fingerprint) return
  await nextTick()
  window.clearTimeout(timer)
  await verify(names)
  if (!coverage.value || names.some(name => !coverage.value?.has(name))) {
    emit('invalid')
    throw new Error(verificationError.value || '未能核对当前证书，请重试。')
  }
  clearFilter()
  return uncoveredCount.value
}

defineExpose({ validate, checkForSave })
</script>

<template>
  <section ref="editor" class="domain-editor" aria-label="签发域名">
    <div class="heading">
      <label :for="inputId">域名清单</label>
      <span aria-live="polite">{{ domains.length }} / {{ limit }}</span>
    </div>
    <p>第一项为主域名。支持批量粘贴，保存时自动添加。</p>
    <a-textarea :id="inputId" v-model:value="pending" :disabled="disabled" :rows="2" autocomplete="off"
      autocapitalize="off" :spellcheck="false" :aria-invalid="!!error && invalidRow == null"
      :aria-describedby="inputId + '-hint'" placeholder="例如 example.com，每行一个域名" />
    <div class="heading">
      <p :id="inputId + '-hint'">可用换行、空格、逗号、分号或竖线分隔。</p>
      <a-button html-type="button" :disabled="disabled || !pending.trim()" @click="validate()">添加域名</a-button>
    </div>
    <p v-if="error || wildcard" class="problem" role="alert">{{ error || '通配域名需要使用 DNS-01 验证' }}</p>
    <div v-if="domains.length" class="heading">
      <a-button html-type="button" :loading="verifying"
        :disabled="!fingerprint || disabled" @click="verifyList">校验证书域名</a-button>
      <p v-if="!fingerprint">暂无已签发证书，可先保存域名并执行签发。</p>
      <p v-else-if="coverage" role="status">已包含 {{ domains.length - uncoveredCount }} 个，未包含 {{ uncoveredCount }} 个</p>
      <p v-else>自动核对当前证书是否覆盖清单中的域名。</p>
    </div>
    <p v-if="verificationError" class="problem" role="alert">{{ verificationError }}</p>
    <div v-if="domains.length" class="heading filters">
      <a-input v-model:value="keyword" size="small" aria-label="搜索签发域名" placeholder="搜索签发域名"
        allow-clear @keydown.enter.prevent />
      <label v-if="coverage"><input v-model="unmatchedOnly" type="checkbox" /> 仅未包含</label>
      <span aria-live="polite">显示 {{ visibleDomains.length }} 项</span>
    </div>
    <ol v-if="visibleDomains.length" aria-label="已添加的签发域名">
      <li v-for="{ name, index, matched } in visibleDomains" :key="name" :data-position="index"
        tabindex="-1" :class="{ invalid: invalidRow === index }">
        <span class="index">{{ index + 1 }}</span>
        <span class="name">{{ name }}</span>
        <a-tag v-if="matched != null" :color="matched === '未覆盖' ? 'orange' : 'green'">{{ matched === '未覆盖' ? '未包含' : matched === '直接包含' ? '已包含' : matched }}</a-tag>
        <a-tag v-if="index === 0" color="blue">主域名</a-tag>
        <a-button v-else type="link" size="small" :disabled="disabled" html-type="button"
          :aria-label="'设为主域名 ' + name" @click="makePrimary(index)">设为主域名</a-button>
        <a-button type="link" danger size="small" :disabled="disabled" html-type="button"
          :aria-label="'删除域名 ' + name" @click="requestRemoval(name)">删除</a-button>
      </li>
    </ol>
    <div v-else-if="domains.length" class="heading">
      <p>没有符合条件的域名。</p>
      <a-button html-type="button" size="small" type="link" @click="clearFilter">清除筛选</a-button>
    </div>
    <a-modal :open="!!removal" title="从签发清单删除域名？" centered
      ok-text="确认删除" cancel-text="取消" :ok-button-props="{ danger: true }"
      @ok="remove(removal)" @cancel="removal = undefined">
      <p class="confirm-name">{{ removal }}</p>
      <p v-if="removal && coverage?.get(removal) === '直接包含'">当前证书已包含此域名。</p>
      <p v-else-if="removal && coverage?.get(removal) === '通配符覆盖'">当前证书通过通配符覆盖此域名。</p>
      <p v-else>尚未确认当前证书是否包含此域名。</p>
      <p>删除只影响下次签发清单，当前证书保持不变。</p>
      <p v-if="removal === domains[0] && domains[1]">删除后主域名将变为 {{ domains[1] }}。</p>
    </a-modal>
  </section>
</template>

<style scoped>
.confirm-name { font-weight: 600; overflow-wrap: anywhere; }
.domain-editor { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; min-inline-size: 0; }
.heading, li { display: flex; align-items: center; gap: 8px; }
.heading { justify-content: space-between; flex-wrap: wrap; }
.heading p { flex: 1 1 190px; }
.heading > label { font-weight: 600; }
.filters > :first-child { flex: 1 1 144px; min-inline-size: 0; }
.filters label { font-size: 12px; font-weight: 400; }
p, .heading span { color: var(--console-muted); font-size: 12px; margin: 0; }
ol { margin: 0; padding: 0; list-style: none; max-block-size: clamp(128px, 30vh, 260px); overflow: auto; }
li { padding: 4px 2px; border-bottom: 1px solid var(--console-border); }
li :deep(.ant-tag) { margin-inline-end: 0; }
li:focus { outline: 2px solid var(--console-accent); outline-offset: -2px; }
.index { color: var(--console-muted); font-size: 12px; font-variant-numeric: tabular-nums; min-inline-size: 3ch; }
.name { flex: 1; min-inline-size: 0; overflow-wrap: anywhere; }
.problem, .invalid { color: var(--console-danger, #c12e31); }
@media (max-width: 520px) {
  li { flex-wrap: wrap; gap: 4px; }
  .name { flex-basis: calc(100% - 3ch - 8px); }
  .filters > :first-child { flex-basis: 100%; }
}
</style>
