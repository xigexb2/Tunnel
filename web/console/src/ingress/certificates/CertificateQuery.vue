<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue'
import { domainProblem, normalizeDomain, useCertificateCoverage } from './useCertificateCoverage'

const props = defineProps<{ certificateId: string; fingerprint: string; expiresAt?: number | null }>()
const emit = defineEmits<{ refresh: [] }>()
const inputId = 'certificate-query-' + useId()
const input = ref('')
const name = computed(() => normalizeDomain(input.value))
const { verifying, verificationError, coverage, resetVerification, verify } =
  useCertificateCoverage(props, () => emit('refresh'))
const match = computed(() => coverage.value?.get(name.value))
watch(input, resetVerification, { flush: 'sync' })

function query() {
  if (verifying.value || !input.value.trim()) return
  const problem = domainProblem(name.value)
  if (problem) {
    verificationError.value = problem
    return
  }
  void verify([name.value])
}

function queryOnEnter(event: KeyboardEvent) {
  if (event.isComposing || event.keyCode === 229) return
  event.preventDefault()
  query()
}
</script>

<template>
  <section aria-label="查询证书覆盖范围" class="certificate-query">
    <label :for="inputId">查询证书覆盖范围</label>
    <div class="query-controls">
      <a-input :id="inputId" v-model:value="input" placeholder="例如 www.example.com"
        autocomplete="off" autocapitalize="off" :spellcheck="false" :aria-describedby="inputId + '-help'"
        allow-clear @keydown.enter="queryOnEnter" />
      <a-button html-type="button" type="primary" :loading="verifying" :disabled="!input.trim()" @click="query">查询</a-button>
      <a-button html-type="button" :disabled="!input" @click="input = ''">清空</a-button>
    </div>
    <p :id="inputId + '-help'">只查询当前证书是否覆盖该域名，不会更改签发清单。</p>
    <p v-if="verificationError" role="alert">{{ verificationError }}</p>
    <div v-if="match" role="status">
      <a-tag :color="match === '未覆盖' ? 'orange' : 'green'">{{ match }}</a-tag>{{ name }}
      <p v-if="expiresAt && expiresAt * 1000 <= Date.now()" class="expired">当前证书已过期，请更新证书后使用。</p>
    </div>
  </section>
</template>

<style scoped>
.certificate-query { display: grid; gap: 8px; overflow-wrap: anywhere; }
label { font-weight: 600; }
.query-controls { display: flex; flex-wrap: wrap; gap: 8px; }
.query-controls > :first-child { flex: 1 1 196px; min-inline-size: 0; }
@media (max-width: 480px) { .query-controls > :first-child { flex-basis: 100%; } }
p { color: var(--console-muted); font-size: 12px; margin: 0; }
[role="alert"], .expired { color: var(--console-danger, #c12e31); }
</style>
