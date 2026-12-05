<script setup lang="ts">
import { onUnmounted, reactive, ref, useId, watch } from 'vue'
import { consoleSessionSignal } from '../../api'
import { validAddress } from '../../security/source-rules'
import { testBanRules, type LoginBanRuleMatch } from './ban-rules-api'

defineProps<{ dateText: (timestamp: number | null) => string }>()
const emit = defineEmits<{ close: [] }>()
const inputId = useId()
const input = ref<{ focus: () => void }>()
const form = reactive({ ip: '' })
const busy = ref(false)
const error = ref('')
const result = ref<LoginBanRuleMatch>()
const lifetime = new AbortController()

watch(input, field => field?.focus(), { flush: 'post' })
watch(() => form.ip, () => {
  error.value = ''
  result.value = undefined
})
onUnmounted(() => lifetime.abort())

/** 验证具体地址，再查询该地址命中的当前有效规则。 */
async function submit() {
  if (busy.value) return
  const address = form.ip.trim()
  if (!validAddress(address)) {
    error.value = '请输入一个有效的 IPv4 或 IPv6 地址'
    return
  }
  const signal = AbortSignal.any([lifetime.signal, consoleSessionSignal()])
  busy.value = true
  error.value = ''
  result.value = undefined
  try {
    const next = await testBanRules(address, signal)
    if (!signal.aborted) result.value = next
  } catch (reason) {
    if (!signal.aborted) error.value = reason instanceof Error ? reason.message : '无法测试封禁规则'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <a-modal :open="true" centered title="测试封禁规则" ok-text="测试" cancel-text="关闭"
    :confirm-loading="busy" :mask-closable="false" @ok="submit" @cancel="emit('close')">
    <a-form :model="form" layout="vertical" @finish="submit">
      <a-form-item label="要测试的 IP 地址" :html-for="inputId" required>
        <a-input :id="inputId" ref="input" v-model:value="form.ip" :disabled="busy" :maxlength="64"
          placeholder="例如 203.0.113.18 或 2001:db8::1" :spellcheck="false" autocomplete="off" />
      </a-form-item>
      <button type="submit" hidden />
    </a-form>
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <div v-if="result" class="test-result" aria-live="polite">
      <a-alert :type="result.matches.length ? 'warning' : 'success'" show-icon
        :message="result.matches.length
          ? `${result.ip} 命中 ${result.matches.length} 条封禁规则`
          : `${result.ip} 未命中任何有效封禁规则`" />
      <ul v-if="result.matches.length" class="test-matches" aria-label="命中的封禁规则">
        <li v-for="rule in result.matches" :key="rule.id">
          <code>{{ rule.source }}</code>
          <span>{{ rule.expires_at === null ? '永久封禁' : '到期 ' + dateText(rule.expires_at) }}</span>
        </li>
      </ul>
    </div>
  </a-modal>
</template>

<style scoped>
.test-result { overflow-wrap: anywhere; }
.test-matches { max-block-size: 14rem; overflow: auto; margin-block: 12px 0; padding-inline-start: 24px; }
.test-matches li { padding-block: 4px; }
.test-matches code { margin-inline-end: 12px; }
</style>
