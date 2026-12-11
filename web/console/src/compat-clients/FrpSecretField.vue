<!--
  编辑 FRP 凭据，支持输入文本、导入 PEM、撤回编辑及清除已保存材料。
  创建时间：2026-12-11T22:30:42+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { computed, onScopeDispose, ref, watch } from 'vue'
import { validateFrpCredential, type FrpCredential } from './frp-form'

const props = defineProps<{ field: FrpCredential; configured: boolean; disabled: boolean }>()
const value = defineModel<string | null>()
const emit = defineEmits<{ reading: [active: boolean]; reveal: [] }>()
const id = 'frp-' + props.field.key
const fileName = ref('')
const error = ref('')
const reading = ref(false)
const lifetime = new AbortController()

/** 描述当前配置状态，也提示保存时将应用的更改。 */
const status = computed(() => {
  if (reading.value) return '正在读取文件…'
  if (value.value === null) return '保存后清除'
  if (value.value) return fileName.value ? '待导入 ' + fileName.value : '有待保存的修改'
  return props.configured ? '已配置' : '未配置'
})

/** 已保存的材料有单独查看入口，服务端私钥只允许写入。 */
const revealable = computed(() => props.configured && props.field.kind !== 'key')

/** 恢复服务器配置时清空文件名和本地反馈。 */
watch(value, next => {
  if (next !== undefined) return
  fileName.value = ''
  error.value = ''
})

onScopeDispose(() => lifetime.abort())

/** 更新文本草稿，清空输入框时撤销当前编辑。 */
function changeText(next: string) {
  value.value = next || undefined
  error.value = ''
}

/** 读取并校验 UTF-8 PEM 文件，文件只作为本次保存的本地草稿。 */
async function importPem(event: Event) {
  const input = event.currentTarget as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file || props.disabled || reading.value) return
  error.value = ''
  if (file.size > props.field.maxBytes) {
    error.value = `${props.field.label}不能超过 ${props.field.maxBytes / 1024} KiB。`
    return
  }
  reading.value = true
  emit('reading', true)
  try {
    const content = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer())
    if (lifetime.signal.aborted) return
    const feedback = validateFrpCredential(props.field, content)
    if (feedback) {
      error.value = feedback
      return
    }
    fileName.value = file.name
    value.value = content
  } catch {
    if (!lifetime.signal.aborted) error.value = '无法读取文件，请选择 UTF-8 编码的 PEM 文件。'
  } finally {
    if (!lifetime.signal.aborted) {
      reading.value = false
      emit('reading', false)
    }
  }
}

/** 暂存清除操作，提交成功前仍可撤销。 */
function clear() {
  value.value = null
  fileName.value = ''
  error.value = ''
}
</script>

<template>
  <a-form-item :label="field.label" :html-for="id">
    <a-input-password v-if="field.kind === 'token'" :id="id" :value="value ?? ''" :disabled="disabled"
      :aria-describedby="id + '-status'" placeholder="输入新 Token" autocomplete="new-password"
      @update:value="changeText" />
    <a-textarea v-else-if="field.kind === 'json'" :id="id" :value="value ?? ''" :disabled="disabled"
      :aria-describedby="id + '-status'" :rows="4" placeholder="粘贴发行方、受众和 JWKS 策略"
      autocomplete="off" spellcheck="false" @update:value="changeText" />
    <input v-else :id="id" type="file" :aria-describedby="id + '-status'"
      :aria-invalid="error ? 'true' : undefined"
      :accept="field.kind === 'key' ? '.pem,.key,text/plain' : '.pem,.crt,.cer,text/plain'"
      :disabled="disabled || reading" @change="importPem" />
    <div class="frp-credential-actions">
      <span :id="id + '-status'" class="frp-credential-status" role="status">{{ error || status }}</span>
      <a-button v-if="revealable" type="link" size="small" :disabled="disabled"
        :aria-label="'查看已保存的' + field.label" @click="emit('reveal')">查看</a-button>
      <a-button v-if="configured && value !== null" type="link" size="small" danger :disabled="disabled"
        :aria-label="'清除' + field.label" @click="clear">清除</a-button>
      <a-button v-if="value !== undefined" type="link" size="small" :disabled="disabled"
        :aria-label="'撤销' + field.label + '的修改'" @click="value = undefined">撤销</a-button>
    </div>
  </a-form-item>
</template>

<style scoped>
.frp-credential-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 6px; margin-block-start: 6px; }
.frp-credential-status { color: var(--console-muted); font-size: 13px; overflow-wrap: anywhere; }
input[type='file'] { inline-size: 100%; color: var(--console-muted); }
input::file-selector-button {
  margin-inline-end: 8px;
  padding: 5px 10px;
  border: 1px solid var(--console-border);
  border-radius: 6px;
  background: var(--console-surface-muted);
  color: var(--console-text);
  font: inherit;
  cursor: pointer;
}
input:disabled::file-selector-button { cursor: not-allowed; opacity: .6; }
</style>
