<script setup lang="ts">
import { onUnmounted, ref } from 'vue'
import { appearanceImageUrl, maximumAppearanceImageBytes, maximumAppearanceImageKiB, type AppearanceImage } from './types'

const props = defineProps<{
  fieldId: string
  label: string
  formats: readonly AppearanceImage['format'][]
  hint: string
  image: string
  customized: boolean
  disabled: boolean
}>()
const emit = defineEmits<{
  changed: [file: AppearanceImage | null]
  reading: [active: boolean]
}>()
const input = ref<HTMLInputElement>()
const reading = ref(false)
const error = ref('')
const filename = ref('')
let reader: FileReader | undefined
let disposed = false

function chooseFile() {
  if (!props.disabled && !reading.value) input.value?.click()
}

function reset() {
  error.value = ''
  filename.value = ''
  emit('changed', null)
}

async function selectFile(event: Event) {
  const field = event.target as HTMLInputElement
  const file = field.files?.item(0)
  field.value = ''
  if (!file || props.disabled || reading.value) return
  error.value = ''

  const format = props.formats.find(value => file.name.toLowerCase().endsWith('.' + value))
  if (!format) {
    error.value = '请选择 ' + props.formats.map(value => value.toUpperCase()).join(' 或 ') + ' 文件'
    return
  }
  if (file.size === 0 || file.size > maximumAppearanceImageBytes) {
    error.value = '请选择不超过 ' + maximumAppearanceImageKiB + ' KiB 的有效图片'
    return
  }

  reading.value = true
  emit('reading', true)
  try {
    const data = await new Promise<string>((resolve, reject) => {
      reader = new FileReader()
      reader.onload = () => {
        const result = reader?.result
        if (typeof result === 'string') resolve(result.slice(result.indexOf(',') + 1))
        else reject(new Error('文件读取失败'))
      }
      reader.onerror = () => reject(new Error('文件读取失败'))
      reader.onabort = () => reject(new Error('文件读取已取消'))
      reader.readAsDataURL(file)
    })
    if (disposed) return
    const image = { format, data }
    const verify = new Image()
    verify.src = appearanceImageUrl(image)
    await verify.decode()
    if (!disposed) {
      filename.value = file.name
      emit('changed', image)
    }
  } catch {
    if (!disposed) error.value = '图片无法读取，请选择有效的图标文件'
  } finally {
    reader = undefined
    if (!disposed) {
      reading.value = false
      emit('reading', false)
    }
  }
}

onUnmounted(() => {
  disposed = true
  if (reader?.readyState === FileReader.LOADING) reader.abort()
})
</script>

<template>
  <div class="asset-row" :aria-busy="reading">
    <div class="asset-thumbnail" :class="{ 'asset-thumbnail--dark': fieldId === 'logo_dark' }">
      <img :src="image" alt="" width="36" height="36">
    </div>
    <div class="asset-description">
      <h4 :id="fieldId + '-label'">{{ label }}</h4>
      <p :id="fieldId + '-hint'">{{ hint }}</p>
      <p v-if="filename" class="asset-filename" :title="filename">{{ filename }}</p>
      <p v-if="error" class="asset-error" role="alert">{{ error }}</p>
    </div>
    <div class="asset-actions">
      <input ref="input" type="file" hidden :aria-labelledby="fieldId + '-label'"
        :accept="formats.map(value => '.' + value).join(',')" :disabled="disabled || reading" @change="selectFile">
      <a-button :loading="reading" :disabled="disabled" :aria-label="'选择' + label"
        :aria-describedby="fieldId + '-hint'" @click="chooseFile">
        {{ customized ? '更换' : '上传' }}
      </a-button>
      <a-button v-if="customized" type="link" :disabled="disabled || reading" :aria-label="label + '使用默认'" @click="reset">
        使用默认
      </a-button>
    </div>
  </div>
</template>

<style scoped>
.asset-row {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto;
  gap: 12px;
  align-items: start;
  padding-block: 16px;
  border-block-start: 1px solid var(--console-border);
}
.asset-thumbnail {
  display: grid;
  place-items: center;
  inline-size: 48px;
  block-size: 48px;
  border: 1px solid var(--console-border);
  border-radius: 10px;
  background: #fff;
}
.asset-thumbnail--dark {
  border-color: #30404f;
  background: #151f29;
}
.asset-thumbnail img {
  object-fit: contain;
}
.asset-description h4 {
  margin: 0 0 3px;
  color: var(--console-text);
  font-size: 14px;
  font-weight: 650;
}
.asset-description p {
  margin: 0;
  color: var(--console-muted);
  font-size: 12px;
  line-height: 1.55;
}
.asset-description .asset-error {
  margin-block-start: 3px;
  color: var(--console-danger);
}
.asset-filename {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.asset-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}
@media (max-width: 560px) {
  .asset-row {
    grid-template-columns: auto minmax(0, 1fr);
    gap: 8px 12px;
  }
  .asset-actions { grid-column: 2; }
}
</style>
