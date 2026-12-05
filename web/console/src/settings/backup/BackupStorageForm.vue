<script setup lang="ts">
import { Radio, RadioGroup, Switch } from 'ant-design-vue'
import { computed, reactive, ref, watch } from 'vue'
import type { BackupSettings, BackupStorage, S3Input, S3View, StorageInput } from './api'

const props = defineProps<{ settings: Pick<BackupSettings, 'storage' | 's3'>; busy: boolean; action?: string }>()
const emit = defineEmits<{ save: [value: StorageInput]; test: [value: S3Input] }>()
const storage = ref<BackupStorage>('local')
const secret = ref('')
const draft = reactive<S3Input>({
  endpoint: '', region: '', bucket: '', prefix: '', access_key_id: '', path_style: false,
})
const s3Input = computed<S3Input>(() => ({
  endpoint: draft.endpoint.trim(),
  region: draft.region.trim(),
  bucket: draft.bucket.trim(),
  prefix: draft.prefix.trim(),
  access_key_id: draft.access_key_id.trim(),
  path_style: draft.path_style,
  ...(secret.value ? { secret_access_key: secret.value } : {}),
}))
const sameDestination = computed(() => {
  const saved = props.settings.s3
  const input = s3Input.value
  return saved != null && saved.endpoint === input.endpoint && saved.region === input.region
    && saved.bucket === input.bucket && saved.access_key_id === input.access_key_id && saved.path_style === input.path_style
})
const reuseSecret = computed(() => sameDestination.value && props.settings.s3?.secret_configured === true)
const s3Ready = computed(() => {
  const input = s3Input.value
  return Boolean(input.endpoint && input.region && input.bucket && input.access_key_id && (reuseSecret.value || secret.value))
})
const pending = computed<StorageInput | undefined>(() => {
  const saved = props.settings
  if (storage.value === 'local') return saved.storage === 'local' ? undefined : { storage: 'local', s3: null }
  if (!s3Ready.value) return
  const input = s3Input.value
  if (saved.storage === 's3' && sameDestination.value && saved.s3?.prefix === input.prefix && !secret.value) return
  return { storage: 's3', s3: input }
})

function apply(value: S3View | null) {
  Object.assign(draft, {
    endpoint: value?.endpoint ?? '',
    region: value?.region ?? '',
    bucket: value?.bucket ?? '',
    prefix: value?.prefix ?? '',
    access_key_id: value?.access_key_id ?? '',
    path_style: value?.path_style ?? false,
  })
  secret.value = ''
}

watch(() => props.settings, settings => {
  storage.value = settings.storage
  apply(settings.s3)
}, { immediate: true })

function save() {
  if (!props.busy && pending.value) emit('save', pending.value)
}

function test() {
  if (!props.busy && storage.value === 's3' && s3Ready.value) emit('test', s3Input.value)
}
</script>

<template>
  <section class="backup-card" aria-labelledby="backup-storage-title">
    <h2 id="backup-storage-title">存储配置</h2>
    <a-form layout="vertical" :model="draft" :disabled="busy" @finish="save">
      <a-form-item label="存储位置">
        <RadioGroup v-model:value="storage" aria-label="备份存储位置">
          <Radio value="local">本地存储</Radio>
          <Radio value="s3">S3 对象存储</Radio>
        </RadioGroup>
      </a-form-item>
      <div v-if="storage === 's3'" class="backup-fields">
        <a-form-item label="端点地址" html-for="backup-endpoint" name="endpoint" required>
          <a-input id="backup-endpoint" v-model:value="draft.endpoint" placeholder="https://s3.example.com"
            inputmode="url" autocomplete="off" :maxlength="512" required />
        </a-form-item>
        <a-form-item label="区域" html-for="backup-region" name="region" required>
          <a-input id="backup-region" v-model:value="draft.region" placeholder="us-east-1"
            autocomplete="off" :maxlength="64" required />
        </a-form-item>
        <a-form-item label="存储桶" html-for="backup-bucket" name="bucket" required>
          <a-input id="backup-bucket" v-model:value="draft.bucket" placeholder="tunnel-backups"
            autocomplete="off" :maxlength="128" required />
        </a-form-item>
        <a-form-item label="对象前缀" html-for="backup-prefix">
          <a-input id="backup-prefix" v-model:value="draft.prefix" placeholder="tunnel/"
            autocomplete="off" :maxlength="256" />
        </a-form-item>
        <a-form-item label="Access Key ID" html-for="backup-access-key" name="access_key_id" required>
          <a-input id="backup-access-key" v-model:value="draft.access_key_id"
            autocomplete="off" :maxlength="256" required />
        </a-form-item>
        <a-form-item label="Secret Access Key" html-for="backup-secret-key" :required="!reuseSecret">
          <a-input-password id="backup-secret-key" v-model:value="secret" autocomplete="new-password"
            :placeholder="reuseSecret ? '已配置，留空继续使用' : undefined"
            :maxlength="256" :required="!reuseSecret" />
        </a-form-item>
        <a-form-item label="路径风格寻址" html-for="backup-path-style">
          <Switch id="backup-path-style" v-model:checked="draft.path_style" />
        </a-form-item>
      </div>
      <p v-else class="backup-hint">将压缩归档写入服务端的本地备份目录。</p>
      <a-space wrap>
        <a-button v-if="storage === 's3'" :loading="action === 'test'" :disabled="busy || !s3Ready" @click="test">
          测试连接
        </a-button>
        <a-button type="primary" html-type="submit" :disabled="busy || !pending" :loading="action === 'storage'">保存存储配置</a-button>
      </a-space>
    </a-form>
  </section>
</template>
