<script setup lang="ts">
import { Switch } from 'ant-design-vue'
import { computed, ref, watch } from 'vue'
import type { S3Input, S3View, StorageInput } from './api'

const props = defineProps<{ settings: S3View | null; busy: boolean; action?: string }>()
const emit = defineEmits<{ save: [value: StorageInput]; test: [value: S3Input] }>()
const secret = ref('')
const draft = ref<S3Input>({
  endpoint: '', region: '', bucket: '', prefix: '', access_key_id: '', path_style: false,
})
// 仅在 HTTPS 标准端口识别 OSS 地域服务域名及当前 Bucket 的域名。
const bucketDomain = computed(() => {
  try {
    const url = new URL(draft.value.endpoint.trim())
    if (url.protocol !== 'https:' || url.port) return false
    const prefix = draft.value.bucket.trim() + '.'
    const host = url.hostname.startsWith(prefix) ? url.hostname.slice(prefix.length) : url.hostname
    return /^oss-[a-z0-9]+(?:-[a-z0-9]+)+\.aliyuncs\.com$/.test(host)
  } catch {
    return false
  }
})
const s3Input = computed<S3Input>(() => ({
  endpoint: draft.value.endpoint.trim(),
  region: draft.value.region.trim(),
  bucket: draft.value.bucket.trim(),
  prefix: draft.value.prefix.trim(),
  access_key_id: draft.value.access_key_id.trim(),
  path_style: !bucketDomain.value && draft.value.path_style,
  ...(secret.value ? { secret_access_key: secret.value } : {}),
}))
const sameDestination = computed(() => {
  const saved = props.settings
  const input = s3Input.value
  return saved != null && saved.endpoint === input.endpoint && saved.region === input.region
    && saved.bucket === input.bucket && saved.access_key_id === input.access_key_id
    && (bucketDomain.value || saved.path_style === input.path_style)
})
const reuseSecret = computed(() => sameDestination.value && props.settings?.secret_configured === true)
const s3Ready = computed(() => {
  const input = s3Input.value
  return Boolean(input.endpoint && input.region && input.bucket && input.access_key_id && (reuseSecret.value || secret.value))
})
const pending = computed<StorageInput | undefined>(() => {
  if (!s3Ready.value) return
  const input = s3Input.value
  if (sameDestination.value && props.settings?.prefix === input.prefix
    && props.settings.path_style === input.path_style && !secret.value) return
  return { storage: 's3', s3: input }
})

function apply(value: S3View | null) {
  draft.value = {
    endpoint: value?.endpoint ?? '',
    region: value?.region ?? '',
    bucket: value?.bucket ?? '',
    prefix: value?.prefix ?? '',
    access_key_id: value?.access_key_id ?? '',
    path_style: value?.path_style ?? false,
  }
  secret.value = ''
}

watch(() => props.settings, apply, { immediate: true })

function save() {
  if (!props.busy && pending.value) emit('save', pending.value)
}

function test() {
  if (!props.busy && s3Ready.value) emit('test', s3Input.value)
}
</script>

<template>
  <section class="backup-card" aria-labelledby="backup-storage-title">
    <h2 id="backup-storage-title">对象存储配置</h2>
    <a-form layout="vertical" :model="draft" :disabled="busy" @finish="save">
      <div class="backup-fields">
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
        <a-form-item label="路径风格寻址" html-for="backup-path-style"
          :extra="bucketDomain ? '阿里云 OSS 标准端点自动使用 Bucket 域名寻址。' : undefined">
          <Switch id="backup-path-style" :checked="s3Input.path_style" :disabled="busy || bucketDomain"
            @update:checked="draft.path_style = $event === true" />
        </a-form-item>
      </div>
      <a-space wrap>
        <a-button :loading="action === 'test'" :disabled="busy || !s3Ready" @click="test">
          测试连接
        </a-button>
        <a-button type="primary" html-type="submit" :disabled="busy || !pending" :loading="action === 'storage'" aria-label="保存存储配置">保存</a-button>
      </a-space>
    </a-form>
  </section>
</template>
