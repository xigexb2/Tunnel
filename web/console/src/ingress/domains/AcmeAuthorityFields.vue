<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, useId } from 'vue'
import { proxyOptions, type DownloadProxy } from '../../settings/proxies/api'
import {
  canKeepEab, changeDirectory, issuerInfo, issuerOptions, type AcmeIssuer, type AuthorityDraft,
} from './acme-authority'

defineProps<{ disabled?: boolean }>()
const draft = defineModel<AuthorityDraft>({ required: true })
const id = useId()
const info = computed(() => issuerInfo(draft.value.issuer))
const keep = computed(() => canKeepEab(draft.value))
const proxies = ref<DownloadProxy[]>([])
const proxyError = ref('')
const lifetime = new AbortController()
const proxyChoices = computed(() => {
  const choices = proxies.value.map(row => ({
    value: row.id,
    label: row.name + (row.status === 'disabled' ? '（已停用）' : row.status === 'expired' ? '（已过期）' : ''),
  }))
  const selected = draft.value.proxy_id
  if (selected && !choices.some(option => option.value === selected)) choices.push({ value: selected, label: '当前代理' })
  return choices
})
const eabOptions = computed(() => [
  ...(keep.value ? [{ value: 'keep', label: '沿用已保存的 EAB' }] : []),
  ...(info.value.eab === 'optional' ? [{ value: 'omit', label: keep.value ? '移除已保存的 EAB' : '不提供 EAB' }] : []),
  { value: 'set', label: keep.value ? '更新 EAB 凭据' : '填写 EAB 凭据' },
])

function changeIssuer(issuer: AcmeIssuer) {
  if (issuer !== draft.value.issuer) draft.value = changeDirectory(draft.value, issuer)
}

function editDirectory(directory: string) {
  if (directory !== draft.value.directory_url) draft.value = changeDirectory(draft.value, draft.value.issuer, directory)
}

function changeEab(mode: AuthorityDraft['eab_mode']) {
  draft.value = { ...draft.value, eab_mode: mode, eab: { kid: '', hmac: '' } }
}

async function loadProxyChoices() {
  proxyError.value = ''
  try {
    proxies.value = await proxyOptions(lifetime.signal)
  } catch {
    if (!lifetime.signal.aborted) proxyError.value = '暂时无法读取系统代理。'
  }
}

onMounted(() => { void loadProxyChoices() })
onScopeDispose(() => lifetime.abort())
</script>

<template>
  <div class="authority-fields">
    <div class="issuer-row">
      <a-form-item label="签发机构" :html-for="id + '-issuer'" required>
        <a-select :id="id + '-issuer'" :value="draft.issuer" :options="issuerOptions" :disabled="disabled"
          show-search option-filter-prop="label" @update:value="changeIssuer" />
      </a-form-item>
      <a-form-item label="订单超时（秒）" :html-for="id + '-timeout'" required extra="30 至 420 秒">
        <a-input-number :id="id + '-timeout'" v-model:value="draft.order_timeout_seconds" :min="30" :max="420"
          :precision="0" :disabled="disabled" />
      </a-form-item>
    </div>
    <a-form-item label="ACME 请求代理" :html-for="id + '-proxy'"
      extra="留空时直接连接。代理配置复用系统代理，并由服务端发起请求。">
      <a-select :id="id + '-proxy'" v-model:value="draft.proxy_id" :options="proxyChoices" allow-clear show-search
        option-filter-prop="label" placeholder="直接连接" :disabled="disabled" />
      <div v-if="proxyError" class="proxy-error">
        <span>{{ proxyError }}</span>
        <a-button size="small" type="link" :disabled="disabled" @click="loadProxyChoices">重试</a-button>
      </div>
    </a-form-item>
    <a-alert v-if="draft.issuer === 'letsencrypt_staging'" type="warning" show-icon
      message="测试证书不受浏览器信任，仅用于验证签发流程。" />
    <a-form-item v-if="info.tenant || draft.issuer === 'custom'" label="ACME 目录地址" :html-for="id + '-directory'"
      :required="draft.issuer === 'custom'" :extra="info.tenant
        ? '留空使用默认目录。租户目录需使用 ' + info.tenant + ' 或其子域名的 HTTPS 地址。'
        : '请填写完整的 HTTPS 目录地址，不能包含凭据、查询参数或片段。'">
      <a-input :id="id + '-directory'" :value="draft.directory_url" :maxlength="2048" :disabled="disabled"
        :placeholder="info.directory || 'https://ca.example.com/acme/directory'" autocomplete="off"
        :spellcheck="false" @update:value="editDirectory" />
    </a-form-item>
    <template v-if="info.eab !== 'none'">
      <a-form-item v-if="eabOptions.length > 1" label="外部账户绑定（EAB）" :html-for="id + '-binding'"
        :extra="keep ? '已保存的凭据仅可用于当前机构和目录。' : undefined">
        <a-select :id="id + '-binding'" :value="draft.eab_mode" :options="eabOptions" :disabled="disabled" @update:value="changeEab" />
      </a-form-item>
      <a-alert v-if="draft.issuer === 'zerossl' && draft.eab_mode === 'omit'" type="info" show-icon
        message="实际签发时会将域名的联系邮箱发送给 ZeroSSL，自动申请 EAB 凭据。" />
      <a-alert v-else-if="keep && draft.eab_mode === 'omit'" type="warning" show-icon
        message="保存后将移除现有 EAB 凭据，请确认签发机构允许免绑定申请。" />
      <template v-if="draft.eab_mode === 'set'">
        <a-form-item label="EAB 密钥标识（KID）" :html-for="id + '-kid'" required>
          <a-input-password :id="id + '-kid'" v-model:value="draft.eab.kid" :disabled="disabled" :maxlength="256"
            autocomplete="new-password" placeholder="由签发机构提供" :spellcheck="false" />
        </a-form-item>
        <a-form-item label="EAB 共享密钥（HMAC）" :html-for="id + '-hmac'" required extra="保存后不会回显密钥。">
          <a-input-password :id="id + '-hmac'" v-model:value="draft.eab.hmac" :disabled="disabled"
            :maxlength="1024" autocomplete="new-password" :spellcheck="false" placeholder="Base64URL 格式" />
        </a-form-item>
      </template>
    </template>
    <a-alert v-if="draft.eab_configured && !keep" type="warning" show-icon
      message="机构或目录已改变，保存后不再沿用原有 EAB 凭据。" />
  </div>
</template>

<style scoped>
.issuer-row { display: grid; grid-template-columns: minmax(0, 1fr) minmax(142px, 32%); gap: 0 16px; }
.issuer-row > * { min-inline-size: 0; }
.issuer-row :deep(.ant-input-number) { inline-size: 100%; }
.authority-fields :deep(.ant-alert) { margin-block-end: 16px; }
.authority-fields :deep(.ant-form-item-extra) { overflow-wrap: anywhere; }
.proxy-error { color: var(--console-muted); }
@media (max-width: 540px) {
  .issuer-row { grid-template-columns: minmax(0, 1fr); }
}
</style>
