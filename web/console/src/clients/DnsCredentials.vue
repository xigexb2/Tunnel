<script setup lang="ts">
import ListPagination from '../lists/ListPagination.vue'
import { useListPage } from '../lists/useListPage'
import { computed, reactive, ref, watch } from 'vue'
import { Modal, message } from 'ant-design-vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import { listDdnsCredentials, removeDdnsCredential, saveDdnsCredential, type DdnsCredential, type DnsCredentialProvider } from './ddns-api'
import { ddnsCredentialFields, ddnsCredentialHelp } from './ddns-credential-fields'
import { credentialProviders, credentialUsage, providerLabel } from './dns-providers'

const props = defineProps<{ canConfigure: boolean }>()
const credentials = ref<DdnsCredential[]>([])
const editing = ref<DdnsCredential>()
const credentialDrawer = ref(false)
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const credentialError = ref('')
const credentialId = ref('')
const credentialProvider = ref<DnsCredentialProvider>('cloudflare')
const credentialValues = reactive<Record<string, string>>({})
const credentialFields = computed(() => ddnsCredentialFields[credentialProvider.value])
const credentialHelp = computed(() => ddnsCredentialHelp[credentialProvider.value])

async function load() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    credentials.value = await listDdnsCredentials()
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : 'DNS 凭据加载失败'
  } finally { loading.value = false }
}

watch(credentialProvider, () => {
  credentialError.value = ''
  clearCredentialValues()
})

function clearCredentialValues() {
  for (const key of Object.keys(credentialValues)) delete credentialValues[key]
  for (const field of credentialFields.value) credentialValues[field.key] = ''
}

function openCredential(row?: DdnsCredential) {
  editing.value = row
  credentialId.value = row?.credential_id ?? ''
  credentialProvider.value = row?.provider ?? 'cloudflare'
  credentialError.value = ''
  clearCredentialValues()
  credentialDrawer.value = true
}

function closeCredential() {
  credentialDrawer.value = false
  clearCredentialValues()
  editing.value = undefined
}

/** 判断凭据编号中的字符是否会改变日志、路径、终端或双向文本边界。 */
function isUnsafeCredentialCharacter(char: string) {
  const code = char.codePointAt(0) ?? 0
  return code <= 0x1f || (code >= 0x7f && code <= 0x9f)
    || (code >= 0xe000 && code <= 0xf8ff)
    || (code >= 0xf0000 && code <= 0xffffd)
    || (code >= 0x100000 && code <= 0x10fffd)
    || code === 0x00ad || code === 0x061c || code === 0x06dd || code === 0x070f
    || code === 0x08e2 || code === 0x180e || (code >= 0x200b && code <= 0x200f)
    || (code >= 0x2028 && code <= 0x202e) || (code >= 0x2060 && code <= 0x206f)
    || code === 0xfeff || code === 0xe0001 || (code >= 0xe0020 && code <= 0xe007f)
    || /\s/u.test(char) || /[\\/\0'"`;$|&<>]/u.test(char)
}

async function saveCredentialForm() {
  if (saving.value || !props.canConfigure) return
  const id = credentialId.value.trim()
  const idBytes = new TextEncoder().encode(id).length
  const unsafeId = [...id].some(isUnsafeCredentialCharacter)
  if (!id || [...id].length > 96 || idBytes > 384 || unsafeId) {
    credentialError.value = '凭据编号限 1 至 96 个字符，支持中文、字母、数字和常用符号，不能包含空白、控制字符或路径命令分隔符'
    return
  }
  if (!editing.value && credentials.value.some(row => row.credential_id === id)) {
    credentialError.value = '凭据编号已使用，请更换编号或编辑已有凭据'
    return
  }
  const missing = credentialFields.value.filter(field => field.required && !credentialValues[field.key]?.trim())
  if (missing.length) { credentialError.value = `请填写${missing.map(field => field.label).join('、')}`; return }
  const credentialsValue = Object.fromEntries(credentialFields.value
    .map(field => [field.key, credentialValues[field.key]?.trim() ?? ''])
    .filter(([, value]) => Boolean(value)))
  credentialError.value = ''
  saving.value = true
  try {
    const saved = await saveDdnsCredential({
      credential_id: id, provider: credentialProvider.value, credentials: credentialsValue,
      revision: editing.value ? String(editing.value.revision) : undefined,
    })
    if (!saved || saved.credential_id !== id || saved.provider !== credentialProvider.value) {
      throw new Error('未能确认保存结果，请刷新列表后检查')
    }
    closeCredential()
    message.success('DNS 凭据已保存')
    await load()
  } catch (reason) {
    credentialError.value = reason instanceof Error ? reason.message : 'DNS 凭据保存失败'
  } finally { saving.value = false }
}

function removeCredential(row: DdnsCredential) {
  if (!props.canConfigure || saving.value) return
  Modal.confirm({
    title: '删除凭据 ' + row.credential_id + '？', content: '动态 DNS 任务、SSL证书签发或域名续签仍在使用的凭据无法删除。',
    okText: '删除', cancelText: '取消', okType: 'danger', centered: true,
    onOk: async () => {
      saving.value = true
      try {
        const result = await removeDdnsCredential(row.credential_id)
        if (result.deleted) message.success('DNS 凭据已删除')
        else message.warning('凭据未删除，请检查是否仍被任务引用')
        await load()
      } catch (reason) {
        error.value = reason instanceof Error ? reason.message : 'DNS 凭据删除失败'
      } finally { saving.value = false }
    },
  })
}
void load()
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => credentials.value)
</script>

<template>
  <section class="ddns-page" aria-label="DNS 凭据">
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <div class="ddns-head">
      <p>统一管理动态 DNS 和SSL证书签发、续签使用的凭据。密钥由服务端加密保存，编辑时需重新填写。</p>
      <div class="ddns-actions">
        <a-button :loading="loading" :disabled="saving" @click="load">刷新</a-button>
        <a-button v-if="canConfigure" type="primary" :disabled="saving || loading" @click="openCredential()">新建 DNS 凭据</a-button>
      </div>
    </div>
    <business-table :data="visibleRows" :first-row="(page - 1) * pageSize" :loading="loading" empty-text="暂无 DNS 凭据">
      <vxe-column title="凭据编号" field="credential_id" min-width="180" />
      <vxe-column title="服务商" min-width="225"><template #default="{ row }">{{ providerLabel(row.provider) }}</template></vxe-column>
      <vxe-column title="可用范围" min-width="185"><template #default="{ row }">{{ credentialUsage(row.provider) }}</template></vxe-column>
      <vxe-column title="状态" width="110"><template #default><a-tag color="green">已加密保存</a-tag></template></vxe-column>
      <vxe-column v-if="canConfigure" title="操作" width="150">
        <template #default="{ row }">
          <a-button type="link" size="small" :disabled="saving || loading" @click="openCredential(row)">编辑</a-button>
          <a-button danger type="link" size="small" :disabled="saving || loading" @click="removeCredential(row)">删除</a-button>
        </template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <BusinessDrawer v-if="canConfigure && credentialDrawer" :title="editing ? '编辑 DNS 凭据' : '新建 DNS 凭据'" :width="560" :busy="saving" :dirty="false" @close="closeCredential">
      <a-form layout="vertical" :model="credentialValues" @finish="saveCredentialForm">
        <a-alert v-if="credentialError" type="error" show-icon :message="credentialError" />
        <a-form-item label="凭据编号" required extra="支持中文、英文字母、数字和常用符号，最多 96 个字符。不能输入空白、控制字符或路径命令分隔符。"><a-input v-model:value="credentialId" :disabled="saving || !!editing" maxlength="96" placeholder="例如 阿里云dns-xigexb" /></a-form-item>
        <a-form-item label="DNS 服务商" required :extra="'可用于' + credentialUsage(credentialProvider)">
          <a-select v-model:value="credentialProvider" :disabled="saving || !!editing" :options="credentialProviders" show-search option-filter-prop="label" />
        </a-form-item>
        <a-alert v-if="editing" type="info" show-icon message="保存后，所有引用此凭据的任务将在下次执行时使用新密钥。" />
        <fieldset class="credential-fields" :disabled="saving">
          <legend>服务商凭据</legend>
          <p class="credential-help">{{ credentialHelp }}</p>
          <a-form-item v-for="field in credentialFields" :key="field.key" :label="field.label" :required="field.required">
            <a-input-password v-if="field.secret" v-model:value="credentialValues[field.key]" :maxlength="512" autocomplete="new-password" :placeholder="field.placeholder" :visibility-toggle="true" />
            <a-input v-else v-model:value="credentialValues[field.key]" :maxlength="512" autocomplete="off" :placeholder="field.placeholder" />
            <template #extra><span v-if="field.help">{{ field.help }}</span></template>
          </a-form-item>
        </fieldset>
        <div class="ddns-footer"><a-button :disabled="saving" @click="closeCredential">取消</a-button><a-button type="primary" html-type="submit" :loading="saving">保存</a-button></div>
      </a-form>
    </BusinessDrawer>
  </section>
</template>

<style scoped src="./ddns.css"></style>
<style scoped>
.credential-fields { min-inline-size: 0; margin: 0; padding: 4px 14px 14px; border: 1px solid var(--console-border); border-radius: 10px; background: var(--console-surface-muted); }
.credential-fields legend { inline-size: auto; padding-inline: 5px; color: var(--console-text); font-weight: 600; }
.credential-help { margin: 0 0 14px; color: var(--console-muted); line-height: 1.6; }
</style>
