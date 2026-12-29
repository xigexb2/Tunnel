<script setup lang="ts">
import { computed, onBeforeUnmount, ref, useId, watch } from 'vue'
import { Modal, message } from 'ant-design-vue'
import { ApiError } from '../../api'
import type { Account } from '../../api'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import PublicDomainList from './PublicDomainList.vue'
import { getPublicCertificates, type PublicCertificate } from '../certificates/certificate-api'
import { bindingProblem, useBindingVerification } from '../certificates/useBindingVerification'
import { normalizeDomain } from '../certificates/useCertificateCoverage'
import {
  getPublicDomains, removePublicDomain, removePublicDomains, savePublicDomain, updatePublicDomain, type PublicDomain,
} from '../public-api'

const props = defineProps<{ account: Account; accounts: Account[]; canConfigure: boolean }>()
const canManageDomains = computed(() => props.canConfigure && props.account.role === 'admin')
const domains = ref<PublicDomain[]>([])
const certificates = ref<PublicCertificate[]>([])
const busy = ref(false)
const writing = ref(false)
const certificateBusy = ref(false)
const error = ref('')
const certificateError = ref('')
const formError = ref('')
const formId = 'public-domain-form-' + useId()
const revision = ref(0)
const scope = new AbortController()
let reading: AbortController | undefined
const editor = ref<{ previous?: PublicDomain; host: string; owner: string; certificate_id?: string | null }>()
const owners = computed(() => [...new Set([props.account.username, ...props.accounts.map(item => item.username)])]
  .map(username => ({ label: username, value: username })))
const available = computed(() => certificates.value.filter(item => item.owner === editor.value?.owner))
const selected = computed(() => available.value.find(item => item.id === editor.value?.certificate_id))
function existing(id?: string) {
  const form = editor.value
  return !!form?.previous && form.previous.certificate_id === id && form.owner === form.previous.owner
    && normalizeDomain(form.host) === form.previous.host
}
const { check, issue, hint } = useBindingVerification(() => editor.value?.host ?? '', () => selected.value,
  () => existing(selected.value?.id))
const certificateOptions = computed(() => {
  const options = available.value.map(item => {
    const problem = bindingProblem(item, existing(item.id))
    return { value: item.id, label: problem ? item.name + '（' + problem + '）' : item.name, disabled: !!problem }
  })
  const id = editor.value?.certificate_id
  if (id && !selected.value) {
    const name = editor.value?.previous?.certificate_id === id ? editor.value.previous.certificate_name : undefined
    options.push({ value: id, label: name || '已选证书', disabled: true })
  }
  return options
})

const blockerLabels: Record<string, string> = {
  certificate_binding: '证书关联', certificate: '证书材料', certificate_history: '证书历史',
  acme_policy: 'ACME 策略', acme_member: 'ACME 成员', route: '路由', route_ingress: '路由入口',
}

function deleteResultMessage(result: { deleted: number; blocked: Array<{ host: string; reason?: string; blockers?: Array<{ kind: string; resource: string }> }> }) {
  const details = result.blocked.map(item => {
    if (item.reason) return `${item.host}（${item.reason === 'forbidden' ? '无权操作' : '不存在'}）`
    const blockers = item.blockers?.map(blocker => `${blockerLabels[blocker.kind] ?? blocker.kind}：${blocker.resource}`).join('、')
    return `${item.host}（${blockers || '仍被使用'}）`
  }).join('；')
  return `已删除 ${result.deleted} 个域名。未删除 ${result.blocked.length} 个：${details}`
}

watch([() => props.account.username, revision], async (_, __, cleanup) => {
  const request = new AbortController()
  cleanup(() => request.abort())
  busy.value = true
  error.value = ''
  try {
    const result = await getPublicDomains(request.signal)
    if (!request.signal.aborted) domains.value = result
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '域名列表加载失败'
  } finally {
    if (!request.signal.aborted) busy.value = false
  }
}, { immediate: true })

watch(() => editor.value?.owner, (owner, previous) => {
  if (editor.value && previous && owner !== previous) editor.value.certificate_id = null
}, { flush: 'sync' })
watch([() => editor.value?.host, () => editor.value?.owner, () => editor.value?.certificate_id], () => {
  formError.value = ''
}, { flush: 'sync' })

function edit(row?: PublicDomain) {
  if (!canManageDomains.value) return
  formError.value = ''
  void loadCertificates()
  editor.value = {
    previous: row, host: row?.host ?? '', owner: row?.owner ?? props.account.username,
    certificate_id: row?.certificate_id ?? null,
  }
}

async function save() {
  if (!editor.value || !canManageDomains.value || writing.value) return
  const form = editor.value
  const newHost = normalizeDomain(form.host)
  const { owner, previous } = form
  const id = form.certificate_id || null
  formError.value = ''
  if (!newHost || !owner) {
    formError.value = !newHost ? '请输入公网域名，例如 app.example.net' : '请选择使用此账号'
    return
  }
  writing.value = true
  try {
    // 未关联证书的域名不依赖证书列表、校验接口或证书读取权限。
    if (id) {
      if (certificateBusy.value || certificateError.value || !selected.value) {
        formError.value = certificateBusy.value ? '正在加载证书，请稍后保存。' : '无法确认所选证书，请刷新列表、更换或清空选择。'
        return
      }
      if (!await check()) {
        if (!issue.value) formError.value = '暂时无法确认所选证书，请刷新证书列表或清空选择。'
        return
      }
      if (scope.signal.aborted || !canManageDomains.value || editor.value !== form || form.certificate_id !== id
        || normalizeDomain(form.host) !== newHost || form.owner !== owner) return
    }
    const saved = previous
      ? await updatePublicDomain(previous.host, newHost, owner, id, scope.signal)
      : await savePublicDomain(newHost, owner, id, scope.signal)
    if (scope.signal.aborted) return
    if (saved.host !== newHost || saved.owner !== owner || (saved.certificate_id ?? null) !== id) {
      throw new Error('服务端返回的域名、账号或证书关联与提交内容不一致，请刷新列表后核对。')
    }
    editor.value = undefined
    revision.value += 1
    message.success(previous ? '域名已更新' : '域名已添加')
  } catch (reason) {
    formError.value = reason instanceof ApiError && reason.status === 409
      ? reason.message || '域名仍被证书或路由占用，请先解除关联。'
      : reason instanceof Error ? reason.message : '域名保存失败'
  } finally {
    writing.value = false
  }
}

function remove(row: PublicDomain) {
  if (!canManageDomains.value || writing.value) return
  Modal.confirm({
    title: '删除域名 ' + row.host,
    content: '请先移除此域名下的穿透入口和证书关联。',
    centered: true, autoFocusButton: 'cancel', maskClosable: false,
    okText: '删除', cancelText: '取消', okType: 'danger',
    onOk: async () => {
      if (!canManageDomains.value || writing.value) return
      writing.value = true
      try {
        await removePublicDomain(row.host)
        revision.value += 1
        message.success('域名已删除')
      } catch (reason) {
        error.value = reason instanceof ApiError && reason.status === 409
          ? reason.message || '域名仍被证书或路由占用，请先解除关联。'
          : reason instanceof Error ? reason.message : '域名删除失败'
      } finally {
        writing.value = false
      }
    },
  })
}

function removeMany(rows: PublicDomain[]) {
  if (!rows.length || writing.value) return
  Modal.confirm({
    title: `删除 ${rows.length} 个域名？`,
    content: '已关联证书、路由或其他业务资源的域名会被服务端拒绝删除，并返回占用原因。',
    centered: true, maskClosable: false, okText: '删除', cancelText: '取消', okType: 'danger',
    onOk: async () => {
      writing.value = true
      error.value = ''
      try {
        const result = await removePublicDomains(rows.map(row => row.host))
        revision.value += 1
        if (result.blocked.length) {
          error.value = deleteResultMessage(result)
          if (result.deleted) message.success(`已删除 ${result.deleted} 个域名`)
        } else message.success(`已删除 ${result.deleted} 个域名`)
      } catch (reason) {
        error.value = reason instanceof ApiError && reason.status === 409
          ? reason.message || '部分域名仍被证书或路由占用，请先解除关联。'
          : reason instanceof Error ? reason.message : '批量删除域名失败'
      } finally {
        writing.value = false
      }
    },
  })
}

async function loadCertificates() {
  if (certificateBusy.value) return
  const current = new AbortController()
  reading = current
  certificateBusy.value = true
  certificateError.value = ''
  certificates.value = []
  try {
    const result = await getPublicCertificates(current.signal)
    if (!current.signal.aborted) certificates.value = result.items
  } catch (reason) {
    certificateError.value = reason instanceof Error ? reason.message : 'SSL证书加载失败'
  } finally {
    reading = undefined
    certificateBusy.value = false
  }
}

onBeforeUnmount(() => {
  reading?.abort()
  scope.abort()
})

</script>

<template>
  <section class="public-domains">
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <PublicDomainList :domains="domains" :busy="busy || writing" :can-manage-domains="canManageDomains"
      @add="edit()" @edit="edit" @remove="remove" @remove-many="removeMany" @refresh="revision += 1" />
    <BusinessDrawer v-if="canManageDomains && editor" :title="editor.previous ? '编辑域名' : '添加域名'" :width="520" :busy="writing"
      :dirty="editor.host.trim().toLowerCase() !== (editor.previous?.host ?? '') || editor.owner !== (editor.previous?.owner ?? account.username) || (editor.certificate_id ?? null) !== (editor.previous?.certificate_id ?? null)"
      @close="editor = undefined">
      <a-form :id="formId" :model="editor" layout="vertical" class="public-domain-form" @finish="save">
        <a-alert v-if="certificateError" type="warning" show-icon :message="'证书列表加载失败，未选择证书时仍可保存。' + certificateError" />
        <a-alert v-if="formError" type="error" show-icon :message="formError" />
        <a-form-item label="公网域名" html-for="public-domain-host" required>
          <a-input id="public-domain-host" v-model:value="editor.host" :maxlength="253" placeholder="例如 app.example.net"
            autocapitalize="off" :spellcheck="false" :disabled="writing" />
        </a-form-item>
        <a-form-item label="使用账号" html-for="public-domain-owner" required>
          <a-select id="public-domain-owner" v-model:value="editor.owner" :options="owners" show-search option-filter-prop="label" :disabled="writing" />
        </a-form-item>
        <a-form-item label="关联SSL证书（可选）" html-for="public-domain-certificate" :validate-status="issue ? 'error' : undefined">
          <a-select id="public-domain-certificate" v-model:value="editor.certificate_id" allow-clear show-search option-filter-prop="label"
            :options="certificateOptions"
            :loading="certificateBusy" :disabled="writing || certificateBusy || !certificateOptions.length" placeholder="不关联证书" />
          <template #extra>
            <div class="certificate-note">
              <span v-if="certificateBusy" role="status">正在读取证书列表…</span>
              <span v-else-if="selected" role="status" :class="{ problem: issue }">{{ hint }}</span>
              <span v-else-if="editor.certificate_id" class="problem">无法读取已选证书，请刷新、更换或清空选择。</span>
              <span v-else-if="editor.previous?.certificate_id" class="problem">保存将解除原证书关联，可能导致 HTTPS 访问中断。</span>
              <span v-else>{{ available.length ? '仅显示所选账号的证书。' : '暂无可选证书。' }}不选择证书也可保存域名。</span>
              <a-button html-type="button" size="small" type="link" :disabled="writing || certificateBusy" @click="loadCertificates">刷新证书列表</a-button>
            </div>
          </template>
        </a-form-item>
      </a-form>
      <template #footer="{ requestClose }">
        <a-button :disabled="writing" @click="requestClose">取消</a-button>
        <a-button type="primary" html-type="submit" :form="formId" :loading="writing">保存</a-button>
      </template>
    </BusinessDrawer>
  </section>
</template>

<style scoped>
.public-domains > .ant-alert { margin-block-end: 16px; }
.public-domain-form { display: grid; gap: 18px; }
.public-domain-form > .ant-form-item { min-inline-size: 0; margin: 0; }
.certificate-note { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; overflow-wrap: anywhere; }
.problem { color: var(--console-danger); }
</style>
