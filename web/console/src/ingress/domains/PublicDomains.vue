<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue'
import { Modal, message } from 'ant-design-vue'
import { ApiError } from '../../api'
import type { Account } from '../../api'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import PublicDomainList from './PublicDomainList.vue'
import DomainCertificateDialog from './DomainCertificateDialog.vue'
import AcmeSettingsDialog from './AcmeSettingsDialog.vue'
import CertificateResourceEditor from '../certificates/CertificateResourceEditor.vue'
import CertificateResourceList from '../certificates/CertificateResourceList.vue'
import CertificateIssuanceEditor from '../certificates/CertificateIssuanceEditor.vue'
import {
  getPublicCertificates, removePublicCertificates, savePublicCertificate, updatePublicCertificate,
  type PublicCertificate, type PublicCertificateWrite,
} from '../certificates/certificate-api'
import {
  getPublicDomains, removePublicDomain, removePublicDomains, savePublicDomain, updatePublicDomain, type PublicDomain,
} from '../public-api'

const props = defineProps<{ account: Account; accounts: Account[]; canConfigure: boolean; view?: 'domains' | 'certificates' }>()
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
const editor = ref<{ previous?: PublicDomain; host: string; owner: string; certificate_id?: string | null }>()
const certificateHost = ref<string>()
const settings = ref(false)
const activeView = ref<'domains' | 'certificates'>('domains')
const certificateEditorOpen = ref(false)
const certificateEditor = ref<PublicCertificate>()
const issuanceEditorOpen = ref(false)
const issuanceEditor = ref<PublicCertificate>()
const certificate = computed(() => domains.value.find(row => row.host === certificateHost.value))
const otherHosts = computed(() => domains.value
  .filter(item => item.owner === certificate.value?.owner && item.host !== certificateHost.value)
  .map(item => item.host))
const owners = computed(() => [...new Set([props.account.username, ...props.accounts.map(item => item.username)])]
  .map(username => ({ label: username, value: username })))
const certificateOptions = computed(() => certificates.value
  .filter(item => item.owner === editor.value?.owner)
  .map(item => ({
    value: item.id,
    label: item.enabled ? item.name : `${item.name}（已禁用）`,
    disabled: !item.enabled && item.id !== editor.value?.certificate_id,
  })))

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

function certificateDeleteMessage(result: { deleted: number; blocked: Array<{ id: string; reason?: string; blockers?: Array<{ kind: string; resource: string }> }> }) {
  const details = result.blocked.map(item => {
    if (item.reason) return `${item.id}（${item.reason === 'not_found' ? '不存在' : '无权操作'}）`
    const blockers = item.blockers?.map(blocker => `${blocker.kind}：${blocker.resource}`).join('、')
    return `${item.id}（${blockers || '仍被使用'}）`
  }).join('；')
  return `已删除 ${result.deleted} 个证书资源。未删除 ${result.blocked.length} 个：${details}`
}

watch([() => props.account.username, revision], async (_, __, cleanup) => {
  if (props.view === 'certificates' || (!props.view && activeView.value === 'certificates')) return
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

watch([() => props.account.username, () => props.view, activeView], () => {
  if (props.view === 'domains' || (!props.view && activeView.value === 'domains')) return
  void loadCertificates()
}, { immediate: true })
watch([() => editor.value?.owner, certificates], ([owner]) => {
  if (!editor.value?.certificate_id || !owner) return
  const certificate = certificates.value.find(item => item.id === editor.value?.certificate_id)
  if (certificate && certificate.owner !== owner) editor.value.certificate_id = null
})

function edit(row?: PublicDomain) {
  if (!canManageDomains.value) return
  formError.value = ''
  if (!certificates.value.length) void loadCertificates()
  editor.value = {
    previous: row, host: row?.host ?? '', owner: row?.owner ?? props.account.username,
    certificate_id: row?.certificate_id ?? null,
  }
}

async function save() {
  if (!editor.value || !canManageDomains.value || writing.value) return
  const newHost = editor.value.host.trim()
  const owner = editor.value.owner
  const previous = editor.value.previous
  formError.value = ''
  if (!newHost || !owner) {
    formError.value = !newHost ? '请输入公网域名，例如 app.example.net' : '请选择使用此账号'
    return
  }
  writing.value = true
  try {
    if (previous) await updatePublicDomain(previous.host, newHost, owner, editor.value.certificate_id)
    else await savePublicDomain(newHost, owner, editor.value.certificate_id)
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
  certificateBusy.value = true
  certificateError.value = ''
  try {
    const result = await getPublicCertificates()
    certificates.value = result.items
  } catch (reason) {
    certificateError.value = reason instanceof Error ? reason.message : '证书资源加载失败'
  } finally {
    certificateBusy.value = false
  }
}

async function saveCertificate(input: PublicCertificateWrite) {
  certificateBusy.value = true
  certificateError.value = ''
  const editing = certificateEditor.value
  try {
    const result = editing
      ? await updatePublicCertificate(editing.id, input, editing.revision)
      : await savePublicCertificate(input)
    certificates.value = editing
      ? certificates.value.map(item => item.id === result.id ? result : item)
      : [...certificates.value, result]
    certificateEditorOpen.value = false
    certificateEditor.value = undefined
    message.success(editing ? '证书资源已更新' : '证书资源已创建')
  } catch (reason) {
    certificateError.value = reason instanceof ApiError && reason.status === 409
      ? reason.message || '证书仍被域名或路由占用，请先解除关联。'
      : reason instanceof Error ? reason.message : '保存证书资源失败'
  } finally {
    certificateBusy.value = false
  }
}

async function removeCertificates(ids: string[]) {
  certificateBusy.value = true
  certificateError.value = ''
  try {
    const result = await removePublicCertificates(ids)
    const blockedIds = new Set(result.blocked.map(item => item.id))
    certificates.value = certificates.value.filter(item => !ids.includes(item.id) || blockedIds.has(item.id))
    if (result.blocked.length) {
      certificateError.value = certificateDeleteMessage(result)
      if (result.deleted) message.success(`已删除 ${result.deleted} 个证书资源`)
    } else message.success(`已删除 ${result.deleted} 个证书资源`)
  } catch (reason) {
    certificateError.value = reason instanceof ApiError && reason.status === 409
      ? reason.message || '证书仍被域名或路由占用，请先解除关联。'
      : reason instanceof Error ? reason.message : '删除证书资源失败'
  } finally {
    certificateBusy.value = false
  }
}

function certificateChanged() {
  certificateHost.value = undefined
  revision.value += 1
  message.success('证书配置已更新')
}
</script>

<template>
  <section class="public-domains">
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <a-tabs v-if="!props.view" v-model:active-key="activeView">
      <a-tab-pane key="domains" tab="域名">
        <PublicDomainList :domains="domains" :busy="busy || writing" :can-manage-domains="canManageDomains"
          @add="edit()" @edit="edit" @remove="remove" @remove-many="removeMany" @refresh="revision += 1" @certificate="certificateHost = $event.host">
          <template #settings>
            <a-button v-if="canManageDomains" :disabled="busy || writing" @click="settings = true">全局签发设置</a-button>
          </template>
        </PublicDomainList>
      </a-tab-pane>
      <a-tab-pane key="certificates" tab="证书资源" force-render>
        <a-alert v-if="certificateError" type="error" show-icon :message="certificateError" />
        <CertificateResourceList :certificates="certificates" :busy="certificateBusy" :can-manage="canManageDomains"
          @refresh="loadCertificates" @create="certificateEditorOpen = true; certificateEditor = undefined"
          @edit="certificateEditorOpen = true; certificateEditor = $event" @issuance="issuanceEditorOpen = true; issuanceEditor = $event" @remove="removeCertificates" />
      </a-tab-pane>
    </a-tabs>
    <template v-else-if="props.view === 'domains'">
      <PublicDomainList :domains="domains" :busy="busy || writing" :can-manage-domains="canManageDomains"
        @add="edit()" @edit="edit" @remove="remove" @remove-many="removeMany" @refresh="revision += 1" @certificate="certificateHost = $event.host">
        <template #settings><a-button v-if="canManageDomains" :disabled="busy || writing" @click="settings = true">全局签发设置</a-button></template>
      </PublicDomainList>
    </template>
    <template v-else>
      <a-alert v-if="certificateError" type="error" show-icon :message="certificateError" />
      <CertificateResourceList :certificates="certificates" :busy="certificateBusy" :can-manage="canManageDomains"
        @refresh="loadCertificates" @create="certificateEditorOpen = true; certificateEditor = undefined"
        @edit="certificateEditorOpen = true; certificateEditor = $event" @issuance="issuanceEditorOpen = true; issuanceEditor = $event" @remove="removeCertificates" />
    </template>
    <AcmeSettingsDialog v-if="canManageDomains && settings" @close="settings = false" />
    <BusinessDrawer v-if="canManageDomains && editor" :title="editor.previous ? '编辑域名' : '添加域名'" :width="520" :busy="writing"
      :dirty="editor.host.trim().toLowerCase() !== (editor.previous?.host ?? '') || editor.owner !== (editor.previous?.owner ?? account.username) || editor.certificate_id !== (editor.previous?.certificate_id ?? null)"
      @close="editor = undefined">
      <a-form :id="formId" layout="vertical" class="public-domain-form" @submit.prevent="save">
        <a-alert v-if="formError" type="error" show-icon :message="formError" />
        <a-form-item label="公网域名" html-for="public-domain-host" required>
          <a-input id="public-domain-host" v-model:value="editor.host" :maxlength="253" placeholder="例如 app.example.net"
            autocapitalize="off" :spellcheck="false" :disabled="writing" />
        </a-form-item>
        <a-form-item label="使用账号" html-for="public-domain-owner" required>
          <a-select id="public-domain-owner" v-model:value="editor.owner" :options="owners" show-search option-filter-prop="label" :disabled="writing" />
        </a-form-item>
        <a-form-item label="关联证书" html-for="public-domain-certificate">
          <a-select id="public-domain-certificate" v-model:value="editor.certificate_id" allow-clear show-search option-filter-prop="label"
            :options="certificateOptions"
            :disabled="writing || !certificates.length" placeholder="可选，保存后关联证书" />
          <template #extra>{{ certificates.length ? '只显示当前账号下的证书资源。' : '暂无可关联的证书资源，请先创建证书。' }}</template>
        </a-form-item>
      </a-form>
      <template #footer="{ requestClose }">
        <a-button :disabled="writing" @click="requestClose">取消</a-button>
        <a-button type="primary" html-type="submit" :form="formId" :loading="writing">保存域名</a-button>
      </template>
    </BusinessDrawer>
    <BusinessDrawer v-if="canManageDomains && certificateEditorOpen" :title="certificateEditor ? '编辑证书资源' : '新建证书资源'" :width="560"
      :busy="certificateBusy" :dirty="false" @close="certificateEditorOpen = false; certificateEditor = undefined">
      <CertificateResourceEditor :certificate="certificateEditor" :accounts="accounts" :account="account"
        :busy="certificateBusy" @save="saveCertificate" @cancel="certificateEditorOpen = false; certificateEditor = undefined" />
    </BusinessDrawer>
    <BusinessDrawer v-if="canManageDomains && issuanceEditorOpen && issuanceEditor" title="证书签发配置" :description="issuanceEditor.name" :width="620"
      :busy="certificateBusy" :dirty="false" @close="issuanceEditorOpen = false; issuanceEditor = undefined">
      <CertificateIssuanceEditor :certificate="issuanceEditor" :busy="certificateBusy"
        @close="issuanceEditorOpen = false; issuanceEditor = undefined" @saved="loadCertificates" />
    </BusinessDrawer>
    <DomainCertificateDialog v-if="certificate" :key="certificate.host" :domain="certificate" :other-hosts="otherHosts" :can-manage="canManageDomains"
      @close="certificateHost = undefined" @changed="certificateChanged" @renewed="revision += 1" />
  </section>
</template>

<style scoped>
.public-domains > .ant-alert { margin-block-end: 16px; }
.public-domain-form { display: grid; gap: 18px; }
.public-domain-form > .ant-form-item { min-inline-size: 0; margin: 0; }
</style>
