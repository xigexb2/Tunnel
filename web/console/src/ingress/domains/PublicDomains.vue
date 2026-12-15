<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue'
import { Modal, message } from 'ant-design-vue'
import type { Account } from '../../api'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import PublicDomainList from './PublicDomainList.vue'
import DomainCertificateDialog from './DomainCertificateDialog.vue'
import AcmeSettingsDialog from './AcmeSettingsDialog.vue'
import { getPublicDomains, removePublicDomain, savePublicDomain, updatePublicDomain, type PublicDomain } from '../public-api'

const props = defineProps<{ account: Account; accounts: Account[]; canConfigure: boolean }>()
const canManageDomains = computed(() => props.canConfigure && props.account.role === 'admin')
const domains = ref<PublicDomain[]>([])
const busy = ref(false)
const writing = ref(false)
const error = ref('')
const formError = ref('')
const formId = 'public-domain-form-' + useId()
const revision = ref(0)
const editor = ref<{ previous?: PublicDomain; host: string; owner: string }>()
const certificateHost = ref<string>()
const settings = ref(false)
const certificate = computed(() => domains.value.find(row => row.host === certificateHost.value))
const otherHosts = computed(() => domains.value
  .filter(item => item.owner === certificate.value?.owner && item.host !== certificateHost.value)
  .map(item => item.host))
const owners = computed(() => [...new Set([props.account.username, ...props.accounts.map(item => item.username)])]
  .map(username => ({ label: username, value: username })))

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

function edit(row?: PublicDomain) {
  if (!canManageDomains.value) return
  formError.value = ''
  editor.value = { previous: row, host: row?.host ?? '', owner: row?.owner ?? props.account.username }
}

async function save() {
  if (!editor.value || !canManageDomains.value || writing.value) return
  const newHost = editor.value.host.trim()
  const owner = editor.value.owner
  const previous = editor.value.previous
  formError.value = ''
  if (!newHost || !owner) {
    formError.value = !newHost ? '请输入公网域名，例如 app.example.net' : '请选择使用此域名的账号'
    return
  }
  writing.value = true
  try {
    if (previous) await updatePublicDomain(previous.host, newHost, owner)
    else await savePublicDomain(newHost, owner)
    editor.value = undefined
    revision.value += 1
    message.success(previous ? '域名已更新' : '域名已添加')
  } catch (reason) {
    formError.value = reason instanceof Error ? reason.message : '域名保存失败'
  } finally {
    writing.value = false
  }
}

function remove(row: PublicDomain) {
  if (!canManageDomains.value || writing.value) return
  Modal.confirm({
    title: '删除域名 ' + row.host,
    content: '请先移除此域名下的穿透入口和已上传的证书。',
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
        message.error(reason instanceof Error ? reason.message : '域名删除失败')
      } finally {
        writing.value = false
      }
    },
  })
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
    <PublicDomainList :domains="domains" :busy="busy || writing" :can-manage-domains="canManageDomains"
      @add="edit()" @edit="edit" @remove="remove" @refresh="revision += 1" @certificate="certificateHost = $event.host">
      <template #settings>
        <a-button v-if="canManageDomains" :disabled="busy || writing" @click="settings = true">全局签发设置</a-button>
      </template>
    </PublicDomainList>
    <AcmeSettingsDialog v-if="canManageDomains && settings" @close="settings = false" />
    <BusinessDrawer v-if="canManageDomains && editor" :title="editor.previous ? '编辑域名' : '添加域名'"
      :width="520" :busy="writing" :dirty="editor.host.trim().toLowerCase() !== (editor.previous?.host ?? '') || editor.owner !== (editor.previous?.owner ?? account.username)"
      @close="editor = undefined">
      <a-form :id="formId" layout="vertical" class="public-domain-form" @submit="save">
        <a-alert v-if="formError" type="error" show-icon :message="formError" />
        <a-form-item label="公网域名" html-for="public-domain-host" required>
          <a-input id="public-domain-host" v-model:value="editor.host" :maxlength="253" placeholder="例如 app.example.net"
            autocapitalize="off" :spellcheck="false" :disabled="writing" />
        </a-form-item>
        <a-form-item label="使用账号" html-for="public-domain-owner" required>
          <a-select id="public-domain-owner" v-model:value="editor.owner" :options="owners" show-search option-filter-prop="label" :disabled="writing" />
        </a-form-item>
      </a-form>
      <template #footer="{ requestClose }">
        <a-button :disabled="writing" @click="requestClose">取消</a-button>
        <a-button type="primary" html-type="submit" :form="formId" :loading="writing">保存域名</a-button>
      </template>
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
