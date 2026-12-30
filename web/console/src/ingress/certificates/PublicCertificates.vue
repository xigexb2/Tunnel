<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, type Account } from '../../api'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import AcmeSettingsDialog from '../domains/AcmeSettingsDialog.vue'
import CertificateUpload from './CertificateUpload.vue'
import CertificateResourceEditor from './CertificateResourceEditor.vue'
import CertificateResourceList from './CertificateResourceList.vue'
import CertificateIssuanceEditor from './CertificateIssuanceEditor.vue'
import CertificateDeleteDialog from './CertificateDeleteDialog.vue'
import {
  getPublicCertificates, savePublicCertificate, updatePublicCertificate,
  type PublicCertificate, type PublicCertificateWrite,
} from './certificate-api'

const props = defineProps<{ account: Account; accounts: Account[]; canConfigure: boolean }>()
const canManage = computed(() => props.canConfigure && props.account.role === 'admin')
const certificates = ref<PublicCertificate[]>([])
const certificateBusy = ref(false)
const loadError = ref('')
const deleting = ref<PublicCertificate[]>()
const certificateFormError = ref('')
const certificateEditorOpen = ref(false)
const certificateEditor = ref<PublicCertificate>()
const issuanceSaving = ref(false)
const issuanceEditor = ref<PublicCertificate>()
const uploading = ref<PublicCertificate>()
const settingsOpen = ref(false)
let reading: AbortController | undefined
let writing: AbortController | undefined

watch([() => props.account.username, canManage], () => {
  writing?.abort()
  writing = undefined
  settingsOpen.value = false
  uploading.value = undefined
  issuanceEditor.value = undefined
  issuanceSaving.value = false
  closeCertificate()
  deleting.value = undefined
  certificates.value = []
  void loadCertificates()
}, { immediate: true })

// 正在编辑的任务由抽屉复查。列表同时跟踪其余排队、失败重试和即将续签的证书。
function refreshVisible() {
  if (!document.hidden && !reading && !certificateBusy.value && !issuanceSaving.value) void loadCertificates(true)
}
watch([certificates, issuanceEditor, loadError], ([rows, opened, error], _, cleanup) => {
  let delay = error ? 30_000 : Infinity
  const now = Date.now()
  for (const row of rows) {
    if (row.id === opened?.id) continue
    if (row.status === 'queued' || row.status === 'running') delay = Math.min(delay, 5000)
    if (row.status === 'failed') delay = Math.min(delay, 30_000)
    if (row.renewal_at) delay = Math.min(delay, Math.max(5000, row.renewal_at * 1000 - now), 3_600_000)
  }
  if (!Number.isFinite(delay)) return
  const timer = window.setInterval(refreshVisible, delay)
  cleanup(() => window.clearInterval(timer))
})
document.addEventListener('visibilitychange', refreshVisible)
onBeforeUnmount(() => {
  document.removeEventListener('visibilitychange', refreshVisible)
  reading?.abort()
  writing?.abort()
})

async function loadCertificates(background = false) {
  if (deleting.value || writing) return
  reading?.abort()
  const current = new AbortController()
  reading = current
  if (!background) {
    certificateBusy.value = true
    loadError.value = ''
  }
  try {
    const result = await getPublicCertificates(current.signal)
    if (current.signal.aborted) return
    certificates.value = result.items
    // 只同步列表元数据，抽屉中的配置草稿由编辑器独立管理。
    const opened = issuanceEditor.value
    if (opened) {
      issuanceEditor.value = result.items.find(item => item.id === opened.id)
        ?? { ...opened, fingerprint: null, downloadable: false }
    }
    loadError.value = ''
  } catch (reason) {
    if (!current.signal.aborted) loadError.value = reason instanceof Error ? reason.message : 'SSL证书加载失败'
  } finally {
    if (reading === current) {
      reading = undefined
      if (!current.signal.aborted) certificateBusy.value = false
    }
  }
}

function closeIssuance() {
  issuanceEditor.value = undefined
  void loadCertificates(true)
}

function closeCertificate() {
  certificateEditorOpen.value = false
  certificateEditor.value = undefined
  certificateFormError.value = ''
}

async function saveCertificate(input: PublicCertificateWrite) {
  if (certificateBusy.value || !canManage.value || writing) return
  reading?.abort()
  const current = new AbortController()
  writing = current
  certificateBusy.value = true
  certificateFormError.value = ''
  const editing = certificateEditor.value
  try {
    const result = editing
      ? await updatePublicCertificate(editing, input, current.signal)
      : await savePublicCertificate(input, current.signal)
    if (current.signal.aborted) return
    certificates.value = editing
      ? certificates.value.map(item => item.id === result.id ? result : item)
      : [...certificates.value, result]
    closeCertificate()
    if (!editing) {
      if (result.source === 'manual') uploading.value = result
      else if (result.source === 'acme') issuanceEditor.value = result
    }
    message.success(editing ? 'SSL证书已更新' : 'SSL证书已创建')
  } catch (reason) {
    if (current.signal.aborted) return
    certificateFormError.value = reason instanceof ApiError && reason.status === 409
      ? editing ? 'SSL证书已发生变化，请关闭编辑窗口，刷新列表后重新编辑。' : reason.message || '请检查证书名称和使用账号。'
      : reason instanceof Error ? reason.message : '保存SSL证书失败'
  } finally {
    if (writing === current) {
      writing = undefined
      certificateBusy.value = false
    }
  }
}

function removeCertificates(ids: string[]) {
  if (!canManage.value || certificateBusy.value || deleting.value) return
  const requested = new Set(ids)
  const targets = certificates.value.filter(row => requested.has(row.id))
  if (!targets.length || targets.length > 100 || targets.length !== requested.size) return
  reading?.abort()
  deleting.value = targets
}

function closeRemoval() {
  deleting.value = undefined
  void loadCertificates(true)
}
</script>

<template>
  <section class="public-certificates">
    <a-alert v-if="loadError" type="error" show-icon :message="loadError" />
    <CertificateResourceList :key="account.username" :certificates="certificates" :busy="certificateBusy" :can-manage="canManage"
      @refresh="loadCertificates" @create="certificateEditorOpen = true; certificateEditor = undefined"
      @settings="settingsOpen = true" @upload="uploading = $event"
      @edit="certificateEditorOpen = true; certificateEditor = $event" @issuance="issuanceEditor = $event" @remove="removeCertificates" />
    <AcmeSettingsDialog v-if="canManage && settingsOpen" @close="settingsOpen = false" />
    <CertificateUpload v-if="canManage && uploading?.source === 'manual'" :key="uploading.id" :certificate="uploading"
      @close="uploading = undefined" @uploaded="uploading = undefined; loadCertificates()" @refresh="loadCertificates()" />
    <CertificateDeleteDialog v-if="canManage && deleting" :targets="deleting" :certificates="certificates"
      @sync="certificates = $event" @close="closeRemoval" />
    <BusinessDrawer v-if="canManage && certificateEditorOpen" :title="certificateEditor ? '编辑SSL证书' : '新建SSL证书'" :width="560"
      :busy="certificateBusy" :dirty="false" @close="closeCertificate">
      <a-alert v-if="certificateFormError" type="error" show-icon :message="certificateFormError" />
      <CertificateResourceEditor :certificate="certificateEditor" :accounts="accounts" :account="account"
        :busy="certificateBusy" @save="saveCertificate" @cancel="closeCertificate" />
    </BusinessDrawer>
    <CertificateIssuanceEditor v-if="canManage && issuanceEditor?.source === 'acme'" :key="issuanceEditor.id"
      :certificate="issuanceEditor" :busy="certificateBusy" @saving="issuanceSaving = $event"
      @close="closeIssuance" @refresh="loadCertificates(true)" />
  </section>
</template>

<style scoped>
.public-certificates .ant-alert { margin-block-end: 16px; }
</style>
