<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, type Account } from '../../api'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import CertificateResourceEditor from './CertificateResourceEditor.vue'
import CertificateResourceList from './CertificateResourceList.vue'
import CertificateIssuanceEditor from './CertificateIssuanceEditor.vue'
import {
  getPublicCertificates, removePublicCertificates, savePublicCertificate, updatePublicCertificate,
  type PublicCertificate, type PublicCertificateWrite,
} from './certificate-api'

const props = defineProps<{ account: Account; accounts: Account[]; canConfigure: boolean }>()
const canManage = computed(() => props.canConfigure && props.account.role === 'admin')
const certificates = ref<PublicCertificate[]>([])
const certificateBusy = ref(false)
const certificateError = ref('')
const certificateFormError = ref('')
const certificateEditorOpen = ref(false)
const certificateEditor = ref<PublicCertificate>()
const issuanceDirty = ref(false)
const issuanceSaving = ref(false)
const issuanceEditorOpen = ref(false)
const issuanceEditor = ref<PublicCertificate>()

watch(() => props.account.username, () => void loadCertificates(), { immediate: true })

function certificateDeleteMessage(result: { deleted: number; blocked: Array<{ id: string; reason?: string; blockers?: Array<{ kind: string; resource: string }> }> }) {
  const details = result.blocked.map(item => {
    if (item.reason) return `${item.id}（${item.reason === 'not_found' ? '不存在' : '无权操作'}）`
    const blockers = item.blockers?.map(blocker => `${blocker.kind}：${blocker.resource}`).join('、')
    return `${item.id}（${blockers || '仍被使用'}）`
  }).join('；')
  return `已删除 ${result.deleted} 张SSL证书。未删除 ${result.blocked.length} 张：${details}`
}

async function loadCertificates() {
  certificateBusy.value = true
  certificateError.value = ''
  try {
    const result = await getPublicCertificates()
    certificates.value = result.items
  } catch (reason) {
    certificateError.value = reason instanceof Error ? reason.message : 'SSL证书加载失败'
  } finally {
    certificateBusy.value = false
  }
}

function closeCertificate() {
  certificateEditorOpen.value = false
  certificateEditor.value = undefined
  certificateFormError.value = ''
}

async function saveCertificate(input: PublicCertificateWrite) {
  if (certificateBusy.value || !canManage.value) return
  certificateBusy.value = true
  certificateFormError.value = ''
  certificateError.value = ''
  const editing = certificateEditor.value
  try {
    const result = editing
      ? await updatePublicCertificate(editing.id, input, editing.revision)
      : await savePublicCertificate(input)
    certificates.value = editing
      ? certificates.value.map(item => item.id === result.id ? result : item)
      : [...certificates.value, result]
    closeCertificate()
    message.success(editing ? 'SSL证书已更新' : 'SSL证书已创建')
  } catch (reason) {
    certificateFormError.value = reason instanceof ApiError && reason.status === 409
      ? editing ? 'SSL证书已发生变化，请关闭编辑窗口，刷新列表后重新编辑。' : reason.message || '请检查证书名称和使用账号。'
      : reason instanceof Error ? reason.message : '保存SSL证书失败'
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
      if (result.deleted) message.success(`已删除 ${result.deleted} 张SSL证书`)
    } else message.success(`已删除 ${result.deleted} 张SSL证书`)
  } catch (reason) {
    certificateError.value = reason instanceof ApiError && reason.status === 409
      ? reason.message || '证书仍被域名或路由占用，请先解除关联。'
      : reason instanceof Error ? reason.message : '删除SSL证书失败'
  } finally {
    certificateBusy.value = false
  }
}

</script>

<template>
  <section class="public-certificates">
    <a-alert v-if="certificateError" type="error" show-icon :message="certificateError" />
    <CertificateResourceList :certificates="certificates" :busy="certificateBusy" :can-manage="canManage"
      @refresh="loadCertificates" @create="certificateEditorOpen = true; certificateEditor = undefined"
      @edit="certificateEditorOpen = true; certificateEditor = $event" @issuance="issuanceEditorOpen = true; issuanceEditor = $event" @remove="removeCertificates" />
    <BusinessDrawer v-if="canManage && certificateEditorOpen" :title="certificateEditor ? '编辑SSL证书' : '新建SSL证书'" :width="560"
      :busy="certificateBusy" :dirty="false" @close="closeCertificate">
      <a-alert v-if="certificateFormError" type="error" show-icon :message="certificateFormError" />
      <CertificateResourceEditor :certificate="certificateEditor" :accounts="accounts" :account="account"
        :busy="certificateBusy" @save="saveCertificate" @cancel="closeCertificate" />
    </BusinessDrawer>
    <BusinessDrawer v-if="canManage && issuanceEditorOpen && issuanceEditor" title="SSL证书签发配置" :description="issuanceEditor.name" :width="620"
      :busy="issuanceSaving" :dirty="issuanceDirty" @close="issuanceEditorOpen = false; issuanceEditor = undefined">
      <CertificateIssuanceEditor :certificate="issuanceEditor" :busy="certificateBusy"
        @dirty="issuanceDirty = $event" @saving="issuanceSaving = $event"
        @close="issuanceEditorOpen = false; issuanceEditor = undefined" @saved="loadCertificates" />
    </BusinessDrawer>
  </section>
</template>

<style scoped>
.public-certificates .ant-alert { margin-block-end: 16px; }
</style>
