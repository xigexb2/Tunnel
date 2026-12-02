<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Popconfirm } from 'ant-design-vue'
import { api, type Project } from '../api'
import { useConsole } from '../store'

type Access = 'viewer' | 'editor'
type Member = { username: string; role: Access | 'owner' }
type Service = { id: string; name: string; role: Access; revoked: number }

const props = defineProps<{ current?: string; projects: Project[] }>()
const emit = defineEmits<{ select: [id?: string]; changed: [] }>()
const consoleState = useConsole()
const options = computed(() => [{ value: '', label: '个人空间' }, ...props.projects.map(item => ({ value: item.id, label: item.name }))])
const project = computed(() => props.projects.find(item => item.id === props.current))
const canCreate = computed(() => consoleState.can('projects.create'))
const canManage = computed(() => project.value?.role === 'owner' && consoleState.can('projects.manage'))
const show = ref(false)
const busy = ref(false)
const error = ref('')
const teamName = ref('')
const username = ref('')
const memberRole = ref<Access>('viewer')
const serviceName = ref('')
const serviceRole = ref<Access>('viewer')
const members = ref<Member[]>([])
const services = ref<Service[]>([])
const issued = ref('')
const roles = [{ value: 'viewer', label: '只读' }, { value: 'editor', label: '编辑' }]
const roleName = { viewer: '只读', editor: '编辑', owner: '所有者' }

function endpoint(resource: string) {
  return `/projects/${project.value?.id}/${resource}`
}

function select(value: unknown) {
  emit('select', typeof value === 'string' && value ? value : undefined)
}

async function refresh() {
  const current = project.value?.id
  if (!canManage.value || !current) return
  const [nextMembers, nextServices] = await Promise.all([api<Member[]>(endpoint('members')), api<Service[]>(endpoint('services'))])
  if (current === project.value?.id && show.value && canManage.value) {
    members.value = nextMembers
    services.value = nextServices
  }
}

async function perform(operation: () => Promise<void>) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try { await operation() }
  catch (reason) { error.value = reason instanceof Error ? reason.message : '项目操作失败' }
  finally { busy.value = false }
}

function manage() {
  if (!canCreate.value && !canManage.value) return
  show.value = true
  void perform(refresh)
}

function close() {
  show.value = false
  error.value = ''
  issued.value = ''
  members.value = []
  services.value = []
}

function create() {
  if (!canCreate.value) return
  return perform(async () => {
    await api('/projects', 'POST', { name: teamName.value.trim() })
    teamName.value = ''
    emit('changed')
    close()
  })
}

function saveMember(account: string, role: Access | null) {
  if (!canManage.value) return
  return perform(async () => {
    await api(endpoint('members'), 'PUT', { username: account.trim(), role })
    username.value = ''
    await refresh()
  })
}

function createService() {
  if (!canManage.value) return
  const current = project.value?.id
  return perform(async () => {
    const result = await api<{ token: string }>(endpoint('services'), 'POST', { name: serviceName.value.trim(), role: serviceRole.value })
    if (current !== project.value?.id || !canManage.value || !show.value) return
    issued.value = result.token
    serviceName.value = ''
    await refresh()
  })
}

function revoke(service: Service) {
  if (!canManage.value) return
  return perform(async () => {
    await api(endpoint(`services/${service.id}`), 'DELETE')
    issued.value = ''
    await refresh()
  })
}

watch(() => props.current, close)
watch([canCreate, canManage], ([createAllowed, manageAllowed]) => {
  if (manageAllowed) return
  if (!createAllowed) {
    close()
    return
  }
  issued.value = ''
  members.value = []
  services.value = []
})
</script>

<template>
  <div class="project-workspace">
    <label for="workspace-project-select" class="project-select-label">项目空间</label>
    <a-select id="workspace-project-select" :value="current ?? ''" :options="options" class="project-select" @change="select" />
    <a-button v-if="canCreate || canManage" type="text" @click="manage">管理项目</a-button>
  </div>
  <a-modal :open="show" :title="canManage ? `${project?.name} · 项目管理` : '项目管理'" :footer="null" :closable="!busy" :mask-closable="false" :keyboard="!busy" @cancel="close">
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <a-form v-if="canCreate" layout="inline" class="project-form" @finish="create">
      <a-form-item label="项目名称" html-for="workspace-project-name">
        <a-input id="workspace-project-name" v-model:value="teamName" :maxlength="80" />
      </a-form-item>
      <a-button html-type="submit" :disabled="!teamName.trim() || busy">创建项目</a-button>
    </a-form>
    <template v-if="canManage">
      <h3>项目成员</h3>
      <a-form layout="inline" class="project-form" @finish="saveMember(username, memberRole)">
        <a-form-item label="已有账号" html-for="workspace-member-name">
          <a-input id="workspace-member-name" v-model:value="username" :maxlength="40" />
        </a-form-item>
        <a-form-item><a-select v-model:value="memberRole" aria-label="成员权限" :options="roles" class="role" /></a-form-item>
        <a-button html-type="submit" :disabled="!username.trim() || busy">保存成员</a-button>
      </a-form>
      <ul class="project-list">
        <li v-for="member in members" :key="member.username">
          <span>{{ member.username }} · {{ roleName[member.role] }}</span>
          <Popconfirm v-if="member.role !== 'owner'" title="移除后该成员无法继续访问项目。" ok-text="移除" cancel-text="取消" @confirm="saveMember(member.username, null)">
            <a-button type="link" danger :disabled="busy">移除成员</a-button>
          </Popconfirm>
        </li>
      </ul>
      <h3>服务账号</h3>
      <a-form layout="inline" class="project-form" @finish="createService">
        <a-form-item label="凭据名称" html-for="workspace-service-name">
          <a-input id="workspace-service-name" v-model:value="serviceName" :maxlength="80" />
        </a-form-item>
        <a-form-item><a-select v-model:value="serviceRole" aria-label="服务账号权限" :options="roles" class="role" /></a-form-item>
        <a-button html-type="submit" :disabled="!serviceName.trim() || busy">签发凭据</a-button>
      </a-form>
      <a-form-item v-if="issued" label="服务凭据只显示一次" html-for="workspace-token">
        <a-input id="workspace-token" :value="issued" readonly />
      </a-form-item>
      <ul class="project-list">
        <li v-for="service in services" :key="service.id">
          <span>{{ service.name }} · {{ roleName[service.role] }}<template v-if="service.revoked"> · 已撤销</template></span>
          <Popconfirm v-if="!service.revoked" title="撤销后该凭据立即失效。" ok-text="撤销" cancel-text="取消" @confirm="revoke(service)">
            <a-button type="link" danger :disabled="busy">撤销凭据</a-button>
          </Popconfirm>
        </li>
      </ul>
    </template>
  </a-modal>
</template>

<style scoped>
.project-workspace { display: flex; align-items: center; gap: 4px; }
.project-select-label { position: absolute; clip-path: inset(50%); white-space: nowrap; }
.project-select { min-width: 112px; max-width: 195px; }
.project-form { margin: 8px 0; row-gap: 8px; }
.role { width: 75px; }
.project-list { margin: 8px 0 16px; padding: 0; list-style: none; }
.project-list li { display: flex; align-items: center; justify-content: space-between; min-height: 36px; }
@media (max-width: 900px) {
  .project-workspace > .ant-btn { min-height: 44px; }
  .project-select { height: 44px; }
  .project-select :deep(.ant-select-selector) { min-height: 44px; align-items: center; }
}
@media (max-width: 580px) {
  .project-workspace { gap: 8px; }
  .project-select { flex: 1; max-width: none; }
  .project-workspace > .ant-btn { flex: 0 0 auto; }
  .project-form { gap: 8px; }
  .project-form > .ant-form-item { min-width: 0; margin-inline-end: 0; }
}
</style>
