<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { TabPane as ATabPane, Tabs as ATabs } from 'ant-design-vue'
import { api, type Project } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { useConsole } from '../store'

type Access = 'viewer' | 'editor'
type Member = { username: string; role: Access | 'owner' }
type Service = { id: string; name: string; role: Access; revoked: number }
type Removal = { member: Member } | { service: Service }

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
const removal = ref<Removal>()
const issued = ref('')
const roles = [{ value: 'viewer', label: '只读' }, { value: 'editor', label: '编辑' }]
const roleName = { viewer: '只读', editor: '编辑', owner: '所有者' }
const removingMember = computed(() => removal.value && 'member' in removal.value ? removal.value.member : undefined)
const removalName = computed(() => removal.value && ('member' in removal.value ? removal.value.member.username : removal.value.service.name))
const memberSearch = ref('')
const memberFilter = ref<Member['role']>()
const serviceSearch = ref('')
const serviceFilter = ref<Service['role']>()
const memberRoles = [...roles, { value: 'owner', label: '所有者' }]
const memberPage = useListPage(() => members.value.filter(row =>
  (!memberFilter.value || row.role === memberFilter.value) && matchesKeyword(memberSearch.value, row.username, row.role, roleName[row.role])),
  () => [memberSearch.value, memberFilter.value, props.current])
const servicePage = useListPage(() => services.value.filter(row =>
  (!serviceFilter.value || row.role === serviceFilter.value) && matchesKeyword(serviceSearch.value, row.name, row.id,
    row.role, roleName[row.role], row.revoked ? '已撤销' : '有效')),
  () => [serviceSearch.value, serviceFilter.value, props.current])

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
  removal.value = undefined
  error.value = ''
  issued.value = ''
  teamName.value = ''
  username.value = ''
  serviceName.value = ''
  memberRole.value = 'viewer'
  serviceRole.value = 'viewer'
  members.value = []
  services.value = []
}

function create() {
  if (!canCreate.value) return
  return perform(async () => {
    await api('/projects', 'POST', { name: validatedName(teamName.value, '项目名称') })
    teamName.value = ''
    emit('changed')
    close()
  })
}

function validatedName(input: string, field: string) {
  const name = input.trim()
  if (!name) throw new Error(`请填写${field}`)
  if (new TextEncoder().encode(name).length > 240 || /\p{Cc}/u.test(name)) {
    throw new Error(`${field}最多 240 字节，且不能包含控制字符`)
  }
  return name
}

function saveMember(account: string, role: Access) {
  if (!canManage.value) return
  return perform(async () => {
    const member = account.trim()
    if (!member) throw new Error('请填写要添加的已有账号')
    await api(endpoint('members'), 'PUT', { username: member, role })
    username.value = ''
    memberRole.value = 'viewer'
    await refresh()
  })
}

function createService() {
  if (!canManage.value) return
  const current = project.value?.id
  return perform(async () => {
    const name = validatedName(serviceName.value, '凭据名称')
    const result = await api<{ token: string }>(endpoint('services'), 'POST', { name, role: serviceRole.value })
    if (current !== project.value?.id || !canManage.value || !show.value) return
    issued.value = result.token
    serviceName.value = ''
    serviceRole.value = 'viewer'
    await refresh()
  })
}

function confirmRemoval(target?: Removal) {
  if (busy.value || !canManage.value) return
  removal.value = target
  error.value = ''
}

function remove() {
  const target = removal.value
  const current = project.value?.id
  if (!canManage.value || !target || !current) return
  return perform(async () => {
    if ('member' in target) {
      await api(endpoint('members'), 'PUT', { username: target.member.username, role: null })
    } else {
      await api(endpoint(`services/${target.service.id}`), 'DELETE')
    }
    if (current !== project.value?.id || !canManage.value || !show.value) return
    if ('member' in target) {
      members.value = members.value.filter(row => row.username !== target.member.username)
    } else {
      services.value = services.value.map(row => row.id === target.service.id ? { ...row, revoked: 1 } : row)
      issued.value = ''
    }
    removal.value = undefined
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
  removal.value = undefined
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
  <BusinessDrawer :open="show" title="项目管理" :busy="busy || Boolean(removal)"
    :dirty="Boolean(teamName || username || serviceName || memberRole !== 'viewer' || serviceRole !== 'viewer')" @close="close">
    <template #summary>
      <p v-if="canManage">{{ project?.name }} · {{ roleName.owner }}</p>
      <a-form v-if="canCreate" layout="inline" class="project-form" @finish="create">
        <a-form-item label="项目名称" html-for="workspace-project-name" required>
          <a-input id="workspace-project-name" v-model:value="teamName" :maxlength="240" />
        </a-form-item>
        <a-button html-type="submit" :disabled="busy">创建项目</a-button>
      </a-form>
    </template>
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <a-tabs v-if="canManage">
      <a-tab-pane key="members" tab="项目成员">
      <a-form layout="inline" class="project-form" @finish="saveMember(username, memberRole)">
        <a-form-item label="已有账号" html-for="workspace-member-name" required>
          <a-input id="workspace-member-name" v-model:value="username" :maxlength="40" />
        </a-form-item>
        <a-form-item><a-select v-model:value="memberRole" aria-label="成员权限" :options="roles" class="role" /></a-form-item>
        <a-button html-type="submit" :disabled="busy">保存成员</a-button>
      </a-form>
      <div class="tools">
        <a-input-search v-model:value="memberSearch" placeholder="搜索账号或角色" aria-label="搜索项目成员" allow-clear />
        <a-select v-model:value="memberFilter" :options="memberRoles" placeholder="全部角色" aria-label="筛选成员角色" allow-clear />
        <a-button :loading="busy" @click="perform(refresh)">刷新</a-button>
      </div>
      <business-table :data="memberPage.visibleRows.value" :row-config="{ keyField: 'username' }" stripe empty-text="暂无匹配的项目成员" :first-row="((memberPage.page.value) - 1) * (memberPage.pageSize.value)">
        <vxe-column field="username" title="账号" min-width="145" class-name="wrap-table-cell" />
        <vxe-column title="角色" min-width="100">
          <template #default="{ row }">{{ roleName[row.role as Member['role']] }}</template>
        </vxe-column>
        <vxe-column title="操作" width="128">
          <template #default="{ row }">
            <a-button v-if="row.role !== 'owner'" type="link" danger :disabled="busy"
              @click="confirmRemoval({ member: row })">移除成员</a-button>
          </template>
        </vxe-column>
      </business-table>
      <ListPagination :page="memberPage.page.value" :page-size="memberPage.pageSize.value"
        :total="memberPage.total.value" @change="memberPage.setPage" />
      </a-tab-pane>
      <a-tab-pane key="services" tab="服务账号">
      <a-form layout="inline" class="project-form" @finish="createService">
        <a-form-item label="凭据名称" html-for="workspace-service-name" required>
          <a-input id="workspace-service-name" v-model:value="serviceName" :maxlength="240" />
        </a-form-item>
        <a-form-item><a-select v-model:value="serviceRole" aria-label="服务账号权限" :options="roles" class="role" /></a-form-item>
        <a-button html-type="submit" :disabled="busy">签发凭据</a-button>
      </a-form>
      <a-form-item v-if="issued" label="服务凭据只显示一次" html-for="workspace-token">
        <a-input id="workspace-token" :value="issued" readonly />
      </a-form-item>
      <div class="tools">
        <a-input-search v-model:value="serviceSearch" placeholder="搜索名称、角色或状态" aria-label="搜索服务账号" allow-clear />
        <a-select v-model:value="serviceFilter" :options="roles" placeholder="全部角色" aria-label="筛选服务账号角色" allow-clear />
        <a-button :loading="busy" @click="perform(refresh)">刷新</a-button>
      </div>
      <business-table :data="servicePage.visibleRows.value" :row-config="{ keyField: 'id' }" stripe empty-text="暂无匹配的服务账号" :first-row="((servicePage.page.value) - 1) * (servicePage.pageSize.value)">
        <vxe-column field="name" title="名称" min-width="145" class-name="wrap-table-cell" />
        <vxe-column title="角色" min-width="86">
          <template #default="{ row }">{{ roleName[row.role as Service['role']] }}</template>
        </vxe-column>
        <vxe-column title="状态" min-width="90">
          <template #default="{ row }">{{ row.revoked ? '已撤销' : '有效' }}</template>
        </vxe-column>
        <vxe-column title="操作" width="128">
          <template #default="{ row }">
            <a-button v-if="!row.revoked" type="link" danger :disabled="busy"
              @click="confirmRemoval({ service: row })">撤销凭据</a-button>
          </template>
        </vxe-column>
      </business-table>
      <ListPagination :page="servicePage.page.value" :page-size="servicePage.pageSize.value"
        :total="servicePage.total.value" @change="servicePage.setPage" />
      </a-tab-pane>
    </a-tabs>
  </BusinessDrawer>
  <a-modal :open="canManage && Boolean(removal)" centered
    :title="removingMember ? `移除成员「${removalName}」？` : `撤销凭据「${removalName}」？`"
    :ok-text="removingMember ? '移除成员' : '撤销凭据'" cancel-text="取消"
    :ok-button-props="{ danger: true }" :confirm-loading="busy" :cancel-button-props="{ disabled: busy }"
    :mask-closable="false" :keyboard="!busy" :closable="!busy" @ok="remove" @cancel="confirmRemoval()">
    <p>{{ removingMember ? '移除后该成员无法继续访问项目。' : '撤销后该凭据立即失效。' }}</p>
    <a-alert v-if="error" type="error" show-icon :message="error" />
  </a-modal>
</template>

<style scoped>
.project-workspace { display: flex; align-items: center; gap: 4px; }
.project-select-label { position: absolute; clip-path: inset(50%); white-space: nowrap; }
.project-select { min-width: 112px; max-width: 195px; }
.project-form { margin: 8px 0; row-gap: 8px; }
.role { width: 75px; }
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
