export const platformRoleLabels = {
  admin: '管理员', maintainer: '运维人员', operator: '操作员', viewer: '只读',
}

export type DelegatedPlatformRole = Exclude<keyof typeof platformRoleLabels, 'admin'>

export const delegatedRoleOptions = (['maintainer', 'operator', 'viewer'] as const)
  .map(value => ({ value, label: platformRoleLabels[value] }))

export function canConfigurePersonal(role?: string) {
  return role === 'admin' || role === 'maintainer' || role === 'operator'
}

export function canMaintainPlatform(role?: string) {
  return role === 'admin' || role === 'maintainer'
}
