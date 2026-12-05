/** 内置角色在账号列表和权限设置中的显示名称。 */
export const platformRoleLabels = {
  admin: '管理员', user: '用户',
}

/** 映射管理 API 返回的角色值，无法识别时显示可读状态。 */
export function platformRoleLabel(role: string) {
  return Object.hasOwn(platformRoleLabels, role)
    ? platformRoleLabels[role as keyof typeof platformRoleLabels] : '未识别的角色'
}
