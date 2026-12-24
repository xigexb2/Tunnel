import { ref } from 'vue'

/** 管理规则编辑器在表单模式与高级 SecLang 模式之间的会话状态。 */
export function useWafEditorMode() {
  const advancedMode = ref(false)
  const advancedRuleIds = ref(new Set<string>())

  function setAdvancedRule(id: string, enabled: boolean) {
    const next = new Set(advancedRuleIds.value)
    if (enabled) next.add(id)
    else next.delete(id)
    advancedRuleIds.value = next
  }

  return { advancedMode, advancedRuleIds, setAdvancedRule }
}
