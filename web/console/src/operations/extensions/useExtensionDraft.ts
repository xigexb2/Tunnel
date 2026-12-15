/**
 * 管理两种编辑方式的同一份草稿。文件语法错误时保留原文，禁止切换或提交旧对象。
 * 创建时间：2026-12-15T22:46:00+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */
import { computed, ref, shallowRef } from 'vue'
import { parseProfile, serialize, signature, summary, type Format, type ImportFile } from './codec'
import type { ExtensionProfile } from './model'
import { validateProfile } from './validation'

export type Mode = 'form' | 'file'

export function useExtensionDraft() {
  const mode = ref<Mode>('form')
  const format = ref<Format>('yaml')
  const draft = shallowRef<ExtensionProfile>({ plugins: [], virtual_networks: [] })
  const initial = ref(signature(draft.value))
  const contents = ref('')
  const formatted = ref('')
  const error = ref('')
  const notice = ref('')
  const transfer = shallowRef<{ base: ExtensionProfile; incoming?: ImportFile }>()
  const textChanged = computed(() => mode.value === 'file' && contents.value !== formatted.value)
  const changed = computed(() => textChanged.value || signature(draft.value) !== initial.value)

  function clearFeedback() {
    error.value = notice.value = ''
  }

  /** 表单确认、导入和格式转换都在校验通过后才更新可保存的对象。 */
  function update(profile: ExtensionProfile, target = format.value) {
    const text = serialize(profile, target)
    clearFeedback()
    draft.value = profile
    format.value = target
    contents.value = formatted.value = text
  }

  /** 旧配置可能在设备端未通过校验，此时保留全部字段供用户修正。 */
  function reset(profile: ExtensionProfile) {
    try {
      update(validateProfile(profile))
    } catch (reason) {
      mode.value = 'file'
      update(profile, 'json')
      error.value = reason instanceof Error ? reason.message : '请检查已保存的配置。'
    }
    initial.value = signature(draft.value)
  }

  function current(): ExtensionProfile | undefined {
    clearFeedback()
    try {
      return mode.value === 'file' ? parseProfile(contents.value, format.value) : validateProfile(draft.value)
    } catch (reason) {
      error.value = reason instanceof Error ? reason.message : '请检查当前配置。'
    }
  }

  function switchMode(target: Mode) {
    if (target === mode.value) return
    const value = current()
    if (!value) return
    update(value)
    mode.value = target
  }

  function convert(target: Format) {
    const value = current()
    if (value) update(value, target)
  }

  function check() {
    const profile = current()
    if (profile) notice.value = '本地校验通过，' + summary(profile) + '。文件、端口占用和授权需在下发时确认。'
  }

  function preview() {
    const base = current()
    if (base) transfer.value = { base }
  }

  function applyImport(profile: ExtensionProfile, target: Format) {
    update(profile, target)
    transfer.value = undefined
    notice.value = '已导入草稿，' + summary(profile) + '。保存配置后才会下发。'
  }

  return {
    mode, format, draft, initial, contents, changed, error, notice, transfer, clearFeedback,
    update, reset, current, switchMode, convert, check, preview, applyImport,
  }
}
