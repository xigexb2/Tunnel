import { computed, ref, watch } from 'vue'

export const listPageSizes = [10, 20, 50, 100] as const

export function matchesKeyword(keyword: string, ...fields: readonly unknown[]) {
  const query = keyword.trim().toLocaleLowerCase('zh-CN')
  return !query || fields.some(field => typeof field === 'string' && field.toLocaleLowerCase('zh-CN').includes(query))
}

export function useListPage<T>(filteredRows: () => readonly T[], resetOn?: () => unknown) {
  const rows = computed(filteredRows)
  const page = ref(1)
  const pageSize = ref<number>(listPageSizes[0])
  const total = computed(() => rows.value.length)
  const lastPage = computed(() => Math.max(1, Math.ceil(total.value / pageSize.value)))
  const visibleRows = computed(() => {
    const start = (page.value - 1) * pageSize.value
    return rows.value.slice(start, start + pageSize.value)
  })

  function setPage(next: number, size: number = pageSize.value) {
    if (size !== pageSize.value) {
      pageSize.value = size
      page.value = 1
      return
    }
    page.value = Math.min(lastPage.value, Math.max(1, next))
  }

  watch(lastPage, maximum => { page.value = Math.min(page.value, maximum) }, { flush: 'sync' })
  if (resetOn) watch(resetOn, () => { page.value = 1 })

  return { page, pageSize, total, visibleRows, setPage }
}
