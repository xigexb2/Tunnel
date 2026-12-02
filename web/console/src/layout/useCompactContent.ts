import { onMounted, onUnmounted, ref } from 'vue'

export function useCompactContent() {
  const query = window.matchMedia('(max-width: 767px)')
  const compact = ref(query.matches)
  const update = () => { compact.value = query.matches }
  onMounted(() => {
    query.addEventListener('change', update)
    update()
  })
  onUnmounted(() => query.removeEventListener('change', update))
  return compact
}
