<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue'
import { consolePaths, type ConsolePanel } from '../useConsoleNavigation'

const props = defineProps<{ panel?: ConsolePanel; visiblePanels: ConsolePanel[] }>()
const emit = defineEmits<{ select: [panel: ConsolePanel] }>()

const groups: readonly { title: string; items: readonly (readonly [ConsolePanel, string])[] }[] = [
  { title: '运行状态', items: [
    ['overview', '运行概览'], ['diagnostics', '代理诊断'], ['traffic', '历史流量'],
  ] },
  { title: '客户端', items: [
    ['devices', '设备管理'], ['visitors', '访问者'],
  ] },
  { title: '系统', items: [
    ['audit', '审计记录'], ['configurationHistory', '配置履历'],
    ['jobs', '任务调度'], ['accounts', '账号与权限'],
  ] },
  { title: '通知', items: [['notifications', '告警与通知']] },
  { title: '资源', items: [
    ['mappings', '穿透映射'], ['public', '公网域名与路由'], ['rotation', '证书轮换'], ['ports', '端口资源'],
    ['protocols', '协议目录'],
  ] },
  { title: '安全', items: [
    ['security', '安全组'], ['securityManagement', '安全管理'],
  ] },
]

const visibleGroups = computed(() => groups.map(group => ({
  title: group.title,
  items: group.items.filter(([panel]) => props.visiblePanels.includes(panel)),
})).filter(group => group.items.length))

const navigationId = useId()
const activeGroup = computed(() => visibleGroups.value.find(group =>
  group.items.some(([panel]) => panel === props.panel))?.title)
const openGroup = ref<string>()

watch([() => props.panel, activeGroup], () => {
  openGroup.value = activeGroup.value
}, { immediate: true })

function toggleGroup(title: string) {
  openGroup.value = openGroup.value === title ? undefined : title
}

function follow(event: MouseEvent, panel: ConsolePanel) {
  if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
  event.preventDefault()
  emit('select', panel)
}
</script>

<template>
  <nav class="console-nav" aria-label="控制台导航">
    <section v-for="(group, index) in visibleGroups" :key="group.title" :aria-label="group.title">
      <h2>
        <button type="button" class="group-toggle" :class="{ 'contains-current': activeGroup === group.title }"
          :aria-expanded="openGroup === group.title" :aria-controls="`${navigationId}-${index}`" @click="toggleGroup(group.title)">
          {{ group.title }}
          <span class="group-chevron" aria-hidden="true"></span>
        </button>
      </h2>
      <ul v-show="openGroup === group.title" :id="`${navigationId}-${index}`">
        <li v-for="[key, label] in group.items" :key="key">
          <a :href="consolePaths[key]" :aria-current="panel === key ? 'page' : undefined" @click="follow($event, key)">{{ label }}</a>
        </li>
      </ul>
    </section>
  </nav>
</template>

<style scoped>
.console-nav { display: grid; align-content: start; gap: 4px; padding: 12px 10px; }
.console-nav h2 { margin: 0; font-size: inherit; }
.group-toggle {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
  min-block-size: 38px;
  padding-inline: 12px;
  border: 0;
  border-radius: 7px;
  background: transparent;
  color: var(--console-muted);
  font: inherit;
  font-weight: 600;
  cursor: pointer;
}
.group-toggle:hover { background: var(--console-surface-muted); }
.group-toggle.contains-current { color: var(--console-link); }
.group-chevron {
  inline-size: 7px;
  block-size: 7px;
  border-right: 1.5px solid currentColor;
  border-bottom: 1.5px solid currentColor;
  transform: rotate(-45deg);
}
.group-toggle[aria-expanded='true'] .group-chevron { transform: translateY(-2px) rotate(45deg); }
.console-nav ul { display: grid; gap: 2px; margin: 2px 0 4px; padding: 0 0 0 10px; list-style: none; }
.console-nav a {
  display: flex;
  align-items: center;
  min-block-size: 35px;
  padding: 6px 12px;
  border-radius: 7px;
  color: var(--console-text);
  text-decoration: none;
}
.console-nav a:hover { background: var(--console-surface-muted); }
.console-nav a[aria-current='page'] {
  background: var(--console-selected);
  box-shadow: inset 3px 0 var(--console-link);
  font-weight: 650;
}
.console-nav :is(a, button):focus-visible { outline: 2px solid var(--console-link); outline-offset: -2px; }
@media (max-width: 900px) {
  .console-nav :is(a, button) { min-block-size: 44px; }
}
</style>
