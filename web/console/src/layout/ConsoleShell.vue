<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { Dropdown, Menu, MenuItem } from 'ant-design-vue'
import BrandLogo from '../brand/BrandLogo.vue'
import { useConsoleAppearance } from '../brand/useConsoleAppearance'
import type { ConsoleAppearance } from '../appearance/types'
import type { ConsolePanel } from '../useConsoleNavigation'
import ConsoleIcon from './ConsoleIcon.vue'
import ConsoleNavigation from './ConsoleNavigation.vue'

const props = defineProps<{
  panel?: ConsolePanel; title?: string; username?: string; visiblePanels: ConsolePanel[]; appearance?: ConsoleAppearance; twoFactorEnabled?: boolean
}>()
const emit = defineEmits<{ select: [panel: ConsolePanel]; password: []; twoFactor: []; logout: [] }>()
const drawer = ref<HTMLDialogElement>()
const navigationTrigger = ref<HTMLButtonElement>()
const navigationOpen = ref(false)
const sidebarCollapsed = ref(false)
const accountOpen = ref(false)
const mobileLayout = window.matchMedia('(max-width: 900px)')
const { isDark, toggleTheme } = useConsoleAppearance()
const themeLabel = computed(() => isDark.value ? '切换到浅色模式' : '切换到深色模式')
const sidebarLabel = computed(() => sidebarCollapsed.value ? '展开侧栏' : '收起侧栏')

function openNavigation() {
  if (!drawer.value || drawer.value.open) return
  accountOpen.value = false
  drawer.value.showModal()
  navigationOpen.value = true
}

function closeNavigation() {
  if (!drawer.value?.open) return
  drawer.value.close()
  if (mobileLayout.matches) navigationTrigger.value?.focus()
  navigationOpen.value = false
}

function switchLayout(event: MediaQueryListEvent) {
  if (!event.matches) closeNavigation()
}

function select(panel: ConsolePanel) {
  closeNavigation()
  if (panel !== props.panel) window.scrollTo({ top: 0 })
  emit('select', panel)
}

function accountAction(key: string | number) {
  accountOpen.value = false
  if (key === 'password') emit('password')
  if (key === 'two-factor') emit('twoFactor')
  if (key === 'logout') emit('logout')
}

watch(() => props.panel, closeNavigation)
onMounted(() => mobileLayout.addEventListener('change', switchLayout))
onUnmounted(() => mobileLayout.removeEventListener('change', switchLayout))
</script>

<template>
  <div class="shell" :class="{ 'sidebar-collapsed': sidebarCollapsed }">
    <aside class="console-sidebar" aria-label="侧栏">
      <div class="sidebar-brand">
        <BrandLogo :appearance="appearance" :mark-only="sidebarCollapsed" />
      </div>
      <ConsoleNavigation id="console-sidebar-nav" :panel="panel" :visible-panels="visiblePanels"
        :collapsed="sidebarCollapsed" @select="select" @expand="sidebarCollapsed = false" />
      <div class="sidebar-actions">
        <button type="button" class="sidebar-action" :aria-label="themeLabel"
          :title="sidebarCollapsed ? themeLabel : undefined" @click="toggleTheme">
          <ConsoleIcon :name="isDark ? 'sun' : 'moon'" />
          <span v-if="!sidebarCollapsed">{{ isDark ? '浅色模式' : '深色模式' }}</span>
        </button>
        <button type="button" class="sidebar-action" :aria-label="sidebarLabel"
          :title="sidebarCollapsed ? sidebarLabel : undefined" @click="sidebarCollapsed = !sidebarCollapsed">
          <ConsoleIcon :name="sidebarCollapsed ? 'expand' : 'collapse'" />
          <span v-if="!sidebarCollapsed">{{ sidebarLabel }}</span>
        </button>
      </div>
    </aside>

    <div class="console-main">
      <header class="topbar">
        <div class="topbar-heading">
          <button v-if="visiblePanels.length" ref="navigationTrigger" type="button" class="shell-icon-button mobile-control"
            aria-label="打开控制台导航" aria-controls="console-drawer" aria-haspopup="dialog"
            :aria-expanded="navigationOpen" @click="openNavigation">
            <ConsoleIcon name="menu" />
          </button>
          <h1>{{ title ?? '管理控制台' }}</h1>
        </div>
        <div class="topbar-actions">
          <button type="button" class="shell-icon-button mobile-control" :aria-label="themeLabel" @click="toggleTheme">
            <ConsoleIcon :name="isDark ? 'sun' : 'moon'" />
          </button>
          <Dropdown v-model:open="accountOpen" placement="bottomRight" :trigger="['click']" autofocus>
            <button type="button" class="account-trigger" :aria-label="username ? '账号操作：' + username : '账号操作'"
              aria-haspopup="menu" :aria-expanded="accountOpen" @keydown.down.prevent="accountOpen = true">
              <span class="account-avatar" aria-hidden="true">
                {{ username?.slice(0, 1).toUpperCase() }}
                <ConsoleIcon v-if="!username" name="account" />
              </span>
              <span class="account-name">{{ username }}</span>
              <ConsoleIcon name="chevron" class="account-chevron" />
            </button>
            <template #overlay>
              <Menu @click="event => accountAction(event.key)">
                <MenuItem key="password">
                  <template #icon><ConsoleIcon name="lock" /></template>
                  修改密码
                </MenuItem>
                <MenuItem key="two-factor">
                  <template #icon><ConsoleIcon name="lock" /></template>
                  双因素认证 · {{ twoFactorEnabled ? '已启用' : '未启用' }}
                </MenuItem>
                <MenuItem key="logout" danger>
                  <template #icon><ConsoleIcon name="logout" /></template>
                  退出
                </MenuItem>
              </Menu>
            </template>
          </Dropdown>
        </div>
      </header>
      <main><slot /></main>
    </div>

    <dialog id="console-drawer" ref="drawer" class="console-drawer" aria-label="控制台导航"
      @cancel.prevent="closeNavigation" @dblclick.self="closeNavigation">
      <div class="drawer-layout">
        <div class="drawer-heading">
          <BrandLogo :appearance="appearance" />
          <button type="button" class="shell-icon-button" aria-label="关闭控制台导航" autofocus @click="closeNavigation">
            <ConsoleIcon name="close" />
          </button>
        </div>
        <ConsoleNavigation :panel="panel" :visible-panels="visiblePanels" @select="select" />
      </div>
    </dialog>
  </div>
</template>

<style scoped>
.shell {
  --shell-header-height: 64px;
  display: grid;
  grid-template-columns: 236px minmax(0, 1fr);
  min-height: 100dvh;
}
.shell.sidebar-collapsed { grid-template-columns: 66px minmax(0, 1fr); }
.console-main { min-width: 0; }
.console-sidebar {
  position: sticky;
  inset-block-start: 0;
  display: flex;
  flex-direction: column;
  height: 100dvh;
  border-inline-end: 1px solid var(--console-border);
  background: var(--console-sidebar-bg, var(--console-surface));
}
.console-sidebar > nav, .drawer-layout > nav {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
}
.sidebar-brand {
  display: flex;
  flex: 0 0 auto;
  align-items: center;
  min-height: var(--shell-header-height);
  padding-inline: 20px;
  border-bottom: 1px solid var(--console-border);
}
.sidebar-collapsed .sidebar-brand {
  --console-mark-width: 34px;
  justify-content: center;
  padding-inline: 0;
}
.sidebar-actions {
  display: grid;
  flex: 0 0 auto;
  gap: 4px;
  padding: 10px 12px;
  border-top: 1px solid var(--console-border);
}
.sidebar-collapsed .sidebar-actions { padding-inline: 9px; }
.sidebar-action {
  display: flex;
  align-items: center;
  gap: 11px;
  min-block-size: 40px;
  padding: 7px 11px;
  border: 0;
  border-radius: 9px;
  background: transparent;
  color: var(--console-muted);
  font: inherit;
  text-align: start;
  cursor: pointer;
}
.sidebar-action .console-icon { font-size: 18px; }
.sidebar-collapsed .sidebar-action { justify-content: center; min-block-size: 44px; padding: 0; }
.topbar {
  position: sticky;
  inset-block-start: 0;
  z-index: 12;
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  gap: 16px;
  min-height: var(--shell-header-height);
  padding: 6px clamp(16px, 2.2vw, 32px);
  border-bottom: 1px solid var(--console-border);
  background: var(--console-header-bg, var(--console-surface));
}
.topbar-heading, .topbar-actions { display: flex; align-items: center; gap: 8px; min-width: 0; }
.topbar-heading h1 {
  min-width: 0;
  margin: 0;
  overflow: hidden;
  font-size: 20px;
  font-weight: 720;
  line-height: 1.3;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.shell-icon-button, .account-trigger {
  display: inline-flex;
  flex: none;
  align-items: center;
  justify-content: center;
  min-width: 44px;
  min-height: 44px;
  padding: 0;
  border: 0;
  border-radius: 9px;
  background: transparent;
  color: var(--console-text);
  cursor: pointer;
}
.shell-icon-button { font-size: 19px; }
.mobile-control { display: none; }
:is(.shell-icon-button, .account-trigger, .sidebar-action):hover {
  background: var(--console-surface-muted);
  color: var(--console-text);
}
:is(.shell-icon-button, .account-trigger, .sidebar-action):focus-visible {
  outline: 2px solid var(--console-accent, var(--console-link));
  outline-offset: -2px;
}
.account-trigger { gap: 8px; padding-inline: 7px; }
.account-avatar {
  display: grid;
  flex: 0 0 30px;
  height: 30px;
  place-items: center;
  border-radius: 50%;
  background: var(--console-accent-muted, var(--console-selected));
  color: var(--console-accent-text, var(--console-link));
  font-size: 13px;
  font-weight: 650;
}
.account-name { max-width: 15ch; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.account-chevron { transform: rotate(90deg); font-size: 13px; color: var(--console-muted); }
.console-drawer {
  inset: 0 auto 0 0;
  width: min(300px, calc(100% - 44px));
  max-width: none;
  height: 100dvh;
  max-height: none;
  margin: 0;
  padding: 0;
  overflow: hidden;
  border: 0;
  border-inline-end: 1px solid var(--console-border);
  background: var(--console-sidebar-bg, var(--console-surface));
  color: var(--console-text);
}
.console-drawer::backdrop { background: var(--console-mask); }
.drawer-layout { display: flex; flex-direction: column; height: 100%; }
.drawer-heading {
  display: flex;
  flex: 0 0 auto;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: max(6px, env(safe-area-inset-top)) 12px 6px max(16px, env(safe-area-inset-left));
  border-bottom: 1px solid var(--console-border);
}
.drawer-layout > nav { padding-bottom: max(12px, env(safe-area-inset-bottom)); }
.drawer-heading > button { flex-shrink: 0; }
:global(html:has(.console-drawer[open])) { overflow: hidden; }

@media (max-width: 900px) {
  .shell, .shell.sidebar-collapsed { grid-template-columns: minmax(0, 1fr); }
  .console-sidebar { display: none; }
  .topbar {
    gap: 6px 12px;
    min-height: 56px;
    padding: max(4px, env(safe-area-inset-top)) max(12px, env(safe-area-inset-right)) 4px max(12px, env(safe-area-inset-left));
  }
  .mobile-control { display: inline-flex; }
  .topbar-heading h1 { font-size: 17px; }
}
@media (max-width: 640px) {
  .topbar { gap: 2px 6px; }
  .topbar-heading, .topbar-actions { gap: 2px; }
  .account-trigger { padding-inline: 6px; }
  .account-name, .account-chevron { display: none; }
}
</style>
