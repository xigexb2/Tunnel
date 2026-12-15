<!--
  插件目标与请求头的逐行编辑。确认条目时才构造映射，防止相同键覆盖已有值。
  创建时间：2026-12-15T22:42:15+08:00
  版本：0.0.3
  作者：xigexb
-->
<script setup lang="ts">
import { computed, nextTick, ref, useId } from 'vue'

const props = defineProps<{
  kind: 'targets' | 'headers'
  source?: Record<string, string>
  disabled: boolean
  readonly: boolean
}>()
const target = props.kind === 'targets'
const label = target ? '允许的目标' : '改写请求头'
const limit = target ? 64 : 32
const id = useId()
let sequence = 0
const rows = ref(Object.entries(props.source ?? {}).map(([key, value]) => ({ id: ++sequence, key, value })))
if (target && !rows.value.length && !props.readonly) rows.value.push({ id: ++sequence, key: '', value: '' })
const original = JSON.stringify(rows.value)
const dirty = computed(() => original !== JSON.stringify(rows.value))

/** 新行使用稳定标识，让键盘焦点跟随新增字段。 */
function add() {
  if (props.disabled || props.readonly || rows.value.length >= limit) return
  const row = { id: ++sequence, key: '', value: '' }
  rows.value.push(row)
  void nextTick(() => document.getElementById(id + '-' + row.id)?.focus())
}

/** 保留请求头的原始值，重复项在转成对象前按行号定位。 */
function read(): Record<string, string> {
  const keys = new Set<string>()
  const pairs = rows.value.map(({ key, value }, index) => {
    const name = key.trim()
    const place = label + '第 ' + (index + 1) + ' 行'
    if (!name || (target && !value.trim())) throw new Error(place + '未填写完整。')
    if (keys.has(name.toLowerCase())) throw new Error(place + '与前面的名称重复。')
    keys.add(name.toLowerCase())
    return [name, target ? value.trim() : value]
  })
  return Object.fromEntries(pairs)
}

defineExpose({ dirty, read })
</script>

<template>
  <section class="pairs" :aria-label="label">
    <header>
      <strong>{{ label }} <span>{{ rows.length }} / {{ limit }}</span></strong>
      <a-button v-if="!readonly" size="small" :disabled="disabled || rows.length >= limit" @click="add">
        {{ target ? '添加目标' : '添加请求头' }}
      </a-button>
    </header>
    <p>{{ target ? '左侧填请求中的主机和端口，右侧填实际连接的私网或回环地址。' : '按名称添加或覆盖请求头。Host 使用上方的专用字段。' }}</p>
    <div v-for="(row, index) in rows" :key="row.id" class="pair">
      <a-input :id="id + '-' + row.id" v-model:value="row.key" :disabled="disabled || readonly"
        :aria-label="(target ? '请求主机和端口 ' : '请求头名称 ') + (index + 1)"
        :placeholder="target ? 'app.test:80' : 'X-Site'" />
      <a-input v-model:value="row.value" :disabled="disabled || readonly"
        :aria-label="(target ? '实际目标地址 ' : '请求头值 ') + (index + 1)"
        :placeholder="target ? '127.0.0.1:8000' : 'branch-a'" />
      <a-button v-if="!readonly" type="text" danger :disabled="disabled" :aria-label="'移除' + label + '第 ' + (index + 1) + ' 行'"
        @click="rows.splice(index, 1)">移除</a-button>
    </div>
    <p v-if="!rows.length">{{ target ? '至少添加一个允许访问的目标。' : '未设置自定义请求头。' }}</p>
  </section>
</template>

<style scoped>
.pairs { margin-block-end: 16px; }
header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; }
header span, p { font-size: 13px; font-weight: 400; color: var(--console-muted); }
p { margin: 6px 0 0; }
.pair { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) auto; gap: 8px; margin-block-start: 10px; }
@media (max-width: 540px) {
  .pair { grid-template-columns: minmax(0, 1fr) auto; padding-block-start: 10px; border-top: 1px solid var(--console-border); }
  .pair input { grid-column: 1; }
  .pair button { grid-column: 2; grid-row: 1 / 3; align-self: center; }
}
</style>
