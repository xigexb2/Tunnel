import { readFileSync, readdirSync } from 'node:fs'
import { createApp } from 'vue'
import { parse } from 'vue/compiler-sfc'
import { installControls } from '../src/controls.ts'

// 复用真实注册表，包含表单项、分页和单选组等由父组件安装的控件。
const app = createApp({})
installControls(app)
const failures = []
const files = readdirSync('src', { recursive: true }).filter(name => name.endsWith('.vue'))
for (const file of files) {
  const filename = 'src/' + file
  const { descriptor, errors } = parse(readFileSync(filename, 'utf8'), { filename })
  if (errors.length) throw errors[0]
  if (descriptor.template) inspect(descriptor.template.ast, filename)
}
if (failures.length) throw new Error(failures.join('\n'))
console.log(`已检查 ${files.length} 个 Vue 文件的控件注册、提交绑定与保存按钮`)

function inspect(node, file) {
  const tag = node.tag
  if (tag) {
    // 只检查可见文字，保留用于区分同页多个保存动作的无障碍名称。
    const labels = node.props.filter(prop => ['ok-text', 'confirm-text'].includes(prop.name))
      .map(prop => prop.value?.content)
    if (['button', 'a-button', 'AButton'].includes(tag)) {
      labels.push(...node.children.filter(child => child.type === 2).map(child => child.content.trim()))
    }
    if (labels.some(label => label?.startsWith('保存') && label !== '保存')) {
      failures.push(`${file}:${node.loc.start.line} 保存按钮只显示「保存」`)
    }
  }
  if (tag && /^(a-|A[A-Z])/.test(tag)) {
    const name = tag.replace(/(?:^|-)(\w)/g, (_, letter) => letter.toUpperCase())
    const fail = reason => failures.push(`${file}:${node.loc.start.line} <${tag}> ${reason}`)
    if (!app.component(name)) fail('未在管理台注册')
    const has = (directive, arg) => node.props.some(prop => prop.name === directive && prop.arg?.content === arg)
    if (name === 'AForm' && has('on', 'finish') && !has('bind', 'model')) fail('提交事件需要绑定表单模型')
    if (['ASwitch', 'ACheckbox'].includes(name) && (has('model', 'value') || has('model', undefined))) {
      fail('请使用 v-model:checked 绑定布尔值')
    }
  }
  for (const child of node.children ?? []) inspect(child, file)
}
