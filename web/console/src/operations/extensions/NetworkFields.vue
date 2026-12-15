<!--
  编辑一条 TUN 虚拟网络，按角色区分本地监听和 STCP 路径。
  创建时间：2026-12-15T22:44:20+08:00
  版本：0.0.3
  作者：xigexb
-->
<script setup lang="ts">
import { computed, reactive, useId } from 'vue'
import { listenersOverlap } from './extension-address'
import type { VirtualNetwork } from './model'

const props = defineProps<{ source?: VirtualNetwork; listeners: string[]; disabled: boolean }>()
const id = useId()
const roles = [
  { label: '提供端 · provider', value: 'provider' },
  { label: '访问端 · visitor', value: 'visitor' },
]
const form = reactive<VirtualNetwork>(props.source ? { ...props.source } : {
  role: 'provider', local_ip: '', destination_ip: '', key_file: '', listen: suggest(),
})
const provider = computed(() => form.role === 'provider')
const initial = JSON.stringify(form)
const dirty = computed(() => initial !== JSON.stringify(form))

/** 为新网络选择当前草稿中空闲的回环监听地址。 */
function suggest() {
  let port = 17080
  while (props.listeners.some(item => listenersOverlap(item, '0.0.0.0:' + port))) port++
  return '0.0.0.0:' + port
}

/** 访问端只提交映射路径，提供端只提交监听地址。 */
function read(): VirtualNetwork {
  return {
    role: form.role,
    local_ip: form.local_ip.trim(),
    destination_ip: form.destination_ip.trim(),
    key_file: form.key_file.trim(),
    ...(provider.value ? { listen: form.listen?.trim() ?? '' } : { path: form.path?.trim() ?? '' }),
  }
}

defineExpose({ dirty, read })
</script>

<template>
  <a-form-item label="网络角色" :html-for="id + '-role'" required
    extra="两端须具备 TUN 设备与路由管理权限，支持 Linux 和 macOS。">
    <a-select :id="id + '-role'" v-model:value="form.role" :options="roles" :disabled="disabled" />
  </a-form-item>
  <div class="network-addresses">
    <a-form-item label="本机虚拟 IP" :html-for="id + '-local'" required extra="填写私有地址，不带掩码。">
      <a-input :id="id + '-local'" v-model:value="form.local_ip" :disabled="disabled"
        :placeholder="provider ? '10.27.0.1' : '10.27.0.2'" />
    </a-form-item>
    <a-form-item label="对端虚拟 IP" :html-for="id + '-remote'" required extra="在另一台客户端将两个地址对调。">
      <a-input :id="id + '-remote'" v-model:value="form.destination_ip" :disabled="disabled"
        :placeholder="provider ? '10.27.0.2' : '10.27.0.1'" />
    </a-form-item>
  </div>
  <a-form-item v-if="provider" label="本机监听地址" :html-for="id + '-listen'" required
    extra="填写当前主机地址或 0.0.0.0 / ::，端口不能为零，与 STCP 映射的目标一致。容器使用 host 网络时可绑定宿主机。">
    <a-input :id="id + '-listen'" v-model:value="form.listen" :disabled="disabled" placeholder="0.0.0.0:17080" />
  </a-form-item>
  <a-form-item v-else label="STCP 映射路径" :html-for="id + '-path'" required
    extra="使用这台客户端已获访问授权的私有中继路径。">
    <a-input :id="id + '-path'" v-model:value="form.path" :disabled="disabled" placeholder="/site-link" />
  </a-form-item>
  <a-form-item label="共享密钥文件" :html-for="id + '-key'" required
    extra="相对于 plugin-assets/secrets 目录。两端使用同一份含 64 个十六进制字符的密钥文件。">
    <a-input :id="id + '-key'" v-model:value="form.key_file" :disabled="disabled" placeholder="site.key" />
  </a-form-item>
</template>

<style scoped>
.network-addresses { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); column-gap: 16px; }
@media (max-width: 540px) { .network-addresses { grid-template-columns: minmax(0, 1fr); } }
</style>
