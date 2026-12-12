<!--
  管理当前 FRP 客户端证书的签发、导入和吊销。
  author: xigexb
  data: 2026-12-12T13:34:11+08:00
  since: 0.0.2
-->
<!--
  管理当前 FRP 实例的证书签发、导入和吊销。
  创建时间：2026-12-12T13:34:11+08:00
  版本：0.0.2
  作者：xigexb
-->
<script setup lang="ts">
import { message } from 'ant-design-vue'
import { onMounted, onScopeDispose, ref, useId } from 'vue'
import { ApiError } from '../../api'
import { credentialApi } from '../../accounts/credential-api'
import { checkedPem, maxPemBytes } from '../../compat-clients/neutrino-fields'

const props = defineProps<{ clientId: string; canManage: boolean }>()
const emit = defineEmits<{ changed: [] }>()
const lifetime = new AbortController()
const id = useId()
const fingerprint = ref<string | null>()
const action = ref<'generate' | 'import' | 'revoke'>()
const certificate = ref<File>()
const key = ref<File>()
const error = ref('')
const dialogError = ref('')
const busy = ref(false)

/** 材料进入凭据加密信封，接口地址固定在当前实例。 */
function request(data: object) {
  return credentialApi<{ fingerprint: string | null }>(
    '/clients/' + encodeURIComponent(props.clientId) + '/frp-certificate', 'POST', data, lifetime.signal,
  )
}

/** 读取当前指纹，供用户核对并作为下次修改的并发条件。 */
async function inspect() {
  busy.value = true
  error.value = ''
  try {
    fingerprint.value = (await request({ action: 'inspect' })).fingerprint
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法读取证书状态'
  } finally {
    busy.value = false
  }
}

/** 离开操作时释放对本地证书与私钥文件的引用。 */
function close() {
  action.value = undefined
  certificate.value = undefined
  key.value = undefined
  dialogError.value = ''
}

/** 文件留在浏览器，待用户确认导入后再读取。 */
function chooseFile(event: Event, kind: 'cert' | 'key') {
  const file = (event.target as HTMLInputElement).files?.[0]
  if (kind === 'cert') certificate.value = file
  else key.value = file
}

/** 只更新用户查看过的证书版本，遇到并发变化时刷新并重新确认。 */
async function submit() {
  const operation = action.value
  if (!operation || !props.canManage || busy.value || fingerprint.value === undefined) return
  busy.value = true
  dialogError.value = ''
  try {
    const payload = { action: operation, expected_fingerprint: fingerprint.value }
    let materials: { certificate_pem: string; private_key_pem: string } | undefined
    if (operation === 'import') {
      const cert = certificate.value
      const privateKey = key.value
      if (!cert || !privateKey) throw new Error('请选择证书和配套私钥')
      if (cert.size > maxPemBytes || privateKey.size > maxPemBytes) throw new Error('单个 PEM 文件不能超过 64 KiB')
      const [certText, privateText] = await Promise.all([cert.text(), privateKey.text()])
      materials = { certificate_pem: checkedPem(certText, 'cert'), private_key_pem: checkedPem(privateText, 'key') }
    }
    const updated = await request({ ...payload, ...materials })
    if (lifetime.signal.aborted) return
    fingerprint.value = updated.fingerprint
    close()
    emit('changed')
    message.success(operation === 'revoke' ? '已吊销实例证书' : '已更新实例证书')
  } catch (reason) {
    if (lifetime.signal.aborted) return
    if (reason instanceof ApiError && reason.status === 409) {
      close()
      await inspect()
      emit('changed')
      error.value = error.value || '证书状态已变化，请核对当前指纹后重新操作'
    } else dialogError.value = reason instanceof Error ? reason.message : '证书操作失败'
  } finally {
    busy.value = false
  }
}

onMounted(inspect)
onScopeDispose(() => { lifetime.abort(); close() })
defineExpose({ inspect })
</script>

<template>
  <section class="certificate" aria-label="FRP 实例证书">
    <h3>FRP 实例证书</h3>
    <a-alert v-if="error" type="warning" show-icon :message="error">
      <template #action><a-button size="small" :loading="busy" @click="inspect">刷新</a-button></template>
    </a-alert>
    <p v-if="fingerprint" class="fingerprint"><span>当前证书指纹</span><code>{{ fingerprint }}</code></p>
    <p v-else-if="fingerprint === null">尚未签发实例证书</p>
    <a-space v-if="canManage" wrap>
      <a-button :disabled="busy || fingerprint === undefined" @click="action = 'generate'">{{ fingerprint ? '轮换证书' : '签发证书' }}</a-button>
      <a-button :disabled="busy || fingerprint === undefined" @click="action = 'import'">导入证书</a-button>
      <a-button v-if="fingerprint" danger :disabled="busy" @click="action = 'revoke'">吊销证书</a-button>
    </a-space>
    <a-modal v-if="action" :open="true" :closable="!busy" :keyboard="!busy" :confirm-loading="busy"
      :title="action === 'import' ? '导入实例证书' : action === 'revoke' ? '吊销实例证书' : (fingerprint ? '轮换实例证书' : '签发实例证书')"
      ok-text="确认" cancel-text="取消" :cancel-button-props="{ disabled: busy }"
      :ok-button-props="{ danger: action === 'revoke', disabled: action === 'import' && (!certificate || !key) }"
      @cancel="close" @ok="submit">
      <a-alert v-if="dialogError" type="error" show-icon :message="dialogError" />
      <template v-if="action === 'import'">
        <div class="field"><label :for="id + '-cert'">客户端证书链（PEM）</label>
          <input :id="id + '-cert'" type="file" accept=".pem,.crt,.cer" :disabled="busy" @change="chooseFile($event, 'cert')" />
        </div>
        <div class="field"><label :for="id + '-key'">客户端私钥（PEM）</label>
          <input :id="id + '-key'" type="file" accept=".key,.pem" :disabled="busy" @change="chooseFile($event, 'key')" />
        </div>
      </template>
      <p v-if="action === 'revoke'">吊销后，此实例的现有证书将失效。</p>
      <p v-else-if="fingerprint">新证书生效后，请重新下载部署包并更新此实例的证书。</p>
      <p v-else-if="action === 'generate'">使用 FRP 签发 CA 为此客户端签发专属证书和私钥。</p>
    </a-modal>
  </section>
</template>

<style scoped>
.certificate { border-block-start: 1px solid var(--console-border); padding-block-start: 14px; }
h3 { font-size: 1rem; margin: 0 0 8px; }
.fingerprint { display: grid; gap: 4px; overflow-wrap: anywhere; }
.field { display: grid; gap: 5px; margin-block: 12px; }
</style>
