import type { DnsCredentialProvider } from './ddns-api'

/** DNS 凭据字段描述，表单会按服务商要求组装为凭据对象。 */
export type DdnsCredentialField = {
  key: string
  label: string
  required?: boolean
  secret?: boolean
  placeholder?: string
  help?: string
}

const field = (
  key: string,
  label: string,
  options: Omit<DdnsCredentialField, 'key' | 'label'> = {},
): DdnsCredentialField => ({ key, label, ...options })

const token = (label = 'API Token', help = '填写服务商生成的访问令牌。') => [
  field('api_token', label, { required: true, secret: true, placeholder: '粘贴访问令牌', help }),
]

const accessKey = (secretLabel = 'Access Key Secret') => [
  field('access_key_id', 'Access Key ID', { required: true, placeholder: '例如 AKIA…' }),
  field('access_key_secret', secretLabel, { required: true, secret: true, placeholder: '粘贴密钥' }),
]

export const ddnsCredentialFields: Record<DnsCredentialProvider, DdnsCredentialField[]> = {
  cloudflare: [
    field('api_token', 'API Token', { required: true, secret: true, placeholder: '粘贴 Cloudflare API Token', help: '授予目标区域的 DNS 编辑权限。自动查找区域时还需要区域读取权限。' }),
    field('zone_id', '区域 ID（可选）', { placeholder: '留空时由服务端自动查找', help: '仅用于动态 DNS。SSL证书签发会按域名自动查找区域。' }),
  ],
  ali_dns: accessKey('Access Key Secret'),
  dnspod: [
    field('id', 'DNSPod Token ID', { required: true, placeholder: '填写 DNSPod 令牌 ID' }),
    field('token', 'DNSPod Token', { required: true, secret: true, placeholder: '粘贴 DNSPod 令牌' }),
  ],
  tencentcloud: [
    field('secret_id', 'SecretId', { required: true, placeholder: '填写腾讯云 SecretId' }),
    field('secret_key', 'SecretKey', { required: true, secret: true, placeholder: '粘贴腾讯云 SecretKey' }),
  ],
  dnsla: [
    field('access_key_id', 'API ID', { required: true, placeholder: '填写 DNS.LA API ID' }),
    field('access_key_secret', 'API Secret', { required: true, secret: true, placeholder: '粘贴 DNS.LA API Secret' }),
  ],
  gname: [
    field('access_key_id', 'App ID', { required: true, placeholder: '填写 Gname App ID' }),
    field('access_key_secret', 'App Key', { required: true, secret: true, placeholder: '粘贴 Gname App Key' }),
  ],
  route53: [
    field('access_key_id', 'Access Key ID', { required: true, placeholder: '填写 AWS Access Key ID' }),
    field('secret_access_key', 'Secret Access Key', { required: true, secret: true, placeholder: '粘贴 AWS Secret Access Key' }),
    field('hosted_zone_id', 'Hosted Zone ID（动态 DNS 必填）', { placeholder: '例如 Z1234567890ABC', help: '在 AWS Route 53 托管区域列表中复制。仅用于SSL证书时可以留空。' }),
    field('region', '区域（Region，可选）', { placeholder: '动态 DNS 默认 us-east-1' }),
  ],
  digitalocean: token('Personal Access Token'),
  linode: token('Personal Access Token'),
  vultr: token('API Key'),
  godaddyv3: [
    field('access_key_id', 'API Key', { required: true, placeholder: '填写 GoDaddy API Key' }),
    field('access_key_secret', 'API Secret', { required: true, secret: true, placeholder: '粘贴 GoDaddy API Secret' }),
  ],
  huaweicloud: [
    ...accessKey('Secret Access Key'),
    field('region', '区域（Region）', { required: true, placeholder: '例如 cn-north-4', help: '填写华为云 DNS 所在区域代码，例如 cn-north-4 或 cn-east-3。' }),
  ],
  baiducloud: accessKey('Secret Access Key'),
  porkbun: [
    field('access_key_id', 'API Key', { required: true, placeholder: '填写 Porkbun API Key' }),
    field('access_key_secret', 'Secret API Key', { required: true, secret: true, placeholder: '粘贴 Porkbun Secret API Key' }),
  ],
  vercel: token('Token'),
  netlify: token('Personal Access Token'),
  gandiv5: token('Personal Access Token'),
  custom_webhook: [
    field('endpoint', 'Webhook 地址', { required: true, placeholder: 'https://dns.example.com/ddns', help: '必须是 HTTPS 地址，服务端会向此地址发送 DDNS 请求。' }),
    field('bearer_token', 'Bearer Token（可选）', { secret: true, placeholder: '粘贴 Webhook 访问令牌' }),
  ],
}

export const ddnsCredentialHelp: Record<DnsCredentialProvider, string> = {
  cloudflare: '使用 Cloudflare API Token，不需要手写 JSON。',
  ali_dns: '在阿里云 RAM 中创建 AccessKey，填写 AccessKey ID 和 AccessKey Secret。',
  dnspod: '在 DNSPod 控制台创建传统令牌，用于动态 DNS。签发SSL证书请选择腾讯云 DNSPod（SecretId）。',
  tencentcloud: '在腾讯云访问管理中创建 API 密钥，用于SSL证书 DNS-01 验证。传统 DNSPod Token 无法用于此项。',
  dnsla: '在 DNS.LA 控制台创建 API 密钥，并授权管理目标域名的 TXT 记录。',
  gname: '在 Gname 的 API 管理中获取 App ID 和 App Key，并授权管理目标域名的 TXT 记录。',
  route53: '使用 AWS IAM 访问密钥。签发SSL证书时需允许查询托管区域和管理 TXT 记录。',
  digitalocean: '在 DigitalOcean API 页面创建 Personal Access Token。',
  linode: '在 Linode Cloud Manager 的 API Tokens 页面创建 Personal Access Token。',
  vultr: '在 Vultr API 页面复制 API Key。',
  godaddyv3: '在 GoDaddy Developer Portal 创建 API Key 和 API Secret。',
  huaweicloud: '在华为云 IAM 中创建访问密钥，并填写 DNS 服务所在区域。',
  baiducloud: '在百度智能云安全认证中获取 Access Key 和 Secret Access Key。',
  porkbun: '在 Porkbun API Access 中获取 API Key 和 Secret API Key。',
  vercel: '在 Vercel Account Settings 的 Tokens 页面创建 Token。',
  netlify: '在 Netlify User settings 的 Applications 页面创建 Personal Access Token。',
  gandiv5: '在 Gandi Personal Access Token 页面创建令牌。',
  custom_webhook: '填写接收 DDNS 请求的 HTTPS 地址，Bearer Token 按你的 Webhook 服务要求填写。',
}
