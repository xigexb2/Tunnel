const aliases: Readonly<Record<string, string>> = {
  国内: 'GEOIP,CN',
  中国: 'GEOIP,CN',
  中国大陆: 'GEOIP,CN',
  国外: 'GEOIP,!CN',
  中国大陆以外: 'GEOIP,!CN',
  美国: 'GEOIP,US',
  日本: 'GEOIP,JP',
  韩国: 'GEOIP,KR',
  局域网: 'GEOIP,LAN',
}

export const sourceHint = '支持多个来源，每行或逗号分隔。可填写 IP、网段（如 10.90.0.0/16）、国内、国外及 GeoX 规则（如 GEOIP,US、IP-ASN,13335）。'
const encoder = new TextEncoder()

export function validAddress(value: string) {
  if (value.includes(':')) {
    if (!/^[0-9a-f:.]+$/i.test(value)) return false
    try {
      return Boolean(new URL('http://[' + value + ']').hostname)
    } catch {
      return false
    }
  }
  const octets = value.split('.')
  return octets.length === 4 && octets.every(validOctet)
}

function validOctet(value: string) {
  return /^(?:0|[1-9][0-9]{0,2})$/.test(value) && Number(value) <= 255
}

function cidrAddress(value: string) {
  if (validAddress(value)) return value
  const octets = (value.endsWith('.') ? value.slice(0, -1) : value).split('.')
  if (octets.length >= 4 || !octets.every(validOctet)) return undefined
  return [...octets, ...Array<string>(4 - octets.length).fill('0')].join('.')
}

export function normalizeSource(input: string) {
  const value = input.trim()
  if (!value || encoder.encode(value).byteLength > 64) return undefined
  if (Object.hasOwn(aliases, value)) return aliases[value]
  const [kind, key, option, ...extra] = value.toUpperCase().split(/[,，]/u).map(part => part.trim())
  if (key !== undefined) {
    if (extra.length || (option !== undefined && option !== 'NO-RESOLVE')) return undefined
    if (kind === 'GEOIP') {
      const inverted = key.startsWith('!')
      const region = inverted ? key.slice(1) : key
      const alias = Object.hasOwn(aliases, region) ? aliases[region]?.slice('GEOIP,'.length) : undefined
      const code = alias ?? (region === 'PRIVATE' ? 'LAN' : region)
      if (code.startsWith('!')) return inverted ? undefined : 'GEOIP,' + code
      return /^[A-Z0-9_-]+$/.test(code) ? 'GEOIP,' + (inverted ? '!' : '') + code : undefined
    }
    if (kind === 'IP-ASN') {
      const number = key.startsWith('AS') ? key.slice(2) : key
      if (/^\d+$/.test(number) && Number(number) > 0 && Number(number) <= 4_294_967_295) {
        return 'IP-ASN,' + Number(number)
      }
    }
    return undefined
  }
  const [ip = '', prefix, ...rest] = value.split('/')
  if (rest.length) return undefined
  if (prefix === undefined) return validAddress(ip) ? ip : undefined
  const address = cidrAddress(ip)
  return address && /^\d{1,3}$/.test(prefix) && Number(prefix) <= (address.includes(':') ? 128 : 32)
    ? address + '/' + Number(prefix) : undefined
}

export function parseSourceList(input: string) {
  // GeoX 源表达式中的逗号是参数分隔符，其余逗号仍可用于批量分隔地址。
  const geo = /\b(?:GEOIP|IP-ASN)\s*[,，]\s*[^\s,，]+(?:\s*[,，]\s*no-resolve(?=$|[\s,，]))?/giu
  if (input.includes('\u0001')) throw new Error('规则格式有误。' + sourceHint)
  const chunks = input.split(/[\r\n;；]+/u).flatMap(line =>
    line.replace(geo, source => source.replace(/\s/gu, '').replace(/[,，]/gu, '\u0001')).split(/[\s,，]+/u))
  const sources = new Set<string>()
  for (const chunk of chunks) {
    if (!chunk) continue
    const source = normalizeSource(chunk.replaceAll('\u0001', ','))
    if (!source) throw new Error('规则格式有误。' + sourceHint)
    sources.add(source)
  }
  return [...sources]
}
