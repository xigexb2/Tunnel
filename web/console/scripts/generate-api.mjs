import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const sourceSchemas = [
  'Account', 'AccountRole', 'ConnectionQuotaPolicy', 'ConsoleSnapshot', 'CredentialChallenge', 'CredentialEnvelope',
  'Client', 'ClientAccessInput', 'ClientKey', 'ClientPage',
  'CompatFrpMaterials', 'CompatFrpSettings', 'CompatFrpSettingsInput',
  'CompatNeutrinoMaterials', 'CompatNeutrinoSettings', 'CompatNeutrinoSettingsInput',
  'CompatNeutrinoTruststoreInput', 'CompatTlsCertificateInput', 'DdnsAddressFamily', 'DdnsMode',
  'DdnsObservation', 'DdnsTask', 'DdnsTaskInput', 'Error', 'Mapping', 'MqttProfileSummary',
  'MappingConfigVersion', 'MappingInput', 'MappingRelay', 'RelayProtocol',
  'RouteMetrics', 'Status', 'VisitorMappingInput', 'WafPolicy', 'WebTerminalSessionInput',
  'WebTerminalTicket', 'WebTerminalTicketInput', 'WebTerminalTicketResponse',
]
const generatedDirectory = new URL('../src/generated/', import.meta.url)
const outputPath = fileURLToPath(new URL('openapi.ts', generatedDirectory))
const refPrefix = '#/components/schemas/'
const primitiveTypes = new Map([
  ['null', 'null'], ['string', 'string'], ['number', 'number'],
  ['integer', 'number'], ['boolean', 'boolean'],
])
const identifier = /^[a-zA-Z_$][\w$]*$/

function schemaObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function generate(definitions) {
  const pending = new Set(sourceSchemas)
  const declarations = new Map()

  function renderReference(reference) {
    if (typeof reference !== 'string' || !reference.startsWith(refPrefix)) {
      throw new Error('生成器只支持 components.schemas 内部引用')
    }
    const name = reference.slice(refPrefix.length)
    if (!identifier.test(name) || !Object.hasOwn(definitions, name)) {
      throw new Error(`引用的类型不存在或名称无效 ${reference}`)
    }
    pending.add(name)
    return name
  }

  function renderProperties(schema, indent) {
    const properties = schema.properties ?? {}
    const required = new Set(schema.required ?? [])
    const depth = indent + '  '
    if (!schemaObject(properties)) throw new Error('对象 properties 格式无效')
    const fields = Object.keys(properties).sort().map(name => {
      const key = identifier.test(name) ? name : JSON.stringify(name)
      return `${depth}${key}${required.has(name) ? '' : '?'}: ${render(properties[name], depth)}`
    })
    // 每行保留两个字段，避免生成的单个类型文件超过项目的行数约束。
    const fieldLines = []
    for (let index = 0; index < fields.length; index += 2) {
      fieldLines.push(fields.slice(index, index + 2).join('; '))
    }
    const extra = schema.additionalProperties
    if (extra !== undefined && extra !== false) {
      const value = render(extra, indent)
      const index = `Record<string, ${value}>`
      if (fieldLines.length === 0) return index
      return `{\n${fieldLines.join('\n')}\n${indent}} & ${index}`
    }
    if (fields.length === 0) {
      return extra === false ? 'Record<string, never>' : 'Record<string, unknown>'
    }
    return `{\n${fieldLines.join('\n')}\n${indent}}`
  }

  function renderArray(schema, indent) {
    if (!schema.prefixItems) return `Array<${render(schema.items ?? true, indent)}>`
    if (!Array.isArray(schema.prefixItems)) throw new Error('元组 prefixItems 格式无效')
    const limit = schema.maxItems ?? Infinity
    const minimum = schema.minItems ?? 0
    const head = schema.prefixItems.slice(0, limit).map((item, index) => {
      const value = render(item, indent)
      return index < minimum ? value : `(${value})?`
    })
    if (schema.items !== false && limit > head.length) {
      head.push(`...Array<${render(schema.items ?? true, indent)}>`)
    }
    return `[${head.join(', ')}]`
  }

  function renderSchema(schema, indent) {
    const parts = []
    if (schema.$ref !== undefined) parts.push(renderReference(schema.$ref))
    for (const [keyword, separator] of [['allOf', ' & '], ['oneOf', ' | '], ['anyOf', ' | ']]) {
      const variants = schema[keyword]
      if (variants === undefined) continue
      if (!Array.isArray(variants) || variants.length === 0) {
        throw new Error(`组合模式 ${keyword} 必须包含类型`)
      }
      const rendered = variants.map(variant => `(${render(variant, indent)})`)
      parts.push(`(${rendered.join(separator)})`)
    }
    if (schema.enum !== undefined) {
      if (!Array.isArray(schema.enum) || schema.enum.length === 0) throw new Error('枚举必须包含值')
      parts.push(`(${schema.enum.map(value => JSON.stringify(value)).join(' | ')})`)
    } else if (Object.hasOwn(schema, 'const')) {
      parts.push(JSON.stringify(schema.const))
    } else if (Array.isArray(schema.type)) {
      const alternatives = schema.type.map(type => renderSchema({ ...schema, type }, indent))
      return `(${alternatives.join(' | ')})`
    } else if (schema.type === 'array' || schema.items !== undefined || schema.prefixItems !== undefined) {
      parts.push(renderArray(schema, indent))
    } else if (schema.type === 'object' || schema.properties !== undefined || schema.additionalProperties !== undefined) {
      parts.push(renderProperties(schema, indent))
    } else if (schema.type !== undefined) {
      const type = primitiveTypes.get(schema.type)
      if (!type) throw new Error(`不支持的 OpenAPI 类型 ${schema.type}`)
      parts.push(type)
    }
    return parts.join(' & ') || 'unknown'
  }

  function render(schema, indent) {
    if (schema === true) return 'unknown'
    if (schema === false) return 'never'
    if (!schemaObject(schema)) throw new Error('模式须为对象或布尔值')
    const value = renderSchema(schema, indent)
    return schema.nullable ? `(${value}) | null` : value
  }

  for (const name of pending) {
    if (!Object.hasOwn(definitions, name)) throw new Error(`缺少核心类型 ${name}`)
    try {
      declarations.set(name, render(definitions[name], ''))
    } catch (error) {
      throw new Error(`无法生成 ${name}：${error.message}`)
    }
  }
  const types = [...declarations.keys()].sort().map(name => `export type ${name} = ${declarations.get(name)}`)
  return ['// 由服务端 OpenAPI 定义生成，请运行 pnpm generate:api 更新。', ...types].join('\n\n') + '\n'
}

function run(args) {
  const inputs = args.filter(arg => arg !== '--check')
  if (inputs.length > 1) throw new Error('用法 node scripts/generate-api.mjs [--check] [OpenAPI JSON 路径]')
  const input = readFileSync(inputs[0] ?? 0, 'utf8').replace(/^\uFEFF/, '')
  const document = JSON.parse(input)
  if (typeof document.openapi !== 'string' || !document.openapi.startsWith('3.')
    || !schemaObject(document.components?.schemas)) {
    throw new Error('需要包含 components.schemas 的 OpenAPI 3 文档')
  }
  const generated = generate(document.components.schemas)
  if (args.includes('--check')) {
    if (readFileSync(outputPath, 'utf8') !== generated) {
      throw new Error('现有 TypeScript 类型已过期，请重新运行 pnpm generate:api')
    }
    return
  }
  mkdirSync(generatedDirectory, { recursive: true })
  writeFileSync(outputPath, generated, 'utf8')
}

try {
  run(process.argv.slice(2))
} catch (error) {
  console.error(`OpenAPI 类型生成失败：${error.message}`)
  process.exitCode = 1
}
