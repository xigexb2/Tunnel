import type { RelayProtocol } from '../../api'
import type { PublicRouteConfig, WebProxy } from '../public-api'
import { createHealthDraft, healthDraftKey } from '../health/check'

export function copyProxy(input?: WebProxy | null): WebProxy | undefined {
  if (!input) return undefined
  return {
    ...input,
    hide_headers: input.hide_headers?.slice(),
    clear_request_headers: input.clear_request_headers?.slice(),
    redirect: input.redirect ? { ...input.redirect } : undefined,
  }
}

export function createRouteDraft(host: string, original?: PublicRouteConfig) {
  return {
    label: original?.label ?? '', host: original?.host ?? host,
    provider: original?.provider ?? '', target: original?.target ?? '',
    backends: (original?.backends ?? []).map((backend, index) => ({ ...backend, id: index + 1 })),
    kind: original?.kind ?? 'http', enabled: original?.enabled ?? true,
    wafEnabled: original?.waf_enabled ?? null,
    listenPort: original?.listen_port,
    webTls: original?.web_tls ?? false, webHttp3: original?.web_http3 ?? false,
    ingressEndpoints: original?.ingress_endpoints?.slice() ?? [],
    endpointProtocol: original?.endpoint_protocol,
    webProxy: copyProxy(original?.web_proxy),
    redirectHttps: original?.force_https ?? false,
    path: original?.path ?? '/', username: original?.username ?? '', routeUser: original?.route_user ?? '',
    password: '',
    passthrough: original?.connect_passthrough ?? false,
    forwardSourceAddress: original?.proxy_protocol === 'v2',
    relayProtocol: original?.relay_protocol ?? undefined as RelayProtocol | undefined,
    relayCompression: original?.relay_compression ?? undefined as boolean | undefined,
    requestHeaders: (original?.request_header_rules ?? []).map(rule => ({ ...rule })),
    responseHeaders: (original?.response_header_rules ?? []).map(rule => ({ ...rule })),
    health: createHealthDraft(original?.health_check),
  }
}

export type RouteDraft = ReturnType<typeof createRouteDraft>

function headerDraft(rules: RouteDraft['requestHeaders']) {
  return rules.map(({ name, source, value }) => ({
    name: name.trim().toLowerCase(), source,
    value: source === 'fixed' ? value ?? '' : source === 'request_header' ? value?.trim().toLowerCase() : undefined,
  }))
}

export function draftKey(draft: RouteDraft) {
  const http = draft.kind === 'http'
  const supportsUser = draft.kind !== 'https'
  return JSON.stringify({
    label: draft.label.trim(), host: draft.host, provider: draft.provider, target: draft.target,
    backends: draft.backends.map(({ provider, target }) => [provider, target]), enabled: draft.enabled,
    wafEnabled: draft.kind === 'http' ? draft.wafEnabled : null, kind: draft.kind,
    port: draft.listenPort, webProxy: http ? draft.webProxy : undefined,
    ingressEndpoints: draft.ingressEndpoints.slice().sort(),
    endpointProtocol: draft.ingressEndpoints.length && draft.kind === 'tcpmux' ? draft.endpointProtocol : undefined,
    webTls: http && draft.webTls, webHttp3: http && draft.webTls && draft.webHttp3,
    redirectHttps: http && draft.webTls && draft.redirectHttps,
    path: http ? draft.path.trim() || '/' : '/',
    credentials: supportsUser ? [draft.username.trim(), draft.routeUser.trim(), draft.password] : undefined,
    passthrough: draft.kind === 'tcpmux' && draft.passthrough, forwardSourceAddress: draft.forwardSourceAddress,
    relayProtocol: draft.relayProtocol, relayCompression: draft.relayCompression,
    requestHeaders: http ? headerDraft(draft.requestHeaders) : [], responseHeaders: http ? headerDraft(draft.responseHeaders) : [],
    health: healthDraftKey(draft.health),
  })
}
