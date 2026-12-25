export const tunnelRepositoryUrl = 'https://github.com/xigexb2/Tunnel'

const latestReleaseUrl = 'https://api.github.com/repos/xigexb2/Tunnel/releases/latest'

export type LatestRelease = {
  tagName: string
  name: string
  url: string
}

type GitHubReleaseResponse = {
  tag_name?: unknown
  name?: unknown
  html_url?: unknown
}

function versionParts(version: string): number[] | undefined {
  const match = version.trim().replace(/^v/i, '').match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?/)
  if (!match) return undefined
  return match.slice(1).map(part => Number(part || 0))
}

/** 比较控制台版本与发布版本，返回正数表示发布版本更新。 */
export function compareVersions(current: string, latest: string): number {
  const currentParts = versionParts(current)
  const latestParts = versionParts(latest)
  if (!currentParts || !latestParts) return 0
  const length = Math.max(currentParts.length, latestParts.length)
  for (let index = 0; index < length; index += 1) {
    const difference = (latestParts[index] ?? 0) - (currentParts[index] ?? 0)
    if (difference !== 0) return difference
  }
  return 0
}

/** 查询 GitHub 最新稳定发布版本。 */
export async function fetchLatestRelease(signal?: AbortSignal): Promise<LatestRelease> {
  const timeout = AbortSignal.timeout(10_000)
  const active = AbortSignal.any(signal ? [signal, timeout] : [timeout])
  try {
    const response = await fetch(latestReleaseUrl, {
      headers: { Accept: 'application/vnd.github+json' },
      signal: active,
    })
    if (!response.ok) throw new Error(`GitHub 返回状态码 ${response.status}`)
    const payload = await response.json() as GitHubReleaseResponse
    if (typeof payload.tag_name !== 'string' || typeof payload.html_url !== 'string') {
      throw new Error('GitHub 返回的版本信息格式不正确')
    }
    const releaseUrl = new URL(payload.html_url)
    if (releaseUrl.origin !== 'https://github.com'
      || !releaseUrl.pathname.startsWith('/xigexb2/Tunnel/releases/')) {
      throw new Error('GitHub 返回的发布链接不受信任')
    }
    return {
      tagName: payload.tag_name,
      name: typeof payload.name === 'string' && payload.name.trim() ? payload.name : payload.tag_name,
      url: releaseUrl.toString(),
    }
  } finally {
    active.throwIfAborted()
  }
}
