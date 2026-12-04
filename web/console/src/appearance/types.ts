export type ConsoleAppearance = {
  site_name: string
  version: string
  revision: string
  logo: string | null
  logo_dark: string | null
  favicon: string | null
}

export type AppearanceAsset = 'logo' | 'logo_dark' | 'favicon'
export type AppearanceImage = { format: 'svg' | 'png' | 'ico'; data: string }
export type AppearanceAssetChanges = Partial<Record<AppearanceAsset, AppearanceImage | null>>

export const appearancePath = '/appearance'
export const defaultSiteName = 'Xigexb Tunnel'
export const maximumSiteNameLength = 48
export const maximumAppearanceImageKiB = 250
export const maximumAppearanceImageBytes = maximumAppearanceImageKiB * 1024

const mediaTypes = {
  svg: 'image/svg+xml',
  png: 'image/png',
  ico: 'image/x-icon',
} as const

export function appearanceImageUrl(image: AppearanceImage) {
  return `data:${mediaTypes[image.format]};base64,${image.data}`
}
