const encoder = new TextEncoder()

export function validBasicUsername(username: string) {
  return encoder.encode(username).length <= 128 && !/[:\p{Cc}]/u.test(username)
}

export function validRoutePath(path: string) {
  return path.length <= 128 && path.startsWith('/') && !path.includes('//')
    && path.split('/').every(part => /^[a-z0-9._~!$&'()*+,;=:@-]*$/i.test(part) && part !== '.' && part !== '..')
}
