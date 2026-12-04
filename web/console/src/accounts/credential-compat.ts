import { gcm } from '@noble/ciphers/aes.js'
import { p256 } from '@noble/curves/nist.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'

export function encryptCredential(
  serverPublicKey: Uint8Array,
  salt: Uint8Array,
  protocol: Uint8Array,
  nonce: Uint8Array,
  requestPath: Uint8Array,
  payload: Uint8Array,
) {
  const secretKey = p256.utils.randomSecretKey()
  try {
    const publicKey = p256.getPublicKey(secretKey, false)
    const sharedPoint = p256.getSharedSecret(secretKey, serverPublicKey, true)
    // WebCrypto ECDH 输出定长 X 坐标，压缩点的首字节记录 Y 坐标奇偶性。
    const key = hkdf(sha256, sharedPoint.subarray(1), salt, protocol, 32)
    try {
      const ciphertext = gcm(key, nonce, requestPath).encrypt(payload)
      return { publicKey, ciphertext }
    } finally {
      key.fill(0)
      sharedPoint.fill(0)
    }
  } finally {
    secretKey.fill(0)
  }
}
