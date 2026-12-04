import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { ok } from './admin.mjs'

const names = ['client.pem', 'client.key', 'tunnel-ca.pem']
const chain = value => value.toString().match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)
  .map(item => new X509Certificate(item))

export function createAuthorities(work) {
  const root = join(work, 'root.pem')
  const rootKey = join(work, 'root.key')
  const webRoot = join(work, 'web-root.pem')
  const webKey = join(work, 'web-root.key')
  const webCert = join(work, 'web.pem')
  const webLeafKey = join(work, 'web.key')
  const csr = join(work, 'web.csr')
  const options = join(work, 'openssl.cnf')
  const extensions = join(work, 'web.ext')
  const ssl = args => execFileSync('openssl', args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
  writeFileSync(options, '[req]\ndistinguished_name=dn\n[dn]\n')
  writeFileSync(extensions, 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n')
  const req = ['req', '-config', options, '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes']
  for (const [subject, pathLen, certificate, privateKey] of [
    ['Tunnel compatibility root', 2, root, rootKey], ['Web compatibility root', 0, webRoot, webKey],
  ]) {
    ssl([...req, '-x509', '-days', '3650', '-subj', '/CN=' + subject, '-addext',
      'basicConstraints=critical,CA:TRUE,pathlen:' + pathLen, '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
      '-out', certificate, '-keyout', privateKey])
  }
  ssl([...req, '-subj', '/CN=127.0.0.1', '-out', csr, '-keyout', webLeafKey])
  ssl(['x509', '-req', '-days', '1', '-sha256', '-in', csr, '-CA', webRoot, '-CAkey', webKey,
    '-set_serial', '91', '-extfile', extensions, '-out', webCert])
  return { root, rootKey, webRoot, front: { cert: readFileSync(webCert), key: readFileSync(webLeafKey) } }
}

export async function deployIdentity(session, id, password, rootFile, directory) {
  const path = '/clients/' + id + '/certificate'
  const archive = ok(await session.credential(path, { password }), '下载测试设备证书')
  assert(Buffer.isBuffer(archive), '管理 API 返回设备证书 ZIP')
  const script = [
    'import io,json,sys,zipfile',
    'names = sys.argv[1:]',
    'with zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as archive:',
    '    assert archive.testzip() is None',
    '    assert all(archive.namelist().count(name) == 1 for name in names)',
    '    print(json.dumps({name: archive.read(name).decode() for name in names}))',
  ].join('\n')
  // 固定读取证书文件名，ZIP 中其余文件不写入磁盘。
  const unpacked = spawnSync(process.env.TUNNEL_COMPAT_PYTHON ?? 'python', ['-c', script, ...names],
    { input: archive, encoding: 'utf8', windowsHide: true })
  assert(!unpacked.error && unpacked.status === 0, '解析测试设备证书 ZIP')
  const bundle = JSON.parse(unpacked.stdout)
  const [root] = chain(readFileSync(rootFile))
  const [issuer] = chain(bundle['tunnel-ca.pem'])
  const [leaf] = chain(bundle['client.pem'])
  assert(issuer.ca && !leaf.ca && issuer.verify(root.publicKey) && leaf.verify(issuer.publicKey), '验证下发证书链')
  const publicKey = key => key.export({ type: 'spki', format: 'der' })
  assert(publicKey(createPublicKey(createPrivateKey(bundle['client.key']))).equals(publicKey(leaf.publicKey)),
    '证书公钥与私钥对应')
  mkdirSync(directory, { mode: 0o700 })
  for (const name of names) writeFileSync(join(directory, name), bundle[name], { mode: 0o600 })
  return leaf.fingerprint256
}
