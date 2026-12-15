import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { ok } from './admin.mjs'

const names = ['client.pem', 'client.key', 'tunnel-ca.pem']
const chain = value => value.toString().match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)
  .map(item => new X509Certificate(item))

export function createAuthorities(work, pqcServer) {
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
  const req = ['req', '-config', options, '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
    '-pkeyopt', 'ec_param_enc:named_curve', '-nodes']
  const offline = join(work, 'offline-root')
  const certPath = join(work, 'cert')
  const run = typeof pqcServer === 'function' ? pqcServer : args =>
    execFileSync(pqcServer, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
  run(['init-ca', '--tunnel-cert-path', offline])
  run(['init-pki', '--pki', certPath, '--offline-root', offline])
  ssl([...req, '-x509', '-days', '3650', '-subj', '/CN=Web smoke root', '-addext',
    'basicConstraints=critical,CA:TRUE,pathlen:0', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    '-out', webRoot, '-keyout', webKey])
  ssl([...req, '-subj', '/CN=127.0.0.1', '-out', csr, '-keyout', webLeafKey])
  ssl(['x509', '-req', '-days', '1', '-sha256', '-in', csr, '-CA', webRoot, '-CAkey', webKey,
    '-set_serial', '91', '-extfile', extensions, '-out', webCert])
  return { root: join(certPath, 'root.pem'), certPath, webRoot,
    front: { cert: readFileSync(webCert), key: readFileSync(webLeafKey) } }
}

export async function deployBundle(session, id, password, directory, entries) {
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
  // 仅读取明确允许的文件，避免由 ZIP 决定写入路径。
  const unpacked = spawnSync(process.env.TUNNEL_SMOKE_PYTHON ?? 'python', ['-c', script, ...entries],
    { input: archive, encoding: 'utf8', windowsHide: true })
  assert(!unpacked.error && unpacked.status === 0, '解析测试设备证书 ZIP')
  const bundle = JSON.parse(unpacked.stdout)
  mkdirSync(directory, { mode: 0o700, recursive: true })
  for (const name of entries) writeFileSync(join(directory, name), bundle[name], { mode: 0o600 })
  return bundle
}

export async function deployIdentity(session, id, password, rootFile, directory) {
  const bundle = await deployBundle(session, id, password, directory, names)
  const [root] = chain(readFileSync(rootFile))
  const [issuer] = chain(bundle['tunnel-ca.pem'])
  const [leaf] = chain(bundle['client.pem'])
  assert(issuer.ca && !leaf.ca && issuer.verify(root.publicKey) && leaf.verify(issuer.publicKey), '验证下发证书链')
  const publicKey = key => key.export({ type: 'spki', format: 'der' })
  assert(publicKey(createPublicKey(createPrivateKey(bundle['client.key']))).equals(publicKey(leaf.publicKey)),
    '证书公钥与私钥对应')
  return leaf.fingerprint256
}
