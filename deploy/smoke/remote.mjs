import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'

const flags = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=6']
const quote = value => "'" + String(value).replaceAll("'", "'\"'\"'") + "'"

// 每台测试主机只读写独立临时目录，并用超时限制后台进程寿命。
export function remote(host) {
  assert.match(host, /^[a-zA-Z0-9_.][a-zA-Z0-9_.@-]*$/, 'SSH 测试主机格式无效')
  const shell = (script, input) => execFileSync('ssh', [...flags, host, script], {
    input, stdio: ['pipe', 'pipe', 'pipe'], encoding: 'utf8', timeout: 35_000,
  }).trim()
  const root = shell('umask 077; mktemp -d /tmp/tunnel-ipv4-smoke.XXXXXXXX')
  assert.match(root, /^\/tmp\/tunnel-ipv4-smoke\.[a-zA-Z0-9]{8}$/, '远端临时目录无效')
  const jobs = new Map()
  const path = name => {
    assert.match(name, /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/)
    return root + '/' + name
  }

  function run(...args) {
    return shell(args.map(quote).join(' '))
  }

  function launch(name, ...args) {
    launchProcess(name, args)
  }

  // 隔离网关的初始密码经 SSH 标准输入传递，避免写入文件和子进程命令行。
  function launchServer(password, ...args) {
    assert.doesNotMatch(password, /[\r\n\0]/, '初始密码不能包含换行或空字符')
    launchProcess('server', args, password)
  }

  function launchProcess(name, args, password) {
    assert(!jobs.has(name), '同名测试进程仍然存在')
    const log = path(name + '.log')
    const command = args.map(quote).join(' ')
    const init = password === undefined ? '' :
      'IFS= read -r TUNNEL_INIT_ADMIN_PASSWORD || exit 1; export TUNNEL_INIT_ADMIN_PASSWORD; '
    const pid = shell(`umask 077; ${init}nohup timeout --kill-after=5s 20m ${command} </dev/null >${quote(log)} 2>&1 & echo $!`,
      password === undefined ? undefined : password + '\n')
    assert.match(pid, /^\d+$/)
    jobs.set(name, pid)
  }

  function stop(name) {
    const pid = jobs.get(name)
    if (!pid) return
    shell(`if ps -o args= -p ${pid} | grep -F -- ${quote(root)} >/dev/null; then
      kill ${pid} 2>/dev/null || exit 0
      for attempt in 1 2 3 4 5 6 7 8 9 10; do
        if ! ps -o args= -p ${pid} | grep -F -- ${quote(root)} >/dev/null; then exit 0; fi
        sleep 1
      done
      exit 1
    fi`)
    jobs.delete(name)
  }

  return {
    root, path, run, launch, launchServer, stop,
    write(name, data) { shell(`umask 077; cat > ${quote(path(name))}`, data) },
    upload(file, name) {
      execFileSync('scp', ['-q', ...flags, file, `${host}:${path(name)}`], {
        stdio: ['ignore', 'pipe', 'pipe'], timeout: 180_000,
      })
      run('chmod', '0700', path(name))
    },
    close() {
      for (const name of [...jobs.keys()].reverse()) stop(name)
      run('rm', '-rf', '--', root)
    },
  }
}
