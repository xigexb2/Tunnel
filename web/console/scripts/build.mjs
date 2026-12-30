import { randomUUID } from 'node:crypto';
import { mkdir, readdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { build } from 'vite';
import { paths } from '../src/console-paths.ts';

async function addPublicFiles(directory, prefix, assets) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    const name = prefix + entry.name;
    if (entry.isDirectory()) {
      await addPublicFiles(path, `${name}/`, assets);
    } else if (entry.isFile()) {
      assets.set(name, await readFile(path));
    } else {
      throw new Error(`管理台静态资源必须是普通文件或目录：${path}`);
    }
  }
}

const assets = new Map();
await addPublicFiles('public', '/', assets);
const result = await build();
for (const bundle of Array.isArray(result) ? result : [result]) {
  for (const entry of bundle.output) {
    // 使用本次 Vite 的输出，避免读取正被其他构建清理的 dist。
    assets.set(`/${entry.fileName}`, Buffer.from(entry.type === 'chunk' ? entry.code : entry.source));
  }
}
if (!assets.has('/index.html')) throw new Error('管理台构建缺少入口页面');
// 导航清单与本次页面资源一起原子发布，服务端构建时取出，不作为静态文件公开。
const routes = Object.values(paths);
if (!routes.length || new Set(routes).size !== routes.length) throw new Error('管理台页面路径为空或重复');
for (const path of routes) {
  if (!/^\/console\/[a-z0-9-]+$/.test(path) || assets.has(path) || assets.has(path + '/')) {
    throw new Error('无效或与静态资源冲突的管理台路径：' + path);
  }
}
assets.set('consoleRoutes', Buffer.from(JSON.stringify(routes)));
const encoded = Object.fromEntries([...assets].map(([name, bytes]) => [name, bytes.toString('base64')]));
const output = 'dist-embed';
await mkdir(output, { recursive: true });
const temporary = join(output, `${randomUUID()}.json`);
try {
  await writeFile(temporary, JSON.stringify(encoded), { flag: 'wx' });
  // 原子发布完整资源包，Cargo 可在前端重新构建期间使用上一份完整产物。
  await rename(temporary, join(output, 'console.json'));
} finally {
  await rm(temporary, { force: true });
}
