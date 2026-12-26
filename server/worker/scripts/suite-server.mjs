import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {createReadStream, createWriteStream} from 'node:fs';
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import {request} from 'node:http';
import {createServer} from 'node:net';
import {tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import {pipeline} from 'node:stream/promises';
import {fileURLToPath} from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const cfg = JSON.parse(await readFile(process.env.SHYAKE_SUITE_CONFIG, 'utf8'));
const action = process.env.SHYAKE_SUITE_ACTION ?? '';
const secret = randomBytes(32).toString('hex');

function vars() {
  const list = a => (a ?? []).join(',');
  const v = {
    SHYAKE_HOST: cfg.host,
    SHYAKE_REGISTRATION: cfg.registration,
    SHYAKE_INVITES: JSON.stringify(cfg.invites ?? []),
    SHYAKE_RESERVED_LOCALS: list(cfg.reserved_locals),
    SHYAKE_FEDERATION: cfg.federation,
    SHYAKE_FEDERATION_ALLOWLIST: list(cfg.federation_allowlist),
    SHYAKE_POW_BITS: String(cfg.pow_bits),
    SHYAKE_MAX_ENVELOPE_SIZE: String(cfg.max_envelope_size),
    SHYAKE_DEV_ALLOW_HOSTS: list(cfg.dev_allow_hosts),
    SHYAKE_RATE_LIMIT: '0',
  };
  if (action === 'export' || action === 'import')
    v.SHYAKE_ADMIN_SECRET = secret;
  if (cfg.max_mailbox_bytes) {
    v.SHYAKE_MAX_MAILBOX_BYTES = String(cfg.max_mailbox_bytes);
  }
  if (cfg.sender_share_percent !== undefined) {
    v.SHYAKE_SENDER_SHARE_PERCENT = String(cfg.sender_share_percent);
  }
  if (cfg.host_share_percent !== undefined) {
    v.SHYAKE_HOST_SHARE_PERCENT = String(cfg.host_share_percent);
  }
  return v;
}

function freePort() {
  return new Promise((ok, fail) => {
    const s = createServer();
    s.once('error', fail);
    s.listen(0, '127.0.0.1', () => {
      const {port} = s.address();
      s.close(() => ok(port));
    });
  });
}

async function startWrangler(port, work) {
  const base = JSON.parse(await readFile(join(root, 'wrangler.jsonc'), 'utf8'));
  delete base.$schema;
  base.main = join(root, 'src/index.ts');
  base.vars = vars();
  const config = join(work, 'wrangler.json');
  await writeFile(config, JSON.stringify(base));
  const env = {...process.env};
  for (const k of Object.keys(env)) {
    if (/^(https?|all)_proxy$/i.test(k)) delete env[k];
  }
  Object.assign(env, {
    WRANGLER_SEND_METRICS: 'false',
    WRANGLER_LOG_PATH: work,
    X_LOCAL_EXPLORER: 'false',
    X_LOCAL_OBSERVABILITY: 'false',
    NO_COLOR: '1',
  });
  const args = [
    'dev',
    '--config',
    config,
    '--ip',
    '127.0.0.1',
    '--port',
    String(port),
    '--inspector-port',
    '0',
    '--persist-to',
    cfg.data_dir,
    '--log-level',
    'warn',
    '--show-interactive-dev-session=false',
  ];
  return spawn(join(root, 'node_modules/.bin/wrangler'), args, {
    cwd: work,
    env,
    stdio: ['ignore', 'inherit', 'inherit'],
  });
}

function call(port, method, path, body) {
  return new Promise((ok, fail) => {
    const req = request(
      {
        host: '127.0.0.1',
        port,
        method,
        path,
        headers: {host: cfg.host, authorization: `Bearer ${secret}`},
      },
      ok,
    );
    req.on('error', fail);
    if (body) body.pipe(req);
    else req.end();
  });
}

async function ready(port, deadline) {
  while (Date.now() < deadline) {
    const res = await call(port, 'GET', '/_shyake/v1/instance').catch(
      () => null,
    );
    res?.resume();
    if (res?.statusCode === 200) return;
    await new Promise(r => setTimeout(r, 200));
  }
  throw new Error('wrangler dev did not start');
}

function stop(child) {
  return new Promise(ok => {
    if (child.exitCode !== null) return ok();
    child.once('exit', ok);
    child.kill('SIGTERM');
    setTimeout(() => child.kill('SIGKILL'), 5000).unref();
  });
}

async function runAction(work) {
  const deadline = Date.now() + 55_000;
  const port = await freePort();
  const child = await startWrangler(port, work);
  try {
    await ready(port, deadline);
    const file = process.env.SHYAKE_SUITE_EXPORT;
    if (action === 'export') {
      const res = await call(port, 'GET', '/_shyake-admin/export');
      if (res.statusCode !== 200) throw new Error(`export: ${res.statusCode}`);
      await pipeline(res, createWriteStream(file));
      return 0;
    }
    const res = await call(
      port,
      'POST',
      '/_shyake-admin/import',
      createReadStream(file),
    );
    let text = '';
    for await (const chunk of res) text += chunk;
    if (res.statusCode === 200) return 0;
    process.stderr.write(`import refused: ${text}\n`);
    return 1;
  } finally {
    await stop(child);
  }
}

const work = await mkdtemp(join(tmpdir(), 'shyake-cf-'));
try {
  if (action === 'export' || action === 'import') {
    process.exitCode = await runAction(work);
  } else {
    const child = await startWrangler(cfg.port, work);
    const quit = () => stop(child);
    process.on('SIGTERM', quit);
    process.on('SIGINT', quit);
    process.exitCode = await new Promise(ok =>
      child.once('exit', code => ok(code ?? 0)),
    );
  }
} catch (e) {
  process.stderr.write(`${e.message}\n`);
  process.exitCode = 1;
} finally {
  await rm(work, {recursive: true, force: true});
}
