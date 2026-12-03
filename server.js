// Express + app.listen 风格
// 演示：异步路由包装（asyncHandler）+ 全局错误处理中间件 + 静态文件托管
// 平台自动拦截 listen 端口；本地用 process.env.PORT || 3000
const express = require('express');
const path = require('path');
const { createClient } = require('@supabase/supabase-js');
const OSS = require('ali-oss');
const MNSClient = require('@alicloud/mns');
const Credential = require('@alicloud/credentials').default;
const app = express();

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// async 路由包装器：把 Promise rejection 转给错误中间件
const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

app.get('/api/health', (req, res) => {
  res.json({ ok: true, framework: 'express', flavor: 'listen', service: '留言板', message: '服务运行中' });
});

app.get('/api/users/:id', asyncHandler(async (req, res) => {
  // 模拟异步查库
  const profile = await Promise.resolve({ name: `访客#${req.params.id}`, avatar: `/avatars/${req.params.id}.png` });
  res.json({ user: req.params.id, source: 'express', ...profile });
}));

app.post('/api/echo', asyncHandler(async (req, res) => {
  res.json({ received: req.body, echoed: true, timestamp: new Date().toISOString() });
}));

// 演示全局错误处理：抛出异常会被下方错误中间件捕获
app.get('/api/error-demo', asyncHandler(async () => {
  throw new Error('演示错误：Express 全局错误中间件已捕获');
}));

// 公网出口探针：返回函数出向公网 IP（供 RDS 白名单加白）；失败说明运行时无公网出口
app.get('/api/egress', asyncHandler(async (req, res) => {
  try {
    const r = await fetch('https://api.ipify.org', { signal: AbortSignal.timeout(8000) });
    res.json({ ok: true, egressIp: (await r.text()).trim() });
  } catch (err) {
    res.status(502).json({ ok: false, message: err.message, cause: err.cause ? (err.cause.code || err.cause.message) : null });
  }
}));

// ---------------------------------------------------------------------------
// RDS Supabase 读写路由（supabase-js SDK / Data API 通道）
// 多集成共存：?inst=qv9f|cgn7 选实例（默认 qv9f），?net=public 切链路（默认内网）
// 变量名按控制台实际注入读取：两个集成命名风格不同（后缀式 vs 前缀式）
// ---------------------------------------------------------------------------
const INSTANCES = {
  qv9f: {
    region: 'beijing',
    vars: {
      internal: 'NEXT_PUBLIC_SUPABASE_URL_HTTP_QV9F',
      public: 'NEXT_PUBLIC_SUPABASE_URL_PUBLIC_QV9F',
      key: 'NEXT_PUBLIC_SUPABASE_ANON_KEY_QV9F',
    },
  },
  cgn7: {
    region: 'hangzhou',
    vars: {
      internal: 'CGN7_SUPABASE_URL_HTTP',
      public: 'CGN7_SUPABASE_URL_PUBLIC',
      key: 'CGN7_SUPABASE_ANON_KEY',
    },
  },
};
for (const conf of Object.values(INSTANCES)) {
  conf.urls = { internal: process.env[conf.vars.internal], public: process.env[conf.vars.public] };
  conf.key = process.env[conf.vars.key];
  conf.clients = {};
  for (const [net, url] of Object.entries(conf.urls)) {
    conf.clients[net] = url && conf.key
      ? createClient(url, conf.key, { auth: { persistSession: false, autoRefreshToken: false } })
      : null;
  }
}
function pickDb(req) {
  const inst = req.query.inst || 'qv9f';
  const net = req.query.net === 'public' ? 'public' : 'internal';
  const conf = INSTANCES[inst];
  if (!conf) return { inst, net, unknown: true };
  return { inst, net, url: conf.urls[net], supabase: conf.clients[net], vars: conf.vars };
}

// 可访问的表：public 下的业务表；其余为 Supabase 内置表。
// '*' 表示该 schema 下所有表，public 新建表自动进入访问范围。
const TABLE_ACL = {
  public: '*',
  mem0: ['memories', 'memories_raw_data', 'memory_async_tasks', 'memory_migrations'],
  storage: ['buckets', 'objects'],
  edge_function: ['functions', 'templates'],
  auth: ['users'],
};
// 只读 schema：禁止 INSERT/UPDATE/DELETE
const READ_ONLY_SCHEMAS = new Set(['auth']);

function dbReady(res, supabase, net, vars) {
  if (!supabase) {
    res.status(503).json({
      error: 'db_not_configured',
      message: `缺少环境变量：${vars[net === 'public' ? 'public' : 'internal']} / ${vars.key}`,
    });
    return false;
  }
  return true;
}

// 白名单校验：schema/table 只允许取自 TABLE_ACL；当前用 anon key，RLS 与 ACL 双重约束
function aclCheck(schema, table, write, res) {
  const allow = TABLE_ACL[schema];
  if (!allow) {
    res.status(404).json({ error: 'schema_not_allowed', message: `schema 不在白名单：${schema}` });
    return false;
  }
  if (allow !== '*' && !allow.includes(table)) {
    res.status(404).json({ error: 'table_not_allowed', message: `表不在白名单：${schema}.${table}` });
    return false;
  }
  if (write && READ_ONLY_SCHEMAS.has(schema)) {
    res.status(403).json({ error: 'read_only_schema', message: `schema 只读：${schema}` });
    return false;
  }
  return true;
}

// PostgREST / Storage / 网络错误 → HTTP 状态
// 列名合法性由 PostgREST 服务端校验（未知列报 PGRST204），不再本地 introspect
function dbErrorStatus(err) {
  switch (err.code) {
    case '23505': return 409; // unique_violation
    case '23502': case '23514': case '22P02': return 400; // 参数 / 约束错误
    case '42P01': case '42703': return 404; // undefined_table / undefined_column
    case '42501': return 403; // insufficient_privilege（含 RLS / storage 删除保护）
    case 'PGRST204': return 400; // 列不在 schema cache（未知列 / 表无 id 列）
    case 'PGRST301': case 'PGRST302': return 502; // JWT 缺失 / 失效
    default: break;
  }
  const sc = Number(err.statusCode || err.status);
  if (sc >= 400 && sc < 600) return sc; // Storage API 等自带 HTTP 状态
  if (err instanceof TypeError || err.name === 'TypeError') return 502; // fetch 网络失败（沙箱跨 realm 时 instanceof 失效）
  return 500;
}
const dbHandler = (fn) => asyncHandler(async (req, res) => {
  // 每个响应都带实际实例与链路信息，便于测试留证
  const { inst, net, url, unknown } = pickDb(req);
  res.set('X-Db-Inst', inst);
  res.set('X-Db-Net', net);
  res.set('X-Db-Url', url || '(missing)');
  if (unknown) {
    res.status(400).json({ error: 'unknown_instance', message: `inst 不在注册表：${inst}，可选 ${Object.keys(INSTANCES).join('/')}` });
    return;
  }
  try {
    await fn(req, res);
  } catch (err) {
    if (err.code || err.statusCode || err.status || err instanceof TypeError || err.name === 'TypeError') {
      // cause 里才有真实网络原因码（ENOTFOUND/ETIMEDOUT/ECONNREFUSED），用于区分白名单丢弃与无公网出口
      const cause = err.cause ? ` (cause: ${err.cause.code || err.cause.message})` : '';
      console.error('[db-error]', inst, net, err.code || err.statusCode || err.status, err.message + cause);
      res.status(dbErrorStatus(err)).json({ error: 'db_error', inst, net, code: err.code || err.statusCode || err.status, message: err.message + cause });
      return;
    }
    throw err;
  }
});
// supabase-js 不抛异常而是返回 { error }，统一转 throw 交给 dbHandler
const unwrap = ({ data, error, count }) => {
  if (error) throw error;
  return { data, count };
};

// 连通性检查：对 storage.buckets 做 head count，验证 Data API 链路
app.get('/api/db/health', dbHandler(async (req, res) => {
  const { inst, net, url, supabase, vars } = pickDb(req);
  if (!dbReady(res, supabase, net, vars)) return;
  const { count } = unwrap(await supabase.schema('storage').from('buckets').select('id', { count: 'exact', head: true }));
  res.json({ ok: true, via: 'supabase-js', inst, net, url, buckets: count });
}));

// 集成清单（静态配置回显，不含密钥）：核对多集成变量是否注入齐全
app.get('/api/db/instances', (req, res) => {
  res.json({
    default: 'qv9f',
    instances: Object.entries(INSTANCES).map(([id, c]) => ({
      inst: id, region: c.region, vars: c.vars, urls: c.urls, keyPresent: Boolean(c.key),
    })),
  });
});

// 白名单清单（静态）：PostgREST 不暴露 information_schema，无法运行时枚举表
app.get('/api/db/tables', dbHandler(async (req, res) => {
  const { net, supabase, vars } = pickDb(req);
  if (!dbReady(res, supabase, net, vars)) return;
  const tables = [];
  for (const [schema, allow] of Object.entries(TABLE_ACL)) {
    if (allow === '*') tables.push({ table_schema: schema, table_name: '*' });
    else allow.forEach((t) => tables.push({ table_schema: schema, table_name: t }));
  }
  res.json({ count: tables.length, tables, note: '静态白名单；public.* 为通配，包含新建表，不是实时表清单' });
}));

// 读：列表（limit/offset 分页）
app.get('/api/db/:schema/:table', dbHandler(async (req, res) => {
  const { net, supabase, vars } = pickDb(req);
  if (!dbReady(res, supabase, net, vars)) return;
  const { schema, table } = req.params;
  if (!aclCheck(schema, table, false, res)) return;
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 100);
  const offset = Math.max(parseInt(req.query.offset, 10) || 0, 0);
  const { data, count } = unwrap(await supabase.schema(schema).from(table).select('*', { count: 'exact' }).range(offset, offset + limit - 1));
  res.json({ schema, table, limit, offset, count: count == null ? data.length : count, rows: data });
}));

// 读：按 id 单行
app.get('/api/db/:schema/:table/:id', dbHandler(async (req, res) => {
  const { net, supabase, vars } = pickDb(req);
  if (!dbReady(res, supabase, net, vars)) return;
  const { schema, table, id } = req.params;
  if (!aclCheck(schema, table, false, res)) return;
  const { data } = unwrap(await supabase.schema(schema).from(table).select('*').eq('id', id).maybeSingle());
  if (!data) {
    res.status(404).json({ error: 'not_found', message: `${schema}.${table} id=${id} 不存在` });
    return;
  }
  res.json({ schema, table, row: data });
}));

// 写：插入（列名由 PostgREST 服务端校验，未知列 PGRST204 → 400）
app.post('/api/db/:schema/:table', dbHandler(async (req, res) => {
  const { net, supabase, vars } = pickDb(req);
  if (!dbReady(res, supabase, net, vars)) return;
  const { schema, table } = req.params;
  if (!aclCheck(schema, table, true, res)) return;
  if (!req.body || Object.keys(req.body).length === 0) {
    res.status(400).json({ error: 'empty_body', message: '请求体至少包含一个列字段' });
    return;
  }
  const { data } = unwrap(await supabase.schema(schema).from(table).insert(req.body).select());
  res.status(201).json({ schema, table, row: data[0] });
}));

// 写：按 id 更新（PUT，仅更新请求体提供的字段）
app.put('/api/db/:schema/:table/:id', dbHandler(async (req, res) => {
  const { net, supabase, vars } = pickDb(req);
  if (!dbReady(res, supabase, net, vars)) return;
  const { schema, table, id } = req.params;
  if (!aclCheck(schema, table, true, res)) return;
  if (!req.body || Object.keys(req.body).length === 0) {
    res.status(400).json({ error: 'empty_body', message: '请求体至少包含一个列字段' });
    return;
  }
  const { data } = unwrap(await supabase.schema(schema).from(table).update(req.body).eq('id', id).select());
  if (!data || data.length === 0) {
    res.status(404).json({ error: 'not_found', message: `${schema}.${table} id=${id} 不存在` });
    return;
  }
  res.json({ schema, table, row: data[0] });
}));

// 写：按 id 删除
// storage.* 走 Storage API（Supabase 删除保护触发器禁止直删 SQL，Storage API 是官方通道）：
//   buckets → deleteBucket；objects → 先读 bucket_id/name 再 remove
// 其余 schema 走 PostgREST delete
app.delete('/api/db/:schema/:table/:id', dbHandler(async (req, res) => {
  const { net, supabase, vars } = pickDb(req);
  if (!dbReady(res, supabase, net, vars)) return;
  const { schema, table, id } = req.params;
  if (!aclCheck(schema, table, true, res)) return;
  if (schema === 'storage') {
    const { data: row } = unwrap(await supabase.schema('storage').from(table).select('*').eq('id', id).maybeSingle());
    if (!row) {
      res.status(404).json({ error: 'not_found', message: `${schema}.${table} id=${id} 不存在` });
      return;
    }
    if (table === 'buckets') {
      unwrap(await supabase.storage.deleteBucket(id));
    } else {
      unwrap(await supabase.storage.from(row.bucket_id).remove([row.name]));
    }
    res.json({ schema, table, deleted: row });
    return;
  }
  const { data } = unwrap(await supabase.schema(schema).from(table).delete().eq('id', id).select());
  if (!data || data.length === 0) {
    res.status(404).json({ error: 'not_found', message: `${schema}.${table} id=${id} 不存在` });
    return;
  }
  res.json({ schema, table, deleted: data[0] });
}));

// ---------------------------------------------------------------------------
// OSS 读写路由（ali-oss SDK + @alicloud/credentials 凭证链）
// PRD §4.3：STS 临时凭证不落函数变量，凭证链从 ALIBABA_CLOUD_CREDENTIALS_URI 拉取并自动续期
// 多集成共存：?inst=sjyq|d03s|zkul 选实例（默认 sjyq），?net=public 切链路（默认内网）
// X-Oss-* 头留证；写/删仅限 probe/ 前缀防误伤桶内对象
// ---------------------------------------------------------------------------
const OSS_INSTANCES = {
  sjyq: {
    region: 'beijing',
    vars: {
      bucket: 'SJYQ_OSS_ASSETS_BUCKET',
      internal: 'SJYQ_OSS_ASSETS_ENDPOINT_INTERNAL',
      public: 'SJYQ_OSS_ASSETS_ENDPOINT_PUBLIC',
      region: 'SJYQ_OSS_ASSETS_REGION',
    },
  },
  d03s: {
    region: 'hangzhou',
    vars: {
      bucket: 'D03S_OSS_ASSETS_BUCKET',
      internal: 'D03S_OSS_ASSETS_ENDPOINT_INTERNAL',
      public: 'D03S_OSS_ASSETS_ENDPOINT_PUBLIC',
      region: 'D03S_OSS_ASSETS_REGION',
    },
  },
  zkul: {
    region: 'frankfurt',
    vars: {
      bucket: 'ZKUL_OSS_ASSETS_BUCKET',
      internal: 'ZKUL_OSS_ASSETS_ENDPOINT_INTERNAL',
      public: 'ZKUL_OSS_ASSETS_ENDPOINT_PUBLIC',
      region: 'ZKUL_OSS_ASSETS_REGION',
    },
  },
};
for (const conf of Object.values(OSS_INSTANCES)) {
  conf.bucket = process.env[conf.vars.bucket];
  conf.region = process.env[conf.vars.region];
  conf.endpoints = { internal: process.env[conf.vars.internal], public: process.env[conf.vars.public] };
}
function pickOss(req) {
  const inst = req.query.inst || 'sjyq';
  const net = req.query.net === 'public' ? 'public' : 'internal';
  const conf = OSS_INSTANCES[inst];
  if (!conf) return { inst, net, unknown: true };
  return { inst, net, conf };
}

// 凭证来源判别：credentials_uri=PRD 方式 A；static_sts_env=早期错误实现（观察项）；其余走默认凭证链
function cloudCredentialSource() {
  if (process.env.ALIBABA_CLOUD_CREDENTIALS_URI) return 'credentials_uri';
  if (process.env.ALIBABA_CLOUD_ACCESS_KEY_ID && process.env.ALIBABA_CLOUD_SECURITY_TOKEN) return 'static_sts_env';
  return 'default_chain';
}
// 延迟构造：凭证链缺失时只影响 OSS 路由，不让进程启动即崩
let cloudCred = null;
function cloudCredential() {
  if (!cloudCred) {
    cloudCred = process.env.ALIBABA_CLOUD_CREDENTIALS_URI
      ? new Credential({ type: 'credentials_uri', credentialsURI: process.env.ALIBABA_CLOUD_CREDENTIALS_URI })
      : new Credential();
  }
  return cloudCred;
}

const ossClients = {};
async function ossClient(inst, net) {
  const cacheKey = `${inst}:${net}`;
  if (ossClients[cacheKey]) return ossClients[cacheKey];
  const conf = OSS_INSTANCES[inst];
  const endpoint = conf.endpoints[net];
  if (!conf.bucket || !endpoint) return null;
  const c = await cloudCredential().getCredential();
  // 注入 region 为 cn-beijing 式（PRD 示例为 oss-cn-beijing 式），补 oss- 前缀兼容 SDK
  const region = conf.region && !conf.region.startsWith('oss-') ? `oss-${conf.region}` : conf.region;
  ossClients[cacheKey] = new OSS({
    region,
    bucket: conf.bucket,
    endpoint,
    accessKeyId: c.accessKeyId,
    accessKeySecret: c.accessKeySecret,
    stsToken: c.securityToken,
    secure: true,
    refreshSTSToken: async () => {
      const n = await cloudCredential().getCredential();
      return { accessKeyId: n.accessKeyId, accessKeySecret: n.accessKeySecret, stsToken: n.securityToken };
    },
    refreshSTSTokenInterval: 15 * 60 * 1000,
  });
  return ossClients[cacheKey];
}

function ossReady(res, client, inst, net) {
  if (!client) {
    const vars = OSS_INSTANCES[inst].vars;
    res.status(503).json({
      error: 'oss_not_configured',
      message: `缺少环境变量：${vars[net === 'public' ? 'public' : 'internal']} / ${vars.bucket}`,
    });
    return false;
  }
  return true;
}

function ossErrorStatus(err) {
  switch (err.code) {
    case 'NoSuchKey': case 'NoSuchBucket': return 404;
    case 'AccessDenied': case 'InvalidAccessKeyId': case 'SecurityTokenExpired': case 'InvalidSecurityToken': return 403;
    default: break;
  }
  const sc = Number(err.status || err.statusCode);
  if (sc >= 400 && sc < 600) return sc;
  if (err instanceof TypeError || err.name === 'TypeError' || /fetch failed|ECONNREFUSED|ENOTFOUND|ETIMEDOUT|EAI_AGAIN/.test(err.code || err.message)) return 502;
  return 500;
}
const ossHandler = (fn) => asyncHandler(async (req, res) => {
  const { inst, net, conf, unknown } = pickOss(req);
  res.set('X-Oss-Inst', inst);
  res.set('X-Oss-Net', net);
  res.set('X-Oss-Bucket', (conf && conf.bucket) || '(missing)');
  res.set('X-Oss-Endpoint', (conf && conf.endpoints[net]) || '(missing)');
  if (unknown) {
    res.status(400).json({ error: 'unknown_instance', message: `inst 不在注册表：${inst}，可选 ${Object.keys(OSS_INSTANCES).join('/')}` });
    return;
  }
  try {
    await fn(req, res);
  } catch (err) {
    const cause = err.cause ? ` (cause: ${err.cause.code || err.cause.message})` : '';
    console.error('[oss-error]', inst, net, err.code || err.status, err.message + cause);
    res.status(ossErrorStatus(err)).json({ error: 'oss_error', inst, net, code: err.code || err.status, message: err.message + cause });
  }
});
// 写/删只允许 probe/ 前缀（测试命名空间），读/列举不限
const ossWriteKeyCheck = (key, res) => {
  if (!key || !key.startsWith('probe/')) {
    res.status(403).json({ error: 'key_not_allowed', message: '写/删仅限 probe/ 前缀对象' });
    return false;
  }
  return true;
};

// 多实例配置回显（不含密钥）：核对注入变量与凭证通道是否就绪
app.get('/api/oss/instances', (req, res) => {
  res.json({
    default: 'sjyq',
    credentialSource: cloudCredentialSource(),
    credentialsUriPresent: Boolean(process.env.ALIBABA_CLOUD_CREDENTIALS_URI),
    roleArnPresent: Boolean(process.env.ALIBABA_CLOUD_ROLE_ARN),
    instances: Object.entries(OSS_INSTANCES).map(([id, c]) => ({
      inst: id, region: c.region, vars: c.vars, bucket: c.bucket, endpoints: c.endpoints,
    })),
  });
});

// 连通性检查：getBucketInfo 真实调用，验证链路 + 凭证
app.get('/api/oss/health', ossHandler(async (req, res) => {
  const { inst, net, conf } = pickOss(req);
  const client = await ossClient(inst, net);
  if (!ossReady(res, client, inst, net)) return;
  const info = await client.getBucketInfo();
  res.json({
    ok: true, inst, net, bucket: conf.bucket, endpoint: conf.endpoints[net],
    credentialSource: cloudCredentialSource(), location: info.bucket.Location, storageClass: info.bucket.StorageClass,
  });
}));

// 读：列举对象（prefix/limit）
app.get('/api/oss/objects', ossHandler(async (req, res) => {
  const { inst, net, conf } = pickOss(req);
  const client = await ossClient(inst, net);
  if (!ossReady(res, client, inst, net)) return;
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 100);
  const r = await client.list({ prefix: req.query.prefix || '', 'max-keys': limit }, {});
  const objects = (r.objects || []).map((o) => ({ name: o.name, size: o.size, lastModified: o.lastModified }));
  res.json({ inst, net, prefix: req.query.prefix || '', count: objects.length, isTruncated: r.isTruncated, objects });
}));

// 读：按 key 取对象内容（文本）
app.get('/api/oss/object', ossHandler(async (req, res) => {
  const { inst, net, conf } = pickOss(req);
  const client = await ossClient(inst, net);
  if (!ossReady(res, client, inst, net)) return;
  const key = req.query.key;
  if (!key) {
    res.status(400).json({ error: 'missing_key', message: 'query 参数 key 必填' });
    return;
  }
  const r = await client.get(key);
  res.json({ inst, net, key, content: r.content.toString('utf8') });
}));

// 写：上传对象（probe/ 前缀）
app.post('/api/oss/object', ossHandler(async (req, res) => {
  const { inst, net, conf } = pickOss(req);
  const client = await ossClient(inst, net);
  if (!ossReady(res, client, inst, net)) return;
  const { key, content } = req.body || {};
  if (!key || typeof content !== 'string') {
    res.status(400).json({ error: 'empty_body', message: '请求体需含 key 与字符串 content' });
    return;
  }
  if (!ossWriteKeyCheck(key, res)) return;
  // 桶默认归档类时默认类对象直读报 InvalidObjectState，且角色无 RestoreObject 权限；探针对象显式 Standard
  const r = await client.put(key, Buffer.from(content, 'utf8'), { headers: { 'x-oss-storage-class': 'Standard' } });
  res.status(201).json({ inst, net, key, name: r.name, url: r.url });
}));

// 写：按 key 删除（probe/ 前缀；OSS 删不存在对象也 204，删后判存在用 GET 404）
app.delete('/api/oss/object', ossHandler(async (req, res) => {
  const { inst, net, conf } = pickOss(req);
  const client = await ossClient(inst, net);
  if (!ossReady(res, client, inst, net)) return;
  const key = req.query.key;
  if (!ossWriteKeyCheck(key, res)) return;
  await client.delete(key);
  res.json({ inst, net, deleted: key });
}));

// ---------------------------------------------------------------------------
// MNS 主题模式路由（@alicloud/mns SDK，与 OSS 共用运行时凭证链）
// PRD §5/§6：接入链路内网/公网可选（?net=public）；推送链路是函数自身公网 URL，本期只验接入连通
// 控制台未注入 ACCOUNT_ID（PRD §5.2 有），UID 从 endpoint 首段解析；X-Mns-* 头留证
// ---------------------------------------------------------------------------
const MNS_INSTANCES = {
  bz8l: {
    region: 'beijing',
    vars: {
      internal: 'BZ8L_MNS_ASSETS_ENDPOINT_INTERNAL',
      public: 'BZ8L_MNS_ASSETS_ENDPOINT_PUBLIC',
      region: 'BZ8L_MNS_REGION',
      topic: 'BZ8L_MNS_TOPIC_NAME',
    },
  },
  xwpb: {
    region: 'hangzhou',
    vars: {
      internal: 'XWPB_MNS_ASSETS_ENDPOINT_INTERNAL',
      public: 'XWPB_MNS_ASSETS_ENDPOINT_PUBLIC',
      region: 'XWPB_MNS_REGION',
      topic: 'XWPB_MNS_TOPIC_NAME',
    },
  },
  d9wz: {
    region: 'frankfurt',
    vars: {
      internal: 'D9WZ_MNS_ASSETS_ENDPOINT_INTERNAL',
      public: 'D9WZ_MNS_ASSETS_ENDPOINT_PUBLIC',
      region: 'D9WZ_MNS_REGION',
      topic: 'D9WZ_MNS_TOPIC_NAME',
    },
  },
};
for (const conf of Object.values(MNS_INSTANCES)) {
  conf.region = process.env[conf.vars.region];
  conf.topic = process.env[conf.vars.topic];
  conf.endpoints = { internal: process.env[conf.vars.internal], public: process.env[conf.vars.public] };
  const host = conf.endpoints.internal || conf.endpoints.public || '';
  const m = /^(\d+)\.mns\./.exec(host);
  conf.accountId = m ? m[1] : undefined;
}
function pickMns(req) {
  const inst = req.query.inst || 'bz8l';
  const net = req.query.net === 'public' ? 'public' : 'internal';
  const conf = MNS_INSTANCES[inst];
  if (!conf) return { inst, net, unknown: true };
  return { inst, net, conf };
}

const mnsClients = {};
async function mnsClient(inst, net) {
  const cacheKey = `${inst}:${net}`;
  if (mnsClients[cacheKey]) return mnsClients[cacheKey];
  const conf = MNS_INSTANCES[inst];
  const host = conf.endpoints[net];
  if (!conf.accountId || !host) return null;
  const c = await cloudCredential().getCredential();
  // SDK 1.2.0 要求自定义 endpoint 必须带 scheme，注入变量为裸域名，补 https
  const endpoint = /^https?:\/\//.test(host) ? host : `https://${host}`;
  mnsClients[cacheKey] = new MNSClient(conf.accountId, {
    region: conf.region,
    endpoint,
    accessKeyId: c.accessKeyId,
    accessKeySecret: c.accessKeySecret,
    securityToken: c.securityToken,
    refreshSTSToken: async () => {
      const n = await cloudCredential().getCredential();
      return { accessKeyId: n.accessKeyId, accessKeySecret: n.accessKeySecret, securityToken: n.securityToken };
    },
    refreshSTSTokenInterval: 15 * 60 * 1000,
    // 短超时：不可达链路快速失败，避免挂到边缘 524
    connectTimeout: 8 * 1000,
    readTimeout: 15 * 1000,
  });
  return mnsClients[cacheKey];
}

function mnsReady(res, client, inst, net) {
  if (!client) {
    const vars = MNS_INSTANCES[inst].vars;
    res.status(503).json({
      error: 'mns_not_configured',
      message: `缺少环境变量：${vars[net === 'public' ? 'public' : 'internal']}（或无法从 endpoint 解析 ACCOUNT_ID）`,
    });
    return false;
  }
  return true;
}

// SDK 错误形态：name='MNS<Code>Error'、message 含 "failed with <status>"，无 code/status 字段
function mnsErrorInfo(err) {
  const m = /^MNS(.+)Error$/.exec(err.name || '');
  const sm = /failed with (\d{3})/.exec(err.message || '');
  return { code: m ? m[1] : err.code, status: sm ? Number(sm[1]) : undefined };
}
function mnsErrorStatus(err) {
  const { code, status } = mnsErrorInfo(err);
  if (code === 'AccessDenied' || code === 'InvalidAccessKeyId' || code === 'SecurityTokenExpired' || code === 'InvalidSecurityToken') return 403;
  if (code === 'TopicNotExist' || code === 'SubscriptionNotExist') return 404;
  if (status >= 400 && status < 600) return status;
  if (/fetch failed|ECONNREFUSED|ENOTFOUND|ETIMEDOUT|EAI_AGAIN|socket hang up|timeout/i.test(err.code || err.message)) return 502;
  return 500;
}
const mnsHandler = (fn) => asyncHandler(async (req, res) => {
  const { inst, net, conf, unknown } = pickMns(req);
  res.set('X-Mns-Inst', inst);
  res.set('X-Mns-Net', net);
  res.set('X-Mns-Endpoint', (conf && conf.endpoints[net]) || '(missing)');
  res.set('X-Mns-Topic', (conf && conf.topic) || '(missing)');
  if (unknown) {
    res.status(400).json({ error: 'unknown_instance', message: `inst 不在注册表：${inst}，可选 ${Object.keys(MNS_INSTANCES).join('/')}` });
    return;
  }
  try {
    await fn(req, res);
  } catch (err) {
    const { code } = mnsErrorInfo(err);
    const cause = err.cause ? ` (cause: ${err.cause.code || err.cause.message})` : '';
    console.error('[mns-error]', inst, net, code, err.message + cause);
    res.status(mnsErrorStatus(err)).json({ error: 'mns_error', inst, net, code, message: err.message + cause });
  }
});

// 多实例配置回显（不含密钥）：accountId 为 endpoint 解析出的 UID
app.get('/api/mns/instances', (req, res) => {
  res.json({
    default: 'bz8l',
    credentialSource: cloudCredentialSource(),
    instances: Object.entries(MNS_INSTANCES).map(([id, c]) => ({
      inst: id, region: c.region, vars: c.vars, accountId: c.accountId, topic: c.topic, endpoints: c.endpoints,
    })),
  });
});

// 连通性：listTopic 真实调用（接入链路 + 凭证）
app.get('/api/mns/topics', mnsHandler(async (req, res) => {
  const { inst, net } = pickMns(req);
  const client = await mnsClient(inst, net);
  if (!mnsReady(res, client, inst, net)) return;
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 100);
  const r = await client.listTopic(undefined, limit, req.query.prefix || '');
  const topics = Array.isArray(r.body) ? r.body : (r.body ? [r.body] : []);
  res.json({ inst, net, count: topics.length, topics });
}));

// 主题属性：连通性备选判据 + 主题元数据（默认用注入的测试主题）
app.get('/api/mns/topic', mnsHandler(async (req, res) => {
  const { inst, net, conf } = pickMns(req);
  const client = await mnsClient(inst, net);
  if (!mnsReady(res, client, inst, net)) return;
  const name = req.query.name || conf.topic;
  if (!name) {
    res.status(400).json({ error: 'missing_topic', message: '需 query 参数 name 或注入 TOPIC_NAME' });
    return;
  }
  const r = await client.getTopicAttributes(name);
  res.json({ inst, net, topic: name, attributes: r.body });
}));

// 发布消息（主题模式）：仅允许注入的测试主题或 probe- 前缀主题
app.post('/api/mns/publish', mnsHandler(async (req, res) => {
  const { inst, net, conf } = pickMns(req);
  const client = await mnsClient(inst, net);
  if (!mnsReady(res, client, inst, net)) return;
  const { topic, message } = req.body || {};
  const target = topic || conf.topic;
  if (!target || typeof message !== 'string') {
    res.status(400).json({ error: 'empty_body', message: '请求体需含字符串 message；topic 缺省用注入的测试主题' });
    return;
  }
  if (target !== conf.topic && !target.startsWith('probe-')) {
    res.status(403).json({ error: 'topic_not_allowed', message: '发布仅限注入的测试主题或 probe- 前缀主题' });
    return;
  }
  const r = await client.publishMessage(target, { MessageBody: message });
  res.status(201).json({ inst, net, topic: target, messageId: r.body && r.body.MessageId });
}));

// 路由回归留证：X-Route-By 区分 region 响应；/api/sleep 挂住请求供并发超限用例
app.get('/api/sleep', asyncHandler(async (req, res) => {
  const ms = Math.min(Math.max(Number(req.query.ms) || 3000, 100), 30000);
  await new Promise((r) => setTimeout(r, ms));
  res.set('X-Route-By', 'region').json({ runtime: 'region', path: req.path, sleptMs: ms });
}));
app.all('/api/*', (req, res) => {
  res.set('X-Route-By', 'region').json({ runtime: 'region', path: req.path, method: req.method });
});
app.all('/efc/*', (req, res) => {
  res.set('X-Route-By', 'region').json({ runtime: 'region', path: req.path, method: req.method });
});

// 全局错误处理中间件（四参数，Express 识别为错误处理器）
app.use((err, req, res, next) => {
  if (err.type === 'entity.parse.failed') {
    res.status(400).json({ error: 'invalid_json', message: '请求体必须是合法的 JSON 对象或数组' });
    return;
  }
  if (err.type === 'entity.too.large') {
    res.status(413).json({ error: 'body_too_large', message: '请求体超过大小限制' });
    return;
  }
  console.error('[error-handler]', err.message);
  res.status(500).json({ error: 'internal', message: err.message });
});

const port = process.env.PORT || 3000;
app.listen(port, () => {
  console.log(`listening on port ${port}`);
});
