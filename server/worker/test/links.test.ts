import {SELF, env, runInDurableObject} from 'cloudflare:test';
import {describe, expect, it, vi} from 'vitest';
import {Writer, concat, toBase64url, toHex, utf8} from '../src/bytes';
import {FingerprintHex, fingerprint, sha256} from '../src/crypto';
import {ExportRecord, encodeHeader, encodeRecord} from '../src/exportfmt';
import {
  Link,
  accountFingerprints,
  checkLinkToStore,
  linkJson,
  parseLinkText,
  parseLinks,
} from '../src/link';
import {Members, parseJsonObject} from '../src/json';
import {decodeReplacement} from '../src/objects';
import {requestSigningBytes} from '../src/protocol';
import {Auth, InstanceStore} from '../src/store';
import bodies from '../../../conformance/vectors/json_bodies.json';
import linkVectors from '../../../conformance/vectors/link.json';
import keys from '../../../conformance/vectors/keys.json';
import {
  Account,
  HOST,
  call,
  endorsement,
  newAccount,
  now,
  register,
  sign,
} from './helpers';

const SECRET = 'test-secret-test-secret-test-secret-0';

function key(name: string): Uint8Array {
  return Uint8Array.fromHex(
    keys.ml_dsa_87.find(k => k.name === name)!.public_key,
  );
}

interface VectorLink {
  text: string;
  identity_key: string;
  recovery_key: string;
  signature: string;
  openpgp_signature: string;
}

function vectorLink(v: VectorLink): Link {
  return {
    text: v.text,
    identityKey: key(v.identity_key),
    recoveryKey: key(v.recovery_key),
    signature: Uint8Array.fromHex(v.signature),
    openpgpSignature: Uint8Array.fromHex(v.openpgp_signature),
  };
}

async function salmon(): Promise<Account> {
  const pair = async (name: string) => {
    const seed = Uint8Array.fromHex(
      keys.ml_dsa_87.find(k => k.name === name)!.seed,
    );
    const privateKey = await crypto.subtle.importKey(
      'raw-seed',
      seed,
      {name: 'ML-DSA-87'},
      false,
      ['sign'],
    );
    return {privateKey} as CryptoKeyPair;
  };
  return {
    address: `salmon@${HOST}`,
    identity: await pair('salmon_identity'),
    identityKey: key('salmon_identity'),
    recovery: await pair('salmon_recovery'),
    recoveryKey: key('salmon_recovery'),
  };
}

async function putRaw(address: string, body: string, as?: Account) {
  const path = `accounts/${address}/links`;
  const raw = utf8(body);
  const headers: Record<string, string> = {};
  if (as) {
    const time = now();
    const signed = requestSigningBytes({
      method: 'PUT',
      host: HOST,
      path,
      address: as.address,
      key: 'identity',
      time: BigInt(time),
      bodyHash: await sha256(raw),
    });
    headers['shyake-address'] = as.address;
    headers['shyake-key'] = 'identity';
    headers['shyake-time'] = String(time);
    headers['shyake-signature'] = toBase64url(
      await sign(as.identity.privateKey, 'shyake/v1/request', signed),
    );
  }
  const res = await SELF.fetch(`https://${HOST}/_shyake/v1/${path}`, {
    method: 'PUT',
    headers,
    body: raw,
  });
  return {status: res.status, body: (await res.json()) as {error?: string}};
}

async function makeLink(
  a: Account,
  o: {
    of?: Account;
    address?: string;
    context?: string;
    openpgp?: Uint8Array;
    pgpFingerprint?: string;
  } = {},
): Promise<Link> {
  const of = o.of ?? a;
  const fp = toHex(await fingerprint(of.identityKey, of.recoveryKey));
  const text =
    'SHYAKE IDENTITY LINK\n' +
    `address: ${o.address ?? a.address}\n` +
    `fingerprint: ${fp}\n` +
    `openpgp: ${o.pgpFingerprint ?? 'FF29A175064D5761402623D22F4C81BE457D8A04'}\n`;
  return {
    text,
    identityKey: of.identityKey,
    recoveryKey: of.recoveryKey,
    signature: await sign(
      of.identity.privateKey,
      o.context ?? 'shyake/v1/link',
      utf8(text),
    ),
    openpgpSignature: o.openpgp ?? new Uint8Array([0x88, 1, 2, 3]),
  };
}

function put(a: Account, links: Link[], as: Account = a) {
  return call('PUT', `accounts/${a.address}/links`, {
    as,
    body: {links: links.map(linkJson)},
  });
}

async function linksOf(address: string) {
  const r = await call('GET', `accounts/${address}`);
  return r.body.links;
}

async function registered(): Promise<Account> {
  const a = await newAccount();
  expect((await register(a)).status).toBe(201);
  return a;
}

async function replace(a: Account): Promise<Account> {
  const next = await newAccount(a.address.split('@')[0]);
  const body = new Writer()
    .magic('SHYR')
    .ascii8(a.address)
    .bytes(await fingerprint(a.identityKey, a.recoveryKey))
    .bytes(next.identityKey)
    .bytes(next.recoveryKey)
    .u64(BigInt(now()))
    .finish();
  const sig = await sign(a.recovery.privateKey, 'shyake/v1/replace', body);
  const r = await call('POST', `accounts/${a.address}/replacement`, {
    as: a,
    key: 'recovery',
    body: {
      statement: toBase64url(concat(body, sig)),
      endorsement: toBase64url(await endorsement(next)),
    },
  });
  expect(r.status).toBe(200);
  return next;
}

interface Inside {
  sql: SqlStorage;
  wipe(): void;
  putLinks: InstanceStore['putLinks'];
}

function inside<T>(fn: (o: Inside) => T | Promise<T>): Promise<T> {
  const stub = env.SHYAKE_STORE.get(env.SHYAKE_STORE.idFromName('instance'));
  return runInDurableObject(stub, (o: InstanceStore) =>
    fn(o as unknown as Inside),
  );
}

function linkRows(address: string): Promise<number> {
  return inside(
    o =>
      o.sql
        .exec('SELECT count(*) AS n FROM links WHERE address = ?', address)
        .one().n as number,
  );
}

describe('link vectors (conformance/vectors/link.json)', () => {
  for (const v of linkVectors.text_valid) {
    it(`reads text_valid ${v.name}`, () => {
      expect(parseLinkText(v.text)).toEqual({
        address: v.address,
        fingerprint: v.fingerprint,
      });
    });
  }
  for (const v of linkVectors.text_invalid) {
    it(`rejects text_invalid ${v.name}`, () => {
      expect(parseLinkText(v.text)).toBeNull();
    });
  }

  async function known(id: {
    identity_key: string;
    recovery_key: string;
    replacements: string[];
  }) {
    return accountFingerprints(
      await fingerprint(key(id.identity_key), key(id.recovery_key)),
      id.replacements.map(r => decodeReplacement(Uint8Array.fromHex(r))),
    );
  }
  for (const v of linkVectors.store_valid) {
    it(`stores store_valid ${v.name}`, async () => {
      const l = vectorLink(v.link);
      const k = await known(v.account_identity);
      expect(await checkLinkToStore(v.account, l, k)).toBeNull();
    });
  }
  for (const v of linkVectors.store_invalid) {
    it(`refuses store_invalid ${v.name} for ${v.reason}`, async () => {
      const l = vectorLink(v.link);
      const k = await known(v.account_identity);
      expect(await checkLinkToStore(v.account, l, k)).toBe(v.reason);
    });
  }
});

describe('links request vectors (conformance/vectors/json_bodies.json)', () => {
  for (const v of bodies.links_request_valid) {
    it(`parses links_request_valid ${v.name}`, () => {
      const m = new Members(parseJsonObject(utf8(v.body)));
      expect(parseLinks(m.array('links'))).toEqual(v.links.map(vectorLink));
    });

    it(`stores links_request_valid ${v.name} and answers it`, async () => {
      const a = await salmon();
      expect((await register(a)).status).toBe(201);
      const r = await putRaw(a.address, v.body, a);
      expect([r.status, r.body]).toEqual([200, {}]);
      expect(await linksOf(a.address)).toEqual(
        v.links.map(l => linkJson(vectorLink(l))),
      );
    });
  }

  const cases = [...bodies.links_request_invalid, links5BadEntry()];
  for (const v of cases) {
    it(`answers links_request_invalid ${v.name} with ${v.answer}`, async () => {
      const a = await salmon();
      expect((await register(a)).status).toBe(201);
      for (const as of [undefined, a]) {
        const r = await putRaw(a.address, v.body, as);
        expect([r.status, r.body.error]).toEqual([400, v.answer]);
      }
    });
  }
});

/** SPEC.md §9.5.12. */
function links5BadEntry() {
  const one = bodies.links_request_valid.find(v => v.name === 'one')!;
  const entry = one.body.slice('{"links": ['.length, -2);
  const bad = entry.replace(/"text": "[^"]*"/, '"text": 1');
  const list = [entry, entry, bad, entry, entry].join(', ');
  return {
    name: 'links_5_bad_entry',
    body: `{"links": [${list}]}`,
    answer: 'malformed_object',
  };
}

describe('PUT accounts/<address>/links (SPEC.md §9.5.12)', () => {
  it('replaces the links, keeps their order, and removes them with []', async () => {
    const a = await registered();
    const [x, y, z] = [
      await makeLink(a),
      await makeLink(a, {openpgp: new Uint8Array([7])}),
      await makeLink(a, {openpgp: new Uint8Array([9, 9])}),
    ];
    expect(await linksOf(a.address)).toEqual([]);
    expect(await put(a, [x, y])).toMatchObject({status: 200, body: {}});
    expect(await linksOf(a.address)).toEqual([linkJson(x), linkJson(y)]);
    expect((await put(a, [z, x])).status).toBe(200);
    expect(await linksOf(a.address)).toEqual([linkJson(z), linkJson(x)]);
    expect((await put(a, [])).status).toBe(200);
    expect(await linksOf(a.address)).toEqual([]);
    expect(await linkRows(a.address)).toBe(0);
  });

  it('checks the target, the body, the signature, then the links', async () => {
    const a = await registered();
    const b = await registered();
    const good = JSON.stringify({links: [linkJson(await makeLink(a))]});
    const bad = JSON.stringify({
      links: [linkJson(await makeLink(a, {context: 'shyake/v1/request'}))],
    });
    const five = links5BadEntry().body;
    const err = async (addr: string, body: string, as?: Account) =>
      (await putRaw(addr, body, as)).body.error;
    expect(await err('Salmon@eee.coffee', five, a)).toBe('address_invalid');
    expect(await err(a.address, '{"links": 1}')).toBe('bad_request');
    expect(await err(a.address, five)).toBe('malformed_object');
    expect(await err(a.address, good)).toBe('auth_failed');
    expect(await err(a.address, bad)).toBe('auth_failed');
    expect(await err(a.address, good, b)).toBe('auth_failed');
    expect(await err(a.address, bad, a)).toBe('malformed_object');
    const rec = await call('PUT', `accounts/${a.address}/links`, {
      as: a,
      key: 'recovery',
      body: JSON.parse(good),
    });
    expect(rec.body.error).toBe('auth_failed');
    expect((await putRaw(a.address, good, a)).status).toBe(200);
  });

  it('refuses a link that fails a check of §8.7 or §9.5.12', async () => {
    const a = await registered();
    const other = await newAccount();
    const cases: [string, Link][] = [
      ['another identity', await makeLink(a, {of: other})],
      ['another address', await makeLink(a, {address: `x_${a.address}`})],
      [
        'the request context',
        await makeLink(a, {context: 'shyake/v1/request'}),
      ],
      [
        'an empty OpenPGP signature',
        await makeLink(a, {openpgp: new Uint8Array(0)}),
      ],
      ['8193 bytes', await makeLink(a, {openpgp: new Uint8Array(8193)})],
      [
        'a lowercase OpenPGP fingerprint',
        await makeLink(a, {
          pgpFingerprint: 'ff29a175064d5761402623d22f4c81be457d8a04',
        }),
      ],
    ];
    const good = await makeLink(a);
    expect((await put(a, [good])).status).toBe(200);
    for (const [, l] of cases) {
      const r = await put(a, [good, l]);
      expect([r.status, r.body.error]).toEqual([400, 'malformed_object']);
    }
    const signatureShort = {...good, signature: good.signature.slice(1)};
    expect((await put(a, [signatureShort])).body.error).toBe(
      'malformed_object',
    );
    const keys = {...good, recoveryKey: other.recoveryKey};
    expect((await put(a, [keys])).body.error).toBe('malformed_object');
    expect(await linksOf(a.address)).toEqual([linkJson(good)]);
  });

  it('accepts 8192 bytes of OpenPGP signature and four links', async () => {
    const a = await registered();
    const l = await makeLink(a, {openpgp: new Uint8Array(8192).fill(0x88)});
    expect((await put(a, [l, l, l, l])).status).toBe(200);
    expect(await linksOf(a.address)).toHaveLength(4);
  });

  it('reads a body of up to 131072 bytes', async () => {
    const a = await registered();
    const body = (n: number) => {
      const s = '{"links": []}';
      return s.slice(0, -1) + ' '.repeat(n - s.length) + '}';
    };
    expect((await putRaw(a.address, body(131072), a)).status).toBe(200);
    const r = await putRaw(a.address, body(131073), a);
    expect([r.status, r.body.error]).toEqual([400, 'bad_request']);
    const e = await SELF.fetch(
      `https://${HOST}/_shyake/v1/accounts/${a.address}/endorsement`,
      {method: 'PUT', body: body(65537)},
    );
    expect(((await e.json()) as {error: string}).error).toBe('bad_request');
  });

  it('accepts a link to an old fingerprint, and keeps links through a replacement', async () => {
    const a = await registered();
    const kept = await makeLink(a);
    expect((await put(a, [kept])).status).toBe(200);
    const b = await replace(a);
    expect(await linksOf(a.address)).toEqual([linkJson(kept)]);
    expect((await put(a, [kept])).body.error).toBe('auth_failed');
    const old = await makeLink(a);
    const now = await makeLink(b);
    expect((await put(b, [old, now])).status).toBe(200);
    expect(await linksOf(b.address)).toEqual([linkJson(old), linkJson(now)]);
  });

  it('deletes the links of a destroyed account', async () => {
    const a = await registered();
    expect((await put(a, [await makeLink(a)])).status).toBe(200);
    expect(await linkRows(a.address)).toBe(1);
    const d = await call('DELETE', `accounts/${a.address}`, {
      as: a,
      key: 'recovery',
    });
    expect(d.status).toBe(200);
    expect(await linkRows(a.address)).toBe(0);
    expect((await put(a, [await makeLink(a)])).body.error).toBe(
      'account_destroyed',
    );
  });
});

async function fingerprintsOf(a: Account, old: Uint8Array[] = []) {
  return accountFingerprints(
    await fingerprint(a.identityKey, a.recoveryKey),
    old.map(oldFingerprint => ({oldFingerprint})),
  );
}

describe('links checked against other fingerprints than the stored ones', () => {
  it('stores them only for exactly the fingerprints of the account', async () => {
    const first = await registered();
    const a = await replace(first);
    const auth: Auth = {
      address: a.address,
      kind: 'identity',
      key: a.identityKey,
    };
    const l = await makeLink(a);
    const old = await fingerprint(first.identityKey, first.recoveryKey);
    const other = await newAccount();
    const wrong = [
      new Set<FingerprintHex>(),
      await fingerprintsOf(a),
      await fingerprintsOf(first),
      await fingerprintsOf(other, [old]),
      await fingerprintsOf(a, [old, new Uint8Array(32)]),
    ];
    for (const known of wrong) {
      expect(await inside(o => o.putLinks(auth, [l], known))).toEqual({
        error: 'internal_error',
      });
      expect(await linkRows(a.address)).toBe(0);
    }
    const right = await fingerprintsOf(a, [old]);
    expect(await inside(o => o.putLinks(auth, [l], right))).toEqual({
      ok: null,
    });
    expect(await linkRows(a.address)).toBe(1);
  });

  it('stores nothing when a key changes while the object hashes the keys', async () => {
    const a = await registered();
    const auth: Auth = {
      address: a.address,
      kind: 'identity',
      key: a.identityKey,
    };
    const l = await makeLink(a);
    const known = await fingerprintsOf(a);
    const r = await inside(o => {
      const pending = o.putLinks(auth, [l], known);
      o.sql.exec(
        'UPDATE accounts SET recovery_key = identity_key WHERE address = ?',
        a.address,
      );
      return pending;
    });
    expect(r).toEqual({error: 'internal_error'});
    expect(await linkRows(a.address)).toBe(0);
  });
});

describe('links and concurrent changes of the account', () => {
  it('stores nothing once the account is destroyed or replaced', async () => {
    const a = await registered();
    const l = await makeLink(a);
    const auth: Auth = {
      address: a.address,
      kind: 'identity',
      key: a.identityKey,
    };
    const known = await fingerprintsOf(a);
    await replace(a);
    expect(await inside(o => o.putLinks(auth, [l], known))).toEqual({
      error: 'auth_failed',
    });
    const b = await registered();
    const authB: Auth = {
      address: b.address,
      kind: 'identity',
      key: b.identityKey,
    };
    const lb = await makeLink(b);
    const knownB = await fingerprintsOf(b);
    await call('DELETE', `accounts/${b.address}`, {as: b, key: 'recovery'});
    expect(await inside(o => o.putLinks(authB, [lb], knownB))).toEqual({
      error: 'account_destroyed',
    });
    expect(await linkRows(a.address)).toBe(0);
    expect(await linkRows(b.address)).toBe(0);
  });

  it('leaves no links for an account destroyed during a PUT', async () => {
    for (let i = 0; i < 4; i++) {
      const a = await registered();
      const l = await makeLink(a);
      const [p, d] = await Promise.all([
        put(a, [l, l]),
        call('DELETE', `accounts/${a.address}`, {as: a, key: 'recovery'}),
      ]);
      expect(d.status).toBe(200);
      expect([200, 401, 410]).toContain(p.status);
      expect(await linkRows(a.address)).toBe(0);
    }
  });

  it('keeps only checked links when the identity is replaced during a PUT', async () => {
    for (let i = 0; i < 4; i++) {
      const a = await registered();
      const l = await makeLink(a);
      const [p, b] = await Promise.all([put(a, [l]), replace(a)]);
      const links = await linksOf(b.address);
      if (p.status === 200) expect(links).toEqual([linkJson(l)]);
      else expect([p.body.error, links]).toEqual(['auth_failed', []]);
    }
  });
});

describe('links and storage failures', () => {
  it('keeps the old links when a write fails halfway', async () => {
    const a = await registered();
    const old = await makeLink(a);
    expect((await put(a, [old])).status).toBe(200);
    await inside(o => {
      const exec = o.sql.exec.bind(o.sql);
      let n = 0;
      vi.spyOn(o.sql, 'exec').mockImplementation((q: string, ...args) => {
        if (q.includes('INSERT INTO links') && ++n === 2) {
          throw new Error('injected storage failure');
        }
        return exec(q, ...args);
      });
    });
    const l = await makeLink(a, {openpgp: new Uint8Array([5])});
    const r = await put(a, [l, l, l]);
    await inside(() => vi.restoreAllMocks());
    expect([r.status, r.body.error]).toEqual([500, 'internal_error']);
    expect(await linksOf(a.address)).toEqual([linkJson(old)]);
    expect(await linkRows(a.address)).toBe(1);
  });
});

async function exportBytes(): Promise<Uint8Array> {
  const res = await SELF.fetch(`https://${HOST}/_shyake-admin/export`, {
    headers: {authorization: `Bearer ${SECRET}`},
  });
  return new Uint8Array(await res.arrayBuffer());
}

async function importBytes(b: Uint8Array) {
  const res = await SELF.fetch(`https://${HOST}/_shyake-admin/import`, {
    method: 'POST',
    headers: {authorization: `Bearer ${SECRET}`},
    body: b,
  });
  return {status: res.status, body: (await res.json()) as {message?: string}};
}

async function exportOf(
  a: Account,
  links: Link[],
  statements: Uint8Array[] = [],
  replacedKeys: Uint8Array[] = [],
) {
  const rec: ExportRecord = {
    kind: 1,
    address: a.address,
    identityKey: a.identityKey,
    recoveryKey: a.recoveryKey,
    endorsement: await endorsement(a),
    statements,
    replacedKeys,
    links,
  };
  const before = concat(encodeHeader(HOST, BigInt(now())), encodeRecord(rec));
  return concat(
    before,
    encodeRecord({kind: 7, records: 1n, hash: await sha256(before)}),
  );
}

describe('links in the instance data export (SPEC.md §16.3)', () => {
  it('exports the links and imports them again', async () => {
    const a = await registered();
    const links = [
      await makeLink(a),
      await makeLink(a, {openpgp: new Uint8Array(8192).fill(1)}),
    ];
    expect((await put(a, links)).status).toBe(200);
    const exp = await exportBytes();
    await inside(o => o.wipe());
    expect(await linksOf(a.address)).toBeUndefined();
    const r = await importBytes(exp);
    expect(r.status).toBe(200);
    expect(await linksOf(a.address)).toEqual(links.map(linkJson));
    expect(await exportBytes()).toHaveLength(exp.length);
  });

  it('imports a link to an old fingerprint', async () => {
    await inside(o => o.wipe());
    const a = await newAccount();
    const b = await newAccount(a.address.split('@')[0]);
    const body = new Writer()
      .magic('SHYR')
      .ascii8(a.address)
      .bytes(await fingerprint(a.identityKey, a.recoveryKey))
      .bytes(b.identityKey)
      .bytes(b.recoveryKey)
      .u64(BigInt(now()))
      .finish();
    const st = concat(
      body,
      await sign(a.recovery.privateKey, 'shyake/v1/replace', body),
    );
    const links = [await makeLink(a), await makeLink(b)];
    const r = await importBytes(
      await exportOf(b, links, [st], [a.identityKey]),
    );
    expect(r.status).toBe(200);
    expect(await linksOf(b.address)).toEqual(links.map(linkJson));
  });

  it('rejects the whole export for five links or a link that fails', async () => {
    await inside(o => o.wipe());
    const a = await newAccount();
    const l = await makeLink(a);
    const cases = [
      [l, l, l, l, l],
      [l, await makeLink(a, {of: await newAccount()})],
      [await makeLink(a, {context: 'shyake/v1/request'})],
      [await makeLink(a, {openpgp: new Uint8Array(8193)})],
      [{...l, text: l.text.replace('LINK', 'LINKS')}],
    ];
    for (const links of cases) {
      const r = await importBytes(await exportOf(a, links));
      expect(r.status).toBe(400);
      expect(await linksOf(a.address)).toBeUndefined();
      expect(await linkRows(a.address)).toBe(0);
    }
    expect((await importBytes(await exportOf(a, [l, l, l, l]))).status).toBe(
      200,
    );
  });

  it('leaves nothing when storage fails while it writes links', async () => {
    await inside(o => o.wipe());
    const a = await newAccount();
    const l = await makeLink(a);
    const exp = await exportOf(a, [l, l]);
    await inside(o => {
      const exec = o.sql.exec.bind(o.sql);
      let n = 0;
      vi.spyOn(o.sql, 'exec').mockImplementation((q: string, ...args) => {
        if (q.includes('INSERT INTO links') && ++n === 2) {
          throw new Error('injected storage failure');
        }
        return exec(q, ...args);
      });
    });
    const r = await importBytes(exp);
    await inside(() => vi.restoreAllMocks());
    expect(r.status).toBe(400);
    const counts = await inside(o => ({
      accounts: o.sql.exec('SELECT count(*) AS n FROM accounts').one().n,
      links: o.sql.exec('SELECT count(*) AS n FROM links').one().n,
    }));
    expect(counts).toEqual({accounts: 0, links: 0});
    expect((await importBytes(exp)).status).toBe(200);
  });
});
