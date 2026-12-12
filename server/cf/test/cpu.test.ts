import {expect, it} from 'vitest';
import {Writer, concat, fromBase64url, toBase64url, utf8} from '../src/bytes';
import {fingerprint, sha256, verify} from '../src/crypto';
import {DecodedRecord} from '../src/exportfmt';
import {parseIdentity} from '../src/identity';
import {Members, parseJsonObject} from '../src/json';
import {
  decodeEndorsement,
  decodeEnvelope,
  decodeReplacement,
  verifyEndorsement,
  verifyEnvelope,
} from '../src/objects';
import {powValid, requestSigningBytes} from '../src/protocol';
import {checkChain} from '../src/store';
import {Account, endorsement, newAccount, now, sign} from './helpers';

const results: string[] = [];

function bench(name: string, fn: () => Promise<unknown>) {
  return async () => {
    const times: number[] = [];
    for (let i = 0; i < 12; i++) {
      const t = performance.now();
      await fn();
      times.push(performance.now() - t);
    }
    const first = times[0];
    const rest = times.slice(2).sort((a, b) => a - b);
    const line =
      `${name}: first ${first.toFixed(2)} ms, median ` +
      `${rest[rest.length >> 1].toFixed(2)} ms, max ${rest[rest.length - 1].toFixed(2)} ms`;
    results.push(line);
    console.log(line);
  };
}

async function bigEnvelope(a: Account, size: number): Promise<Uint8Array> {
  const header = new Writer()
    .magic('SHYE')
    .ascii8(a.address)
    .ascii8('flat_white@shyake-latte.workers.dev')
    .u64(BigInt(now()))
    .bytes(new Uint8Array(2 * 1624))
    .finish();
  let p = size - header.length - 4 - 4627 - 16;
  while (p > 1024 && (p & (p - 1)) !== 0) p--;
  const body = concat(
    header,
    new Writer().var32(new Uint8Array(p + 16)).finish(),
  );
  const sig = await sign(a.identity.privateKey, 'shyake/v1/envelope', body);
  return concat(body, sig);
}

/** An account with a chain of 64 replacement statements (SPEC.md §8.4). */
async function chain64() {
  const steps = [await newAccount('salmon')];
  for (let i = 0; i < 64; i++) steps.push(await newAccount('salmon'));
  const statements: Uint8Array[] = [];
  for (let i = 1; i <= 64; i++) {
    const prev = steps[i - 1];
    const body = new Writer()
      .magic('SHYR')
      .ascii8(prev.address)
      .bytes(await fingerprint(prev.identityKey, prev.recoveryKey))
      .bytes(steps[i].identityKey)
      .bytes(steps[i].recoveryKey)
      .u64(BigInt(now()))
      .finish();
    const sig = await sign(prev.recovery.privateKey, 'shyake/v1/replace', body);
    statements.push(concat(body, sig));
  }
  return {steps, statements, last: steps[64]};
}

it('measures the CPU of the heaviest paths', async () => {
  const a = await newAccount('salmon');
  const env = await bigEnvelope(a, 786432);
  const reqBody = utf8(JSON.stringify({envelope: toBase64url(env)}));
  const reqSig = await sign(
    a.identity.privateKey,
    'shyake/v1/request',
    reqBody,
  );

  await bench('POST mail, 768 KiB envelope (Worker)', async () => {
    const m = new Members(parseJsonObject(reqBody));
    const raw = fromBase64url(m.string('envelope'))!;
    const id = await sha256(raw);
    await powValid(id, new Uint8Array(16), 16);
    const signed = requestSigningBytes({
      method: 'POST',
      host: 'eee.coffee',
      path: 'mail',
      address: a.address,
      key: 'identity',
      time: BigInt(now()),
      bodyHash: await sha256(reqBody),
    });
    await verify(a.identityKey, signed, reqSig, 'shyake/v1/request');
    decodeEnvelope(raw);
    JSON.stringify({envelope: toBase64url(raw), pow: 'AAAAAAAAAAAAAAAAAAAAAA'});
  })();

  await bench('envelope signature, 768 KiB (Durable Object)', async () => {
    expect(await verifyEnvelope(decodeEnvelope(env), a.identityKey)).toBe(true);
  })();

  const {statements, last} = await chain64();
  const end = await endorsement(last);
  const identityAnswer = utf8(
    JSON.stringify({
      address: last.address,
      identity_key: toBase64url(last.identityKey),
      recovery_key: toBase64url(last.recoveryKey),
      endorsement: toBase64url(end),
      replacements: statements.map(toBase64url),
      links: [],
      instance: {
        protocol: 1,
        host: 'eee.coffee',
        registration: 'open',
        federation: 'open',
        max_envelope_size: 786432,
        pow_bits: 22,
      },
    }),
  );
  await bench('POST relay, 768 KiB, 64 statements (Worker)', async () => {
    const m = new Members(parseJsonObject(reqBody));
    const raw = fromBase64url(m.string('envelope'))!;
    await powValid(await sha256(raw), new Uint8Array(16), 16);
    decodeEnvelope(raw);
    parseIdentity(identityAnswer, last.address);
  })();

  await bench('POST replacement, three signatures (Worker)', async () => {
    const s = decodeReplacement(statements[63]);
    const fp = await fingerprint(s.newIdentityKey, s.newRecoveryKey);
    await verify(
      last.recoveryKey,
      fp,
      new Uint8Array(4627),
      'shyake/v1/request',
    );
    await verify(last.recoveryKey, s.signed, s.signature, 'shyake/v1/replace');
    await verifyEndorsement(decodeEndorsement(end), s.newIdentityKey);
  })();

  const record = {
    kind: 1,
    address: last.address,
    identityKey: last.identityKey,
    recoveryKey: last.recoveryKey,
    endorsement: end,
    statements,
    replacedKeys: [],
    endorsementObj: decodeEndorsement(end),
    statementObjs: statements.map(decodeReplacement),
  } as unknown as Extract<DecodedRecord, {kind: 1}>;
  record.replacedKeys = [
    (await newAccount()).identityKey,
    ...record.statementObjs.slice(0, 63).map(s => s.newIdentityKey),
  ];
  await bench(
    'import one account with 64 statements (Durable Object)',
    async () => {
      await verifyEndorsement(record.endorsementObj, record.identityKey);
      await checkChain(record);
    },
  )();

  expect(results).toHaveLength(5);
});
