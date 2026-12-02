import {env} from 'cloudflare:test';
import {describe, expect, it} from 'vitest';

import burnVectors from '../../../conformance/vectors/burn.json';
import endorsementVectors from '../../../conformance/vectors/endorsement.json';
import envelopeVectors from '../../../conformance/vectors/envelope.json';
import keysVectors from '../../../conformance/vectors/keys.json';
import {WorkerEnv} from '../src/config';
import {ShyakeInstance} from '../src/do/instance';
import {decodeBurnStatement} from '../src/object/burn';
import {decodeHex, encodeHex} from '../src/object/bytes';
import {decodeEndorsement} from '../src/object/endorsement';
import {computeMailId, decodeEnvelope} from '../src/object/envelope';
import {computeFingerprint} from '../src/object/fingerprint';

const typedEnv = env as unknown as WorkerEnv;

function getStub(name: string): DurableObjectStub<ShyakeInstance> {
  return typedEnv.INSTANCE.get(
    typedEnv.INSTANCE.idFromName(name),
  ) as DurableObjectStub<ShyakeInstance>;
}

function dsaKey(name: string): Uint8Array {
  const found = keysVectors.ml_dsa_87.find(k => k.name === name);
  if (!found) {
    throw new Error(`missing key ${name}`);
  }
  return decodeHex(found.public_key);
}

describe('Durable Object concurrency, transactions, and long-polling', () => {
  it('handles concurrent registration of the same address atomically', async () => {
    const stub = getStub('conc-register-same');
    const id1 = dsaKey('salmon_identity');
    const rec1 = dsaKey('salmon_recovery');
    const fp1 = await computeFingerprint(id1, rec1);
    const id2 = dsaKey('flat_white_identity');
    const rec2 = dsaKey('flat_white_recovery');
    const fp2 = await computeFingerprint(id2, rec2);
    const end = decodeHex(endorsementVectors.valid[0]!.encoded);
    const nowSec = 1764300100;

    // 5 concurrent registrations with different identities: exactly 1 succeeds.
    const results = await Promise.all([
      stub.registerAccount({
        address: 'salmon@eee.coffee',
        identityKey: id1,
        recoveryKey: rec1,
        fingerprint: fp1,
        endorsement: end,
        endorsementNotBefore: '1764300000',
        registration: 'open',
        isReservedLocal: false,
        inviteCode: null,
        inviteConfig: null,
        nowSec,
      }),
      ...Array.from({length: 4}, (_, i) =>
        stub.registerAccount({
          address: 'salmon@eee.coffee',
          identityKey: id2,
          recoveryKey: rec2,
          fingerprint: i === 0 ? fp2 : fp2.map((b, j) => (j === 0 ? b ^ i : b)),
          endorsement: end,
          endorsementNotBefore: '1764300000',
          registration: 'open',
          isReservedLocal: false,
          inviteCode: null,
          inviteConfig: null,
          nowSec,
        }),
      ),
    ]);

    const okCount = results.filter(r => r.ok).length;
    const takenCount = results.filter(
      r => !r.ok && r.code === 'address_taken',
    ).length;
    expect(okCount).toBe(1);
    expect(takenCount).toBe(4);

    // Concurrent idempotent retries with the winning fingerprint all succeed.
    const pub = await stub.getAccountPublic('salmon@eee.coffee');
    expect(pub.status).toBe('active');
    if (pub.status === 'active') {
      const winnerFp = await computeFingerprint(
        pub.identityKey,
        pub.recoveryKey,
      );
      const retries = await Promise.all(
        Array.from({length: 5}, () =>
          stub.registerAccount({
            address: 'salmon@eee.coffee',
            identityKey: pub.identityKey,
            recoveryKey: pub.recoveryKey,
            fingerprint: winnerFp,
            endorsement: end,
            endorsementNotBefore: '1764300000',
            registration: 'closed',
            isReservedLocal: false,
            inviteCode: null,
            inviteConfig: null,
            nowSec,
          }),
        ),
      );
      expect(retries.every(r => r.ok)).toBe(true);
    }
  });

  it('prevents concurrent overuse of a one-time invite code', async () => {
    const stub = getStub('conc-invite-once');
    const id = dsaKey('salmon_identity');
    const rec = dsaKey('salmon_recovery');
    const fp = await computeFingerprint(id, rec);
    const end = decodeHex(endorsementVectors.valid[0]!.encoded);
    const inviteConfig = {code: 'once-only', maxUses: 1, expiresAt: 0};

    const results = await Promise.all(
      ['user_a', 'user_b', 'user_c', 'user_d', 'user_e'].map(local =>
        stub.registerAccount({
          address: `${local}@eee.coffee`,
          identityKey: id,
          recoveryKey: rec,
          fingerprint: fp,
          endorsement: end,
          endorsementNotBefore: '1764300000',
          registration: 'invite',
          isReservedLocal: false,
          inviteCode: 'once-only',
          inviteConfig,
          nowSec: 1764300100,
        }),
      ),
    );

    expect(results.filter(r => r.ok).length).toBe(1);
    expect(
      results.filter(r => !r.ok && r.code === 'invite_invalid').length,
    ).toBe(4);
  });

  it('only replaces endorsements with strictly greater not_before under concurrency', async () => {
    const stub = getStub('conc-endorsement');
    const id = dsaKey('salmon_identity');
    const rec = dsaKey('salmon_recovery');
    const fp = await computeFingerprint(id, rec);
    const baseEnd = decodeHex(endorsementVectors.valid[0]!.encoded);

    const reg = await stub.registerAccount({
      address: 'salmon@eee.coffee',
      identityKey: id,
      recoveryKey: rec,
      fingerprint: fp,
      endorsement: baseEnd,
      endorsementNotBefore: '1000',
      registration: 'open',
      isReservedLocal: false,
      inviteCode: null,
      inviteConfig: null,
      nowSec: 1000,
    });
    expect(reg.ok).toBe(true);

    // Concurrent updates with distinct markers and out-of-order not_before.
    const updates = [1500, 3000, 2000, 3000, 900, 2500].map(nb => {
      const marker = baseEnd.slice();
      marker[marker.byteLength - 1] = nb & 0xff;
      marker[marker.byteLength - 2] = (nb >> 8) & 0xff;
      return stub.updateEndorsement({
        address: 'salmon@eee.coffee',
        expectedIdentityKey: id,
        endorsement: marker,
        notBefore: String(nb),
      });
    });

    const results = await Promise.all(updates);
    expect(results.every(r => r.ok)).toBe(true);

    const pub = await stub.getAccountPublic('salmon@eee.coffee');
    expect(pub.status).toBe('active');
    if (pub.status === 'active') {
      const last = pub.endorsement[pub.endorsement.byteLength - 1]!;
      const prev = pub.endorsement[pub.endorsement.byteLength - 2]!;
      const storedTag = (prev << 8) | last;
      expect(storedTag).toBe(3000);
    }
  });

  it('keeps state consistent when delivery and burn race concurrently', async () => {
    const stub = getStub('conc-deliver-burn');
    const id = dsaKey('salmon_identity');
    const rec = dsaKey('salmon_recovery');
    const fp = await computeFingerprint(id, rec);
    const end = decodeHex(endorsementVectors.valid[0]!.encoded);
    const envRaw = decodeHex(envelopeVectors.valid[0]!.envelope);
    const envDec = decodeEnvelope(envRaw);
    const mailIdHex = encodeHex(await computeMailId(envRaw));
    const burnRaw = decodeHex(burnVectors.valid[0]!.encoded);
    const burnDec = decodeBurnStatement(burnRaw);

    await stub.registerAccount({
      address: envDec.sender,
      identityKey: id,
      recoveryKey: rec,
      fingerprint: fp,
      endorsement: end,
      endorsementNotBefore: '1000',
      registration: 'open',
      isReservedLocal: false,
      inviteCode: null,
      inviteConfig: null,
      nowSec: 1764300000,
    });

    // Deliver first, then race burnLocal against concurrent retry deliveries.
    const first = await stub.commitRemoteSent({
      mailIdHex,
      sender: envDec.sender,
      recipient: envDec.recipient,
      createdAt: envDec.createdAt.toString(10),
      envelopeBytes: envRaw,
      nowSec: 1764300001,
    });
    expect(first.ok).toBe(true);

    const [burnRes, ...deliveries] = await Promise.all([
      stub.burnLocal({
        mailIdHex: encodeHex(burnDec.mailId),
        actor: burnDec.actor,
        statementBytes: burnRaw,
        ownHost: 'eee.coffee',
        nowSec: 1764300002,
      }),
      ...Array.from({length: 4}, () =>
        stub.commitRemoteSent({
          mailIdHex,
          sender: envDec.sender,
          recipient: envDec.recipient,
          createdAt: envDec.createdAt.toString(10),
          envelopeBytes: envRaw,
          nowSec: 1764300002,
        }),
      ),
    ]);
    expect(burnRes.ok).toBe(true);

    // After burn finishes, any subsequent delivery MUST fail with burned, and
    // the mail MUST NOT be present in mailbox.
    const afterBurn = await stub.commitRemoteSent({
      mailIdHex,
      sender: envDec.sender,
      recipient: envDec.recipient,
      createdAt: envDec.createdAt.toString(10),
      envelopeBytes: envRaw,
      nowSec: 1764300003,
    });
    expect(afterBurn.ok).toBe(false);
    if (!afterBurn.ok) {
      expect(afterBurn.code).toBe('burned');
    }

    const fetchMail = await stub.getMail({
      address: envDec.sender,
      mailIdHex,
    });
    expect(fetchMail.ok).toBe(false);
    if (!fetchMail.ok) {
      expect(fetchMail.code).toBe('mail_not_found');
    }
    void deliveries;
  });

  it('enforces mailbox quota atomically with no check-then-write race', async () => {
    const stub = getStub('conc-quota');
    const id = dsaKey('salmon_identity');
    const rec = dsaKey('salmon_recovery');
    const fp = await computeFingerprint(id, rec);
    const end = decodeHex(endorsementVectors.valid[0]!.encoded);
    const envRaw = decodeHex(envelopeVectors.valid[0]!.envelope);

    await stub.registerAccount({
      address: 'salmon@eee.coffee',
      identityKey: id,
      recoveryKey: rec,
      fingerprint: fp,
      endorsement: end,
      endorsementNotBefore: '1000',
      registration: 'open',
      isReservedLocal: false,
      inviteCode: null,
      inviteConfig: null,
      nowSec: 1764300000,
    });

    // Quota fits exactly 1 envelope (envRaw is ~9 KiB; 12000 fits 1, rejects 2).
    const maxMailboxBytes = envRaw.byteLength + 1024;
    const deliveries = await Promise.all(
      [1, 2, 3, 4, 5].map(i =>
        stub.commitRelay({
          mailIdHex: `${String(i).padStart(2, '0')}${'ab'.repeat(31)}`,
          sender: 'flat_white@shyake-latte.workers.dev',
          senderHost: 'shyake-latte.workers.dev',
          recipient: 'salmon@eee.coffee',
          createdAt: '1764300000',
          envelopeBytes: envRaw,
          maxMailboxBytes,
          nowSec: 1764300001,
        }),
      ),
    );

    expect(deliveries.filter(r => r.ok).length).toBe(1);
    expect(
      deliveries.filter(r => !r.ok && r.code === 'mailbox_full').length,
    ).toBe(4);
  });

  it('wakes long-poll GET mail promptly on delivery without missing wakeups', async () => {
    const stub = getStub('conc-longpoll');
    const id = dsaKey('salmon_identity');
    const rec = dsaKey('salmon_recovery');
    const fp = await computeFingerprint(id, rec);
    const end = decodeHex(endorsementVectors.valid[0]!.encoded);
    const envRaw = decodeHex(envelopeVectors.valid[0]!.envelope);

    await stub.registerAccount({
      address: 'salmon@eee.coffee',
      identityKey: id,
      recoveryKey: rec,
      fingerprint: fp,
      endorsement: end,
      endorsementNotBefore: '1000',
      registration: 'open',
      isReservedLocal: false,
      inviteCode: null,
      inviteConfig: null,
      nowSec: 1764300000,
    });

    const initial = await stub.listMail({
      address: 'salmon@eee.coffee',
      folder: 1,
      after: null,
      limit: 10,
      waitSec: 0,
    });
    expect(initial.ok).toBe(true);
    if (!initial.ok) {
      return;
    }
    expect(initial.value.entries).toHaveLength(0);

    const startMs = Date.now();
    const waitPromise = stub.listMail({
      address: 'salmon@eee.coffee',
      folder: 1,
      after: initial.value.cursor,
      limit: 10,
      waitSec: 5,
    });

    // Deliver after 50 ms while the long-poll waiter is parked.
    await new Promise(r => setTimeout(r, 50));
    const mailIdHex = 'cc'.repeat(32);
    const delivered = await stub.commitRelay({
      mailIdHex,
      sender: 'flat_white@shyake-latte.workers.dev',
      senderHost: 'shyake-latte.workers.dev',
      recipient: 'salmon@eee.coffee',
      createdAt: '1764300000',
      envelopeBytes: envRaw,
      maxMailboxBytes: 1024 * 1024,
      nowSec: 1764300005,
    });
    expect(delivered.ok).toBe(true);

    const woken = await waitPromise;
    const elapsedMs = Date.now() - startMs;
    expect(elapsedMs).toBeLessThan(2000);
    expect(woken.ok).toBe(true);
    if (woken.ok) {
      expect(woken.value.entries).toHaveLength(1);
      expect(woken.value.entries[0]!.mail_id).toBe(mailIdHex);
    }
  });

  it('rejects import into non-empty storage and leaves storage empty on invalid import', async () => {
    const emptyStub = getStub('conc-import-empty');
    const badImport = await emptyStub.importInstance(
      new Uint8Array([0x53, 0x48, 0x59, 0x49, 0x01, 0xff]),
      'eee.coffee',
    );
    expect(badImport.ok).toBe(false);

    // Export from emptyStub confirms it is still completely empty.
    const expEmpty = await emptyStub.exportInstance('eee.coffee', 1764300000);
    expect(expEmpty.ok).toBe(true);

    // Populate a source instance, export it, and import into emptyStub.
    const srcStub = getStub('conc-export-src');
    const id = dsaKey('salmon_identity');
    const rec = dsaKey('salmon_recovery');
    const fp = await computeFingerprint(id, rec);
    const endRaw = decodeHex(endorsementVectors.valid[0]!.encoded);
    const endDec = decodeEndorsement(endRaw);
    await srcStub.registerAccount({
      address: 'salmon@eee.coffee',
      identityKey: id,
      recoveryKey: rec,
      fingerprint: fp,
      endorsement: endRaw,
      endorsementNotBefore: endDec.notBefore.toString(10),
      registration: 'open',
      isReservedLocal: false,
      inviteCode: null,
      inviteConfig: null,
      nowSec: 1764300000,
    });
    const oldList = await srcStub.listMail({
      address: 'salmon@eee.coffee',
      folder: 1,
      after: null,
      limit: 10,
      waitSec: 0,
    });
    expect(oldList.ok).toBe(true);

    const exported = await srcStub.exportInstance('eee.coffee', 1764300100);
    expect(exported.ok).toBe(true);
    if (!exported.ok) {
      return;
    }

    const imported = await emptyStub.importInstance(
      exported.data,
      'eee.coffee',
    );
    expect(imported.ok).toBe(true);

    // Importing a second time into now non-empty storage must fail with 409.
    const secondImport = await emptyStub.importInstance(
      exported.data,
      'eee.coffee',
    );
    expect(secondImport.ok).toBe(false);
    if (!secondImport.ok) {
      expect(secondImport.status).toBe(409);
    }

    // Old cursor from before import MUST be rejected with 400 bad_request (§9.5.8).
    if (oldList.ok) {
      const stale = await emptyStub.listMail({
        address: 'salmon@eee.coffee',
        folder: 1,
        after: oldList.value.cursor,
        limit: 10,
        waitSec: 0,
      });
      expect(stale.ok).toBe(false);
      if (!stale.ok) {
        expect(stale.code).toBe('bad_request');
      }
    }
  });
});
