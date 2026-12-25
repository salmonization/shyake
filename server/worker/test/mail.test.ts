import {describe, expect, expectTypeOf, it} from 'vitest';
import {DecodeError, toHex} from '../src/bytes';
import {FingerprintHex, sha256} from '../src/crypto';
import {HashedEnvelope, Mail, checkEnvelope, hashEnvelope} from '../src/mail';
import {HOST, envelope, newAccount, now} from './helpers';

describe('checkEnvelope', () => {
  it('gives a Mail whose fields are those of the envelope', async () => {
    const a = await newAccount();
    const t = now();
    const raw = await envelope(a, `flat_white@${HOST}`, t);
    const {mail} = checkEnvelope(await hashEnvelope(raw));
    expect(toHex(mail.mailId)).toBe(toHex(await sha256(raw)));
    expect(mail).toMatchObject({
      envelope: raw,
      sender: a.address,
      recipient: `flat_white@${HOST}`,
      createdAt: t,
    });
  });

  it('gives none for an envelope that does not decode', async () => {
    const raw = await envelope(await newAccount(), `flat_white@${HOST}`);
    const cut = await hashEnvelope(raw.subarray(0, raw.length - 1));
    expect(() => checkEnvelope(cut)).toThrow(DecodeError);
  });
});

describe('branded types', () => {
  it('take no value that was not checked', () => {
    expectTypeOf<{
      mailId: Uint8Array;
      envelope: Uint8Array;
      sender: string;
      recipient: string;
      createdAt: number;
    }>().not.toExtend<Mail>();
    expectTypeOf<{
      mailId: Uint8Array;
      envelope: Uint8Array;
    }>().not.toExtend<HashedEnvelope>();
    expectTypeOf<HashedEnvelope>().not.toExtend<Mail>();
    expectTypeOf<string>().not.toExtend<FingerprintHex>();
  });
});
