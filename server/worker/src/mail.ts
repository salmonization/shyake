import {Envelope, decodeEnvelope, mailIdOf} from './objects';

declare const hashed: unique symbol;
declare const checked: unique symbol;

/** SPEC.md §4.1.7. */
export interface HashedEnvelope {
  readonly mailId: Uint8Array;
  readonly envelope: Uint8Array;
  readonly [hashed]: true;
}

/** SPEC.md §6.5. */
export interface Mail {
  readonly mailId: Uint8Array;
  readonly envelope: Uint8Array;
  readonly sender: string;
  readonly recipient: string;
  readonly createdAt: number;
  readonly [checked]: true;
}

export async function hashEnvelope(
  envelope: Uint8Array,
): Promise<HashedEnvelope> {
  return {mailId: await mailIdOf(envelope), envelope} as HashedEnvelope;
}

export function checkEnvelope(h: HashedEnvelope): {e: Envelope; mail: Mail} {
  const e = decodeEnvelope(h.envelope);
  const mail = {
    mailId: h.mailId,
    envelope: h.envelope,
    sender: e.sender,
    recipient: e.recipient,
    createdAt: Number(e.createdAt),
  } as Mail;
  return {e, mail};
}
