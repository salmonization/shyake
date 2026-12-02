import {DurableObject} from 'cloudflare:workers';

/** Placeholder Durable Object replaced in Milestone 2. */
export class ShyakeInstance extends DurableObject {}

export default {
  async fetch(): Promise<Response> {
    return new Response('{}', {
      status: 200,
      headers: {'content-type': 'application/json'},
    });
  },
};
