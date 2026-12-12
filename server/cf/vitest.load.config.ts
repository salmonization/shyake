import {cloudflareTest} from '@cloudflare/vitest-plugin';
import {defineConfig} from 'vitest/config';

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: {configPath: './wrangler.jsonc'},
      miniflare: {
        bindings: {
          SHYAKE_HOST: 'eee.coffee',
          SHYAKE_REGISTRATION: 'invite',
          SHYAKE_INVITES: '[{"code":"many","max_uses":1000}]',
          SHYAKE_POW_BITS: '16',
          SHYAKE_RATE_LIMIT: '0',
          SHYAKE_ACCOUNT_RATE_LIMIT: '0',
          SHYAKE_NOTIFY_CHANNELS: '1000',
        },
      },
    }),
  ],
  test: {include: ['test/load/*.load-test.ts'], testTimeout: 600_000},
});
