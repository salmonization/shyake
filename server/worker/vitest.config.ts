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
          SHYAKE_INVITES:
            '[{"code":"once","max_uses":1},{"code":"many","max_uses":1000}]',
          SHYAKE_RESERVED_LOCALS: 'admin',
          SHYAKE_POW_BITS: '16',
          SHYAKE_MAX_ENVELOPE_SIZE: '786432',
          SHYAKE_MAX_MAILBOX_BYTES: '4000000',
          SHYAKE_SENDER_SHARE_PERCENT: '100',
          SHYAKE_RATE_LIMIT: '0',
          SHYAKE_ACCOUNT_RATE_LIMIT: '150',
          SHYAKE_ADMIN_SECRET: 'test-secret-test-secret-test-secret-0',
        },
      },
    }),
  ],
  test: {testTimeout: 60_000},
});
