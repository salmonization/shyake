import gtsConfig from 'gts';

export default [
  {
    ignores: ['node_modules/**', '.wrangler/**', 'dist/**'],
  },
  ...gtsConfig,
  {
    files: ['eslint.config.mjs', 'vitest.config.ts'],
    rules: {
      'n/no-unpublished-import': 'off',
    },
  },
  {
    files: ['test/**/*.ts'],
    rules: {
      'n/no-unpublished-import': 'off',
    },
  },
];
