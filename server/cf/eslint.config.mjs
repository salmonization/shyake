import gts from 'gts';

export default [
  {ignores: ['node_modules/', '.wrangler/', 'worker-configuration.d.ts']},
  ...gts,
];
