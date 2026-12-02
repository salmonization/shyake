import gts from 'gts';
import globals from 'globals';

export default [
  {ignores: ['node_modules/', '.wrangler/', 'dist/']},
  ...gts,
  {files: ['scripts/**'], languageOptions: {globals: globals.node}},
];
