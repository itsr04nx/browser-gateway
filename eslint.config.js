import tseslint from 'typescript-eslint';
// src/pages/*.legacy.ts are verbatim legacy scripts (@ts-nocheck); lint
// new typed code, shrink legacy files by extracting typed modules.
export default tseslint.config(
  { ignores: ['src/pages/*.legacy.ts'] },
  { files: ['src/**/*.{ts,tsx}'], extends: [...tseslint.configs.recommended], rules: { '@typescript-eslint/no-explicit-any': 'off' } },
);
