'use strict';

// Jest transformer for ESM-only dependencies under node_modules (currently
// jose v6, which ships no CommonJS build). ts-jest compiles our TypeScript to
// CJS, and Jest's own require(esm) path needs --experimental-vm-modules while
// also disabling jest.mock for the ESM target — so instead the few files that
// pass the transformIgnorePatterns allow-list are compiled to CJS here with
// the repo's esbuild. Anything outside that allow-list is returned untouched
// (Jest never calls this for ignored paths anyway).
const { sep } = require('node:path');
const { transformSync } = require('esbuild');

const ESM_ONLY_PACKAGES = [`${sep}node_modules${sep}jose${sep}`];

module.exports = {
  process(sourceText, sourcePath) {
    if (!ESM_ONLY_PACKAGES.some((segment) => sourcePath.includes(segment))) {
      return { code: sourceText };
    }
    const result = transformSync(sourceText, {
      loader: 'js',
      format: 'cjs',
      target: 'node24',
      sourcefile: sourcePath,
      sourcemap: 'inline',
    });
    return { code: result.code };
  },
};
