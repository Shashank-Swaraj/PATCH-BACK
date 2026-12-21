import { parse } from '@babel/parser';

/** Parse JavaScript or TypeScript source, choosing parser plugins from the file extension. */
export function parseSource(code, filename = 'input.js') {
  const ext = (/\.[^./\\]+$/.exec(filename)?.[0] ?? '.js').toLowerCase();
  const plugins = [];
  if (ext === '.ts' || ext === '.mts' || ext === '.cts') plugins.push('typescript');
  else if (ext === '.tsx') plugins.push('typescript', 'jsx');
  else plugins.push('jsx');

  return parse(code, {
    sourceType: 'unambiguous',
    allowReturnOutsideFunction: true,
    allowAwaitOutsideFunction: true,
    allowImportExportEverywhere: true,
    errorRecovery: false,
    plugins,
  });
}

export const SOURCE_EXTENSIONS = ['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx'];
