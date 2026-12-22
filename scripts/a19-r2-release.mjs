import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { scopeDigest } from './autonomy-auth.mjs';

// Keep the runtime and its local imports identical across the two repositories.
const runtimeFiles = [
  'a19-merge-simulation.mjs', 'a19-r2-claims.mjs', 'a19-r2-control.mjs',
  'a19-r2-evidence.mjs', 'a19-r2-github.mjs', 'a19-r2-release.mjs',
  'a19-r2-runner-context.mjs', 'a19-r2-runner.mjs', 'a19-r2.mjs',
  'autonomy-auth.mjs', 'autonomy-owner-control.mjs',
  'dev-004/dispatcher.mjs', 'dev-004/git-pilot-store.mjs', 'dev-004/github-pilot-app.mjs',
  'dev-004/github-pilot-observer.mjs', 'dev-004/github-pilot-transport.mjs',
  'dev-004/pilot-gateway.mjs',
];

export async function a19ReleaseFiles(baseSha, profile, read = readFile) {
  // Git may check these text files out with CRLF on Windows. Preserve every
  // other byte, including the BOM, whitespace and final newline.
  const digest = async path => {
    const bytes = await read(new URL(path, import.meta.url));
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    return createHash('sha256').update(text.replaceAll('\r\n', '\n')).digest('hex');
  };
  const files = await Promise.all(runtimeFiles.map(async path => [path, await digest(path)]));
  return {
    baseSha,
    runtimeDigest: scopeDigest(Object.fromEntries(files)),
    workflowDigest: await digest('../.github/workflows/' + profile.workflow),
    ciWorkflowDigest: await digest('../.github/workflows/' + profile.ci),
  };
}

export async function a19EffectiveRulesDigest(get, baseRef, { claimBranch, controlBranch }) {
  const branches = [baseRef, claimBranch, controlBranch];
  const entries = await Promise.all(branches.map(async branch => {
    const rules = await get('/rules/branches/' + encodeURIComponent(branch));
    if (!Array.isArray(rules) || !rules.length || rules.length >= 100) {
      throw new Error('Incomplete A19 rules');
    }
    return [branch, rules.map(scopeDigest).sort()];
  }));
  return scopeDigest(Object.fromEntries(entries));
}
