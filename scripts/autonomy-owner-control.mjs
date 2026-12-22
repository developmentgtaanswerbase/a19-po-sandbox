import { createHash, verify } from 'node:crypto';
import { encodeCommand, scopeDigest } from './autonomy-auth.mjs';

const actors = new Set(['a01', 'a03', 'a04', 'editorial-chain']);

function scopePaths(actor) {
  if (actor === undefined) return {scope: 'state/a03-scope.json', control: 'state/aut-002-control.json'};
  if (!actors.has(actor)) throw new Error('invalid control actor');
  return {scope: `state/${actor}-scope.json`, control: `state/${actor}-control.json`};
}

// Read each trusted control file at the same immutable revision.
export async function controlSnapshot(get, branch = 'automation/aut-002-control') {
  if (!/^[a-z0-9-]+(?:\/[a-z0-9-]+)*$/.test(branch)) throw new Error('invalid control branch');
  const ref = await get('/git/ref/heads/' + branch);
  const sha = ref?.object?.sha;
  if (ref?.ref !== 'refs/heads/' + branch || ref?.object?.type !== 'commit' || !/^[a-f0-9]{40}$/.test(sha ?? '')) {
    throw new Error('unavailable control ref');
  }
  return async (path, maxBytes) => {
    if (!/^state\/[a-z0-9-]+\.json$/.test(path) || !Number.isSafeInteger(maxBytes) || maxBytes < 1) throw new Error('invalid control path');
    const file = await get(`/contents/${path}?ref=${sha}`);
    if (file?.type !== 'file' || file.path !== path || file.encoding !== 'base64' ||
        typeof file.content !== 'string' || !/^[a-f0-9]{40}$/.test(file.sha ?? '')) throw new Error('unavailable control file');
    const base64 = file.content.replace(/\n/g, '');
    if (base64.length > 4 * Math.ceil(maxBytes / 3)) throw new Error('oversized control file');
    const bytes = Buffer.from(base64, 'base64');
    if (bytes.length > maxBytes || bytes.toString('base64') !== base64) throw new Error('invalid control file');
    const hash = createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
    if (hash !== file.sha) throw new Error('mismatched control blob');
    return JSON.parse(bytes.toString('utf8'));
  };
}

// Read-only GitHub source for a PO-signed control record. Ref protection and
// exclusive ownership remain GitHub configuration requirements, not code proofs.
function controlReader({fetch, getToken, owner, repo, repositoryId, ownerKey}) {
  const name=/^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$/;
  if(typeof fetch!=='function'||typeof getToken!=='function'||!name.test(owner??'')||!name.test(repo??'')||!Number.isSafeInteger(repositoryId)||repositoryId<=0||ownerKey?.type!=='public'||ownerKey.asymmetricKeyType!=='ed25519') throw new Error('invalid control source');
  const base=`https://api.github.com/repos/${owner}/${repo}`;
  async function get(path){
    const token=await getToken(); if(typeof token!=='string'||!token||/\s/.test(token))throw new Error('unavailable');
    const response=await fetch(base+path,{method:'GET',headers:{Authorization:`Bearer ${token}`,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'gta-answerbase-control'},redirect:'error',signal:AbortSignal.timeout(10000)});
    if(response?.status!==200)throw new Error('unavailable'); return response.json();
  }
  return async () => {
    if ((await get(''))?.id !== repositoryId) throw new Error('wrong control repository');
    return controlSnapshot(get);
  };
}

export function signedRecord(file, ownerKey) {
  const {record, signature} = file ?? {};
  if (!record || typeof record.stop !== 'boolean' || !Number.isSafeInteger(record.sequence) || record.sequence < 1 ||
      !Number.isSafeInteger(record.notBefore) || !Number.isSafeInteger(record.expiresAt) || record.notBefore >= record.expiresAt ||
      typeof signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(signature)) throw new Error('invalid control record');
  const bytes = encodeCommand(record), sig = Buffer.from(signature, 'base64url');
  if (sig.toString('base64url') !== signature || !verify(null, bytes, ownerKey, sig)) throw new Error('scope not signed by the PO');
  return {record, checkpoint: {sequence: record.sequence, hash: createHash('sha256').update(bytes).digest('hex')}};
}

function matches(record, {actor, scopeId, revision, digest}) {
  return record.actor === actor && record.scopeId === scopeId && record.revision === revision &&
    record.digest === digest && typeof record.active === 'boolean';
}

export async function globalRecord(read, ownerKey, repositoryId) {
  const signed = signedRecord(await read('state/aut-002-stop.json', 4096), ownerKey);
  if (signed.record.kind !== 'aut-002-stop' || signed.record.repositoryId !== repositoryId ||
      Object.keys(signed.record).length !== 6) throw new Error('invalid shared stop record');
  return signed;
}

export async function readRuntimeScope(options) {
  const {actor, ownerKey, repositoryId} = options;
  const paths = scopePaths(actor);
  const read = await controlReader(options)();
  const scope = await read(paths.scope, 8192);
  if (!scope || scope.actors?.length !== 1 || scope.actors[0] !== (actor ?? 'a03')) throw new Error('scope actor mismatch');
  const {record} = signedRecord(await read(paths.control, 4096), ownerKey);
  if (!matches(record, {actor, scopeId: scope.id, revision: scope.revision, digest: scopeDigest(scope)})) throw new Error('scope not signed by the PO');
  if (actor !== undefined) await globalRecord(read, ownerKey, repositoryId);
  return scope;
}

export function ownerControlSource(options) {
  const {ownerKey, repositoryId, actor, scopeId, revision, digest, observe, observeScopes, now = Date.now} = options;
  const readSnapshot = controlReader(options);
  const paths = scopePaths(actor);
  if ((actor === undefined ? typeof observe !== 'function' : typeof observeScopes !== 'function') ||
      typeof scopeId !== 'string' || !Number.isSafeInteger(revision) || !/^[a-f0-9]{64}$/.test(digest ?? '')) throw new Error('invalid control source');
  const current = record => now() >= record.notBefore && now() < record.expiresAt;
  return async function refresh(){
    try {
      const read = await readSnapshot();
      const {record, checkpoint} = signedRecord(await read(paths.control, 4096), ownerKey);
      if (!matches(record, {actor, scopeId, revision, digest}) || !current(record)) return false;
      if (actor === undefined) {
        return await observe(checkpoint.sequence, checkpoint.hash) === true && record.active && !record.stop && current(record);
      }
      const scope = await read(paths.scope, 8192);
      if (scopeDigest(scope) !== digest || !Number.isSafeInteger(scope.notBefore) ||
          !Number.isSafeInteger(scope.expiresAt) || !current(scope)) return false;
      const global = await globalRecord(read, ownerKey, repositoryId);
      return current(global.record) && await observeScopes(actor, checkpoint, global.checkpoint) === true &&
        record.active && !record.stop && !global.record.stop && current(scope) && current(record) && current(global.record);
    } catch { return false; }
  };
}
