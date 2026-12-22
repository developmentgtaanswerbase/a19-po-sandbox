import { controlSnapshot, globalRecord, signedRecord } from './autonomy-owner-control.mjs';
import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { a19EffectiveRulesDigest } from './a19-r2-release.mjs';

export function createR2ControlSource({ get, ownerKey, target, executorActorId, releaseFiles, profile, now = Date.now }) {
  if (ownerKey?.type !== 'public' || ownerKey.asymmetricKeyType !== 'ed25519' ||
      !Number.isSafeInteger(executorActorId) || executorActorId <= 0) throw new Error('Invalid A19 owner policy');
  const current = (record, time) => time >= record.notBefore && time < record.expiresAt;
  return async () => {
    if ((await get('')).id !== target.repositoryId) throw new Error('Wrong A19 control repository');
    const read = await controlSnapshot(get, profile.controlBranch);
    const [{ record, checkpoint }, global, rulesDigest] = await Promise.all([
      read('state/a19-control.json', 8192).then(file => signedRecord(file, ownerKey)),
      globalRecord(read, ownerKey, target.repositoryId),
      a19EffectiveRulesDigest(get, target.baseRef, profile),
    ]);
    const time = now();
    const scope = record.scope;
    if (record.kind !== 'a19-scope' || record.repositoryId !== target.repositoryId ||
        scope?.repositoryId !== target.repositoryId || scope.executorId !== executorActorId ||
        !Number.isSafeInteger(scope.startsAt) || !Number.isSafeInteger(scope.expiresAt) ||
        scope.startsAt < record.notBefore || scope.expiresAt > record.expiresAt ||
        !isDeepStrictEqual(record.release, { ...releaseFiles, rulesDigest })) throw new Error('Invalid A19 scope');
    return {
      scope,
      target: record.target,
      stopClear: current(record, time) && current(global.record, time) && !record.stop && !global.record.stop,
      budgetAllows: record.budgetAllows === true,
      executionAllowed: record.execute === true,
      revision: createHash('sha256').update(checkpoint.hash + global.checkpoint.hash).digest('hex'),
    };
  };
}
