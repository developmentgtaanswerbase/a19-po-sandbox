import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { createMergeSimulation } from './a19-merge-simulation.mjs';
import { a19RunnerProfile } from './a19-r2-runner-context.mjs';

const sha = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);
const id = value => Number.isSafeInteger(value) && value > 0;
const unavailable = () => ({ status: 'denied', reason: 'unavailable' });
const MAX_GREEN_MS = 120_000;

function bindTarget(target) {
  const { repositoryId, baseRef, pr, headSha, baseSha, attesterAppId, stateSeedSha } = target;
  if (![repositoryId, pr, attesterAppId].every(id) || !sha(headSha) || !sha(baseSha) ||
      !sha(stateSeedSha) || headSha === baseSha || !/^[a-z][a-z0-9-]*$/.test(baseRef)) throw new Error('Invalid A19 target');
  return Object.freeze({ repositoryId, baseRef, pr, headSha, baseSha, attesterAppId, stateSeedSha });
}

function checkControl(control, target, time) {
  return control?.stopClear === true && control.budgetAllows === true &&
    typeof control.revision === 'string' && /^[a-f0-9]{64}$/.test(control.revision) &&
    isDeepStrictEqual(control.target, target) && control.scope?.active === true &&
    id(control.scope.id) && id(control.scope.version) && Number.isSafeInteger(time) &&
    time >= control.scope.startsAt && time < control.scope.expiresAt;
}

async function assess(target, { readControl, collect, now }) {
  const firstControl = await readControl();
  const started = now();
  if (!checkControl(firstControl, target, started)) return { status: 'denied', reason: 'control' };
  const first = await collect(target, firstControl.scope);
  const firstAt = now();
  const final = await collect(target, firstControl.scope);
  const finalControl = await readControl();
  const finalAt = now();
  if (!checkControl(finalControl, target, finalAt) || !isDeepStrictEqual(firstControl, finalControl)) {
    return { status: 'denied', reason: 'control' };
  }
  const ciFile = a19RunnerProfile(target.repositoryId)?.ci;
  const evaluate = createMergeSimulation({ repositoryId: target.repositoryId, baseRef: target.baseRef,
    ciWorkflow: ciFile && '.github/workflows/' + ciFile });
  const snapshot = (evidence, observedAt) => ({ ...evidence, observedAt, stopClear: true, budgetAllows: true });
  const audit = evaluate(finalControl.scope, target, snapshot(first, firstAt), snapshot(final, finalAt));
  if (audit.decision !== 'would-squash') return { status: 'denied', reason: audit.reason };
  const binding = createHash('sha256').update(JSON.stringify([finalControl.revision, target, audit])).digest('hex');
  return { status: 'eligible', audit, binding, revision: finalControl.revision,
    expiresAt: finalControl.scope.expiresAt, executionAllowed: finalControl.executionAllowed === true };
}

function matches(check, target, proof, time) {
  return check?.appId === target.attesterAppId && check.conclusion === 'success' && id(check.id) &&
    check.headSha === target.headSha && check.binding === proof.binding &&
    Number.isSafeInteger(check.expiresAt) && check.expiresAt <= proof.expiresAt &&
    time < check.expiresAt && check.expiresAt <= time + MAX_GREEN_MS;
}

// Only this worker receives Checks: write. The target is pinned by protected
// configuration and remains available for revocation even if control reads fail.
export function createR2Attester({ target: input, readControl, collect, checks, now = Date.now }) {
  const target = bindTarget(input);
  const revoke = () => checks.fail(target);
  return {
    revoke,
    async refresh() {
      let proof;
      try { proof = await assess(target, { readControl, collect, now }); } catch { proof = unavailable(); }
      if (proof.status !== 'eligible') {
        await revoke();
        return proof;
      }
      try {
        const time = now();
        const expiresAt = Math.min(proof.expiresAt, time + MAX_GREEN_MS);
        if (time >= expiresAt) throw new Error('Expired A19 proof');
        const check = await checks.pass(target, { binding: proof.binding, expiresAt });
        const control = await readControl();
        if (!checkControl(control, target, now()) || control.revision !== proof.revision ||
            !matches(check, target, proof, now())) throw new Error('A19 attestation changed');
        return { status: 'attested', checkId: check.id, expiresAt };
      } catch {
        await revoke();
        return unavailable();
      }
    },
  };
}

// Only this worker receives Contents: write. A timeout after sending the
// request leaves the started slot occupied, including across worker restarts.
export function createR2Executor({ target: input, readControl, collect, checks, claims, squash, now = Date.now }) {
  const target = bindTarget(input);
  const evidence = { readControl, collect, now };
  return async function run() {
    let first, check, claim;
    try {
      first = await assess(target, evidence);
      if (first.status !== 'eligible') return first;
      if (!first.executionAllowed) return { status: 'denied', reason: 'execution-disabled' };
      check = await checks.read(target);
      if (!matches(check, target, first, now())) return { status: 'denied', reason: 'attestation' };
      claim = await claims.start({ target, audit: first.audit, checkId: check.id });
      if (!claim) return { status: 'denied', reason: 'occupied-or-consumed' };
    } catch { return unavailable(); }

    let result;
    try {
      const final = await assess(target, evidence);
      const latest = await checks.read(target);
      const control = await readControl();
      const time = now();
      if (final.status !== 'eligible' || final.binding !== first.binding ||
          latest?.id !== check.id || !matches(latest, target, final, time) ||
          !checkControl(control, target, time) || control.revision !== first.revision || control.executionAllowed !== true) {
        result = { status: 'denied', reason: 'changed-before-send' };
      } else {
        result = await squash(target);
        if (result?.status !== 'merged' || !sha(result.sha)) return { status: 'unknown' };
      }
    } catch (error) {
      return Number.isInteger(error?.status) && error.status >= 400 && error.status <= 599
        ? { status: 'unknown', httpStatus: error.status }
        : { status: 'unknown' };
    }
    try {
      await claims.complete(claim, result);
      return result;
    } catch { return { status: 'unknown' }; }
  };
}
