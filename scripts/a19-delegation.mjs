// Inactive PO sandbox adapter. No workflow, key loading or dispatch side effects.
import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { scopeDigest } from './autonomy-auth.mjs';
import { controlSnapshot, signedRecord } from './autonomy-owner-control.mjs';
import { checkpoint, journal, observeControls, poSandbox, recoverMerged, recoverPrepared, resolveRequest, structuralSession, trackRefusal, verifyStructuralContext } from './a19-structural-preview.mjs';

import { createR2Attester, createR2Executor } from './a19-r2.mjs';
import { a19ReleaseFiles, a19EffectiveRulesDigest } from './a19-r2-release.mjs';

const sha = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const repo = poSandbox.id;
const statePath = 'state/a19.json';
const controlRef = '/git/ref/heads/' + poSandbox.controlBranch;
const consumedKey = t => scopeDigest([t.repositoryId,t.pr,t.headSha]);

function requireProof(ok) {
  if (!ok) throw Error('A19 delegation evidence incomplete');
}

// GitHub activity uses opaque Link cursors, not numbered pages. Never send
// authorization to a URL from a response. Rebuild the fixed route locally.
export function nextActivityCursor(link) {
  if (link === null) return null;
  requireProof(typeof link === 'string' && link.length <= 8192);
  const next = link.split(',').filter(part => /;\s*rel="next"/i.test(part));
  if (!next.length) return null;
  requireProof(next.length === 1);
  const match = /^\s*<([^>]+)>;\s*rel="next"\s*$/i.exec(next[0]);
  requireProof(match);
  const url = new URL(match[1]);
  requireProof(url.origin === 'https://api.github.com' && !url.username && !url.password &&
    ['/repositories/' + repo + '/activity','/repos/' + poSandbox.repo + '/activity'].includes(url.pathname));
  const cursors = url.searchParams.getAll('after');
  requireProof(cursors.length === 1 && /^[!-~]{1,2048}$/.test(cursors[0]));
  return cursors[0];
}

export function createActivityReader({fetch,getToken}) {
  const ref = 'refs/heads/' + poSandbox.claimBranch;
  const route = 'https://api.github.com/repos/' + poSandbox.repo +
    '/activity?ref=' + encodeURIComponent(ref) + '&activity_type=push&per_page=100';
  return async after => {
    const token = await getToken();
    requireProof(typeof token === 'string' && /^ghs_[A-Za-z0-9._-]+$/.test(token));
    const url = after === null ? route : route + '&after=' + encodeURIComponent(after);
    const response = await fetch(url,{method:'GET',redirect:'error',signal:AbortSignal.timeout(10000),
      headers:{Accept:'application/vnd.github+json',Authorization:'Bearer ' + token,'X-GitHub-Api-Version':'2022-11-28'}});
    requireProof(response.status === 200 && !response.redirected);
    return {events:await response.json(),next:nextActivityCursor(response.headers.get('link'))};
  };
}

// Values supplied by the reviewed release, never by workflow inputs. Cache
// immutable objects only within one job. Each decision rereads the ref.
export function createTipVerifier({get,readActivity,ownerKey,reviewedScope,release,seed,controlRoot,executorId,remainingMinutes}) {
  requireProof(sha(seed) && sha(controlRoot) && positive(executorId) && digest(reviewedScope));
  const trusted = new Map([[seed,0]]);
  async function current() {
    const ref = await get(controlRef);
    requireProof(ref.ref === 'refs/heads/' + poSandbox.controlBranch &&
      ref.object.type === 'commit' && sha(ref.object.sha));
    return ref.object.sha;
  }

  async function parent(id,writer) {
    const commit = await get('/commits/' + id);
    requireProof(commit.sha === id && commit.parents.length === 1 && sha(commit.parents[0].sha));
    if (writer) {
      requireProof(commit.author?.id === executorId && commit.author.type === 'Bot' &&
        commit.committer?.id === 19864447 && commit.commit.verification.verified === true &&
        commit.commit.verification.reason === 'valid' && commit.files?.length === 1 &&
        commit.files[0].filename === statePath && commit.files[0].status === 'modified');
    }
    return commit.parents[0].sha;
  }

  async function readAt(id) {
    const read = await controlSnapshot(path => path === controlRef
      ? {ref:'refs/heads/' + poSandbox.controlBranch,object:{type:'commit',sha:id}}
      : get(path),poSandbox.controlBranch);
    const [mandate,activation,global] = await Promise.all([
      read('state/a19-mandate.json',8192),read('state/a19-activation.json',8192),
      read('state/aut-002-stop.json',4096),
    ]);
    return {mandate,activation,global};
  }

  return async (tip,state) => {
    const info = await get('');
    requireProof(info.id === repo && info.full_name === poSandbox.repo &&
      info.owner.id === poSandbox.ownerId && info.default_branch === 'main' &&
      info.private === false && sha(tip) && state.repositoryId === repo && state.ledger.window === reviewedScope);
    const pending = new Map();
    for (let id = tip; !trusted.has(id);) {
      requireProof(!pending.has(id));
      const previous = await parent(id,true);
      pending.set(id,previous);
      id = previous;
    }
    if (pending.size) {
      // A GitHub-signed object can exist even if its CAS was lost. Prove
      // which identity advanced the ref and that no parent was skipped.
      const ref = 'refs/heads/' + poSandbox.claimBranch;
      const events = [];
      const cursors = new Set();
      let after = null;
      while (events.length < pending.size) {
        const {events:batch,next} = await readActivity(after);
        requireProof(Array.isArray(batch) && batch.length > 0 && batch.length <= 100);
        events.push(...batch);
        if (events.length < pending.size) {
          requireProof(typeof next === 'string' && next.length > 0 && !cursors.has(next));
          cursors.add(next);
          after = next;
        }
      }
      for (const [id,before] of pending) {
        const matches = events.filter(event => event.after === id);
        requireProof(matches.length === 1 && matches[0].actor?.id === executorId &&
          matches[0].ref === ref && matches[0].before === before);
      }
      for (const [id,before] of [...pending].reverse()) trusted.set(id,trusted.get(before) + 1);
    }

    const genesis = tip === seed && state.controlSha === null;
    const anchor = genesis ? controlRoot : state.controlSha;
    requireProof(sha(anchor));
    const controlSha = await current();
    const path = new Set();
    for (let id = controlSha; id !== anchor; id = await parent(id,false)) {
      requireProof(path.size < 32 && !path.has(id));
      path.add(id);
    }
    // Authenticate each historical binding as signed at that revision.
    // Only the final record can authorize execution on today's release.
    async function observeAt(id,previous) {
      const files = await readAt(id);
      const historical = files.activation.record.release;
      const verified = observeControls(previous,files,ownerKey,reviewedScope,historical);
      requireProof(historical.ownerKeyDigest === release.ownerKeyDigest);
      if (!isDeepStrictEqual(historical,release)) verified.enabled = false;
      return verified;
    }
    let control = await observeAt(anchor,genesis ? state : null);
    if (!genesis) requireProof(isDeepStrictEqual(control.marks,state.marks));
    // Checking only the endpoints would miss release -> stop -> old release.
    for (const id of [...path].reverse()) {
      control = await observeAt(id,control);
    }
    requireProof(control.mandate.repositoryId === repo && control.mandate.seed === seed &&
      control.mandate.scope.executorId === executorId);
    // Authenticate history against the approved release. Restoring the hard
    // update rule must deny execution without disabling stop accounting.
    async function rulesIntact() {
      try {
        return await a19EffectiveRulesDigest(get,'main',poSandbox) === release.rulesDigest;
      } catch {
        return false;
      }
    }
    // At 72 commits reserve the rest of the window for stop and recovery.
    // Administrative reads still verify every parent, including across pages.
    control.admissionOpen = trusted.get(tip) < 72;
    const intact = await rulesIntact();
    if (!intact) control.enabled = false;
    const confirm = async () => {
      if (control.enabled) requireProof(await rulesIntact());
      requireProof(await current() === controlSha);
    };
    // Failure to obtain quota denies admission but must not disable stop.
    let freeMinutes = 0;
    try { freeMinutes = await remainingMinutes(); } catch { /* accounting only */ }
    await confirm();
    return {control,controlSha,freeMinutes,confirm};
  };
}

// Charge the entire job chain before attest, including denied/failed runs.
// Keep emergency cleanup in the reservation even if the ordinary run fails.
// This does not meter GitHub jobs started outside this adapter.
export function reserveRun(transact,{id,target,dispatcherId},phase = () => {}) {
  return transact(({control,ledger,time,freeMinutes,history}) => {
    const m = control.mandate;
    if (history.some(row => consumedKey(row.target) === consumedKey(target)) ||
        ledger.consumed.includes(consumedKey(target))) {
      phase('consumed-head');
      requireProof(false);
    }
    requireProof(control.admissionOpen === true && control.enabled && time >= control.from && time < control.until &&
      positive(id) && target.repositoryId === repo && positive(target.pr) &&
      sha(target.headSha) && sha(target.baseSha) && target.headSha !== target.baseSha &&
      target.baseRef === m.baseRef && target.stateSeedSha === m.seed &&
      target.attesterAppId === m.attesterAppId &&
      [m.scope.implementerId,m.scope.reviewerId].includes(dispatcherId) &&
      positive(m.emergencyMinutes) && positive(m.minutesPerRun) && positive(freeMinutes) &&
      ledger.window === scopeDigest(m.scope) && !ledger.runs.some(run => run.id === id) &&
      ledger.runs.length < m.maxAttempts && history.every(row => row.result));
    const minutes = m.minutesPerRun + m.emergencyMinutes;
    const until = time + m.minutesPerRun * 60000;
    // A replacement mandate may change the next price, never earlier reservations.
    let remaining = m.includedMinutes;
    requireProof(positive(remaining));
    for (const run of ledger.runs) {
      requireProof(positive(run.minutes) && run.minutes <= remaining);
      remaining -= run.minutes;
    }
    requireProof(positive(minutes) && positive(until) && freeMinutes >= minutes &&
      minutes <= remaining &&
      ledger.runs.every(run => time - run.startedAt >= m.minIntervalMs));
    ledger.runs.push({id,dispatcherId,targetDigest:scopeDigest(target),revision:control.revision,
      startedAt:time,until:Math.min(until,control.until),minutes});
  });
}

// Preflight is also permitted to record stop and terminal accounting.
// Racing a prepared sender uses the same CAS. A sending row is never swept.
export async function preflight(options,get) {
  requireProof(options.repositoryId === repo && options.role === 'executor');
  await checkpoint(options);
  const transact = journal(options);
  const last = await transact(({history}) => structuredClone(history.at(-1)));
  if (last && !last.result) {
    if (last.phase === 'prepared') await recoverPrepared(transact,last.id);
    else {
      requireProof(last.phase === 'sending' && typeof get === 'function');
      await recoverMerged(transact,get);
    }
  }
  return transact;
}

// Only for exceptional outcomes under stop. A signed decision alone does
// not prove non-execution. Verify independent terminal evidence separately.
export async function reconcileStopped({transact,ownerKey,envelope,readEvidence}) {
  requireProof(ownerKey.type === 'public' && ownerKey.asymmetricKeyType === 'ed25519');
  const {record,checkpoint:mark} = signedRecord(envelope,ownerKey);
  const keyDigest = createHash('sha256').update(ownerKey.export({format:'der',type:'spki'})).digest('hex');
  function bound({control,ledger,history,time}) {
    const row = history.at(-1);
    requireProof(!control.enabled && control.stopped === true && control.keyDigest === keyDigest &&
      record.kind === 'a19-reconcile-v1' && record.stop === true &&
      record.revision === control.revision && positive(time) && time >= record.notBefore &&
      time < record.expiresAt && mark.sequence > ledger.reconciled &&
      row && !row.result && row.phase === 'sending' && row.id === record.claimId &&
      row.target.repositoryId === repo && isDeepStrictEqual(record.target,row.target) &&
      positive(row.runId) && row.runId === record.runId && time >= row.sendingAt &&
      digest(record.evidenceDigest));
    return row;
  }
  const row = await transact(snapshot => structuredClone(bound(snapshot)));
  const proof = await readEvidence(structuredClone(row));
  requireProof(scopeDigest(proof) === record.evidenceDigest && proof.claimId === row.id &&
    proof.runId === row.runId && proof.executorId === row.executorId &&
    isDeepStrictEqual(proof.target,row.target) && proof.workerTerminated === true &&
    proof.inFlight === false && proof.merged === false &&
    ((proof.outcome === 'not-sent' && proof.sendCount === 0) ||
     (proof.outcome === 'refused' && proof.sendCount === 1 && [405,409].includes(proof.httpStatus) &&
      typeof proof.requestId === 'string' && /^[a-z0-9:-]{1,128}$/i.test(proof.requestId))));
  await transact(snapshot => {
    const latest = bound(snapshot);
    requireProof(isDeepStrictEqual(latest,row));
    latest.result = {status:'denied',reason:proof.outcome,authorization:mark,evidenceDigest:record.evidenceDigest};
    latest.finishedAt = snapshot.time;
    snapshot.ledger.reconciled = mark.sequence;
  });
}

// The new repository starts without old claims. Never use this constructor
// to reinitialize an existing ref. Only externally pinned seeds are trusted.
export function initialState(scope) {
  requireProof(scope.repositoryId === repo && positive(scope.version) && positive(scope.expiresAt));
  return {version:2,repositoryId:repo,updatedAt:0,history:[],controlSha:null,
    marks:Array.from({length:3},() => ({sequence:0,hash:'0'.repeat(64)})),
    ledger:{consumed:[],runs:[],reconciled:0,window:scopeDigest(scope),
      expiresAt:scope.expiresAt,version:scope.version}};
}

// Produce a proposed seed only. Publication requires independent verification
// of the full previous chain and a new PO-pinned seed. No mutable history reset.
export function rollover(previous,tip,nextMandate,time) {
  requireProof(sha(tip) && positive(time) && previous.version === 2 &&
    previous.repositoryId === repo && nextMandate.repositoryId === repo &&
    time >= previous.updatedAt && time >= previous.ledger.expiresAt &&
    nextMandate.scope.startsAt >= previous.ledger.expiresAt &&
    nextMandate.scope.version > previous.ledger.version &&
    previous.history.every(row => row.target.repositoryId === repo &&
      (row.result?.status === 'denied' || (row.result?.status === 'merged' && sha(row.result.sha)))));
  const consumed = [...previous.ledger.consumed,...previous.history.map(row => consumedKey(row.target))];
  requireProof(consumed.every(digest) && new Set(consumed).size === consumed.length);
  const next = {...previous,controlSha:null,updatedAt:time,history:[],ledger:{
    archive:{tip,digest:scopeDigest(previous)},consumed,reconciled:previous.ledger.reconciled,
    version:nextMandate.scope.version,expiresAt:nextMandate.scope.expiresAt,
    runs:[],window:scopeDigest(nextMandate.scope),
  }};
  requireProof(Buffer.byteLength(JSON.stringify(next)) < 24000);
  return next;
}

// Recompute on trusted checkout of the current base. sourceSha is the
// reviewed release, not today's main. Hash the additional files explicitly.
export async function delegationRelease({baseSha,sourceSha,read,approvedRulesDigest,ownerKey,permissionsDigest}) {
  requireProof(sha(baseSha) && sha(sourceSha) && digest(permissionsDigest) && digest(approvedRulesDigest) &&
    ownerKey.type === 'public' && ownerKey.asymmetricKeyType === 'ed25519');
  const base = await a19ReleaseFiles(baseSha,poSandbox,read);
  const extra = {};
  for (const name of ['a19-structural-preview.mjs','a19-delegation.mjs','a19-host.mjs',
    '../.github/workflows/a19-stop.yml','../.github/CODEOWNERS']) {
    const bytes = await read(new URL(name,import.meta.url));
    const text = new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
    requireProof(text.length > 0);
    extra[name] = createHash('sha256').update(text.replaceAll('\r\n','\n')).digest('hex');
  }
  return {sourceSha,permissionsDigest,workflowDigest:base.workflowDigest,ciWorkflowDigest:base.ciWorkflowDigest,
    runtimeDigest:scopeDigest({base:base.runtimeDigest,extra}),
    ownerKeyDigest:createHash('sha256').update(ownerKey.export({format:'der',type:'spki'})).digest('hex'),
    rulesDigest:approvedRulesDigest};
}

// One process per job. The host supplies role-scoped clients. No credentials
// or client objects cross job boundaries. Resolve the PR again in each job.
export async function delegationStep({mode,env,pr,options,get,collect,checks,makeExecutor,phase = () => {}}) {
  requireProof(['prepare','attest','execute'].includes(mode) && options.repositoryId === repo &&
    options.role === (mode === 'attest' ? 'attester' : 'executor'));
  const dispatcherId = Number(env.GITHUB_ACTOR_ID);
  const runId = Number(env.GITHUB_RUN_ID);
  const now = options.now ?? Date.now;
  requireProof(positive(runId) && String(runId) === env.GITHUB_RUN_ID);
  // Authenticate the workflow before permitting any checkpoint write.
  verifyStructuralContext(env,mode === 'attest' ? mode : 'execute',{repositoryId:repo,baseRef:'main'});
  const transact = mode === 'prepare' ? await preflight(options,get) : journal(options);
  const control = await transact(snapshot => snapshot.control);
  if (control.enabled) phase('resolve');
  const target = await resolveRequest(env,mode === 'attest' ? mode : 'execute',pr,control,get,now);
  if (mode === 'prepare') {
    phase('admission');
    await reserveRun(transact,{id:runId,target,dispatcherId},phase);
    return {status:'reserved',target};
  }
  const session = structuralSession({target,revision:control.revision,transact,dispatcherId,runId});
  const common = {target,collect,readControl:session.readControl,now};
  if (mode === 'attest') return createR2Attester({...common,checks}).refresh();
  // Allow the executor to persist a signed stop before recording a refusal.
  // Never resend if accounting or verification fails.
  const settle = async fn => {
    await checkpoint(options);
    return transact(fn);
  };
  const client = makeExecutor(fetch => trackRefusal(settle,target,() => execution.claimId(),fetch));
  const execution = session.execution(client.squash,client.checks,now);
  const complete = execution.claims.complete;
  execution.claims.complete = async (claim,result) => {
    await checkpoint(options);
    return complete(claim,result);
  };
  return createR2Executor({...common,...execution})();
}
