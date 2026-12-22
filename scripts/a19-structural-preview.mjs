// Offline reference only. No workflow imports this module.
import { createHash, sign, randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { encodeCommand, scopeDigest } from './autonomy-auth.mjs';
import { signedRecord } from './autonomy-owner-control.mjs';
import { a19RunnerProfile, trustedR2Runner } from './a19-r2-runner-context.mjs';

// Isolate the PO sandbox from the one-shot runner. Its exact state ref/path
// already fit the pilot transport. Never accept a repository name as a pin.
export const poSandbox = Object.freeze({
  id: 1504015125, ownerId: 359311353, repo: 'developmentgtaanswerbase/a19-po-sandbox',
  ref: 'refs/heads/main', workflow: 'a19-structural.yml', ci: 'ci.yml',
  claimBranch: 'automation/a19-state', controlBranch: 'a19-control',
});

export const structuralProfile = id => id === poSandbox.id ? poSandbox : a19RunnerProfile(id);

function trustedRequest(env, mode, target) {
  if (target.repositoryId !== poSandbox.id) return trustedR2Runner(env,mode,target);
  const p = poSandbox;
  return env.GITHUB_ACTIONS === 'true' && env.GITHUB_EVENT_NAME === 'workflow_dispatch' &&
    env.GITHUB_RUN_ATTEMPT === '1' && env.GITHUB_TRIGGERING_ACTOR === env.GITHUB_ACTOR &&
    env.GITHUB_REPOSITORY === p.repo && env.GITHUB_REPOSITORY_ID === String(p.id) &&
    env.GITHUB_REPOSITORY_OWNER_ID === String(p.ownerId) && env.GITHUB_REF === p.ref &&
    env.GITHUB_REF_PROTECTED === 'true' && env.GITHUB_WORKFLOW_SHA === env.GITHUB_SHA &&
    env.GITHUB_WORKFLOW_REF === p.repo + '/.github/workflows/' + p.workflow + '@' + p.ref &&
    sha(env.GITHUB_SHA) && 'refs/heads/' + target.baseRef === p.ref;
}

const actors = new Map([['codexgtaanswerbase',359947833], ['gtaanswerbase-claude',359767189]]);
const positive = n => Number.isSafeInteger(n) && n > 0;
const sha = s => typeof s === 'string' && /^[a-f0-9]{40}$/.test(s);
function check(ok) {
  if (!ok) throw new Error('Unverified A19 delegation');
}

// PO-side signing primitive. No key discovery, file writes or global-stop signing.
export function signDelegation(record, key) {
  check(key?.type === 'private' && key.asymmetricKeyType === 'ed25519' &&
    (['a19-mandate-v1','a19-activation-v1'].includes(record.kind) ||
      (record.kind === 'a19-reconcile-v1' && record.stop === true && record.target?.repositoryId === poSandbox.id)));
  return {record, signature: sign(null, encodeCommand(record), key).toString('base64url')};
}

// Commit even stopped snapshots. Invalid snapshots must block the store,
// never fall back to a cached authorization.
export function observeControls(previous, files, ownerKey, reviewedScope, release) {
  check(ownerKey?.type === 'public' && ownerKey.asymmetricKeyType === 'ed25519');
  check(release.ownerKeyDigest === createHash('sha256').update(ownerKey.export({type:'spki',format:'der'})).digest('hex'));
  const records = ['mandate','activation','global'].map(k => signedRecord(files[k], ownerKey));
  const [m,a,g] = records.map(item => item.record);
  const scope = m.scope;
  const profile = structuralProfile(scope.repositoryId);
  check(profile && m.kind === 'a19-mandate-v1' && a.kind === 'a19-activation-v1' &&
    g.kind === 'aut-002-stop' && Object.keys(g).length === 6 &&
    [m,a,g].every(r => r.repositoryId === scope.repositoryId) &&
    scopeDigest(scope) === reviewedScope && a.mandateDigest === records[0].checkpoint.hash &&
    a.version === scope.version && a.scopeId === scope.id &&
    m.operation === 'squash' && m.baseRef === profile.ref.slice(11) &&
    m.concurrency === 1 && m.maxCostCents === 0 && m.providerCalls === 0 &&
    [m.maxAttempts,m.minIntervalMs,m.minutesPerRun,m.includedMinutes,m.attesterAppId,
      scope.executorId,scope.id,scope.version,scope.startsAt,scope.expiresAt].every(positive) &&
    scope.startsAt < scope.expiresAt && scope.startsAt >= m.notBefore && scope.expiresAt <= m.expiresAt &&
    [...actors.values()].every(id => [scope.implementerId,scope.reviewerId].includes(id)) &&
    sha(m.seed) && sha(release.sourceSha) &&
    ['runtimeDigest','workflowDigest','ciWorkflowDigest','permissionsDigest','rulesDigest']
      .every(k => typeof release[k] === 'string' && /^[a-f0-9]{64}$/.test(release[k])) &&
    isDeepStrictEqual(a.release, release) && Array.isArray(a.testRuns) &&
    a.testRuns.length > 0 && a.testRuns.every(positive));
  const marks = records.map(item => item.checkpoint);
  if (previous) check(previous.marks.length === marks.length && marks.every(({sequence,hash},i) =>
    sequence > previous.marks[i].sequence ||
    (sequence === previous.marks[i].sequence && hash === previous.marks[i].hash)));
  return structuredClone({marks, keyDigest:release.ownerKeyDigest, stopped:m.stop || a.stop || g.stop, revision:scopeDigest(marks), mandate:m,
    from:Math.max(scope.startsAt,a.notBefore,g.notBefore),
    until:Math.min(scope.expiresAt,a.expiresAt,g.expiresAt),
    enabled:!m.stop && !a.stop && !g.stop && scope.active === true && a.active === true});
}

export function verifyStructuralContext(env,mode,target) {
  const actor = actors.get(env.GITHUB_ACTOR);
  check(actor && String(actor) === env.GITHUB_ACTOR_ID &&
    ['attest','execute'].includes(mode) &&
    trustedRequest({...env,A19_DISPATCHER:env.GITHUB_ACTOR},mode,target));
}

// Only the PR number is request data. Use the protected workflow context.
export async function resolveRequest(env, mode, pr, control, get, now = Date.now) {
  const {scope,baseRef,seed,attesterAppId} = control.mandate;
  check(positive(pr) && control.enabled && now() >= control.from && now() < control.until);
  const target = {repositoryId:scope.repositoryId,baseRef,pr,attesterAppId,
    stateSeedSha:seed,baseSha:env.GITHUB_SHA};
  verifyStructuralContext(env,mode,target);
  const raw = await get('/pulls/' + pr);
  check(raw.number === pr && raw.base.repo.id === scope.repositoryId &&
    raw.head.repo.id === scope.repositoryId && raw.base.ref === baseRef &&
    raw.base.sha === target.baseSha && sha(raw.head.sha) && raw.head.sha !== target.baseSha);
  return Object.freeze({...target,headSha:raw.head.sha});
}

// transact must serialize owner changes and the durable history together.
// Failed CAS aborts. Never retry a callback against an earlier snapshot.
export function structuralSession({target,revision,transact,dispatcherId,runId}) {
  const current = ({control:c,history,time,freeMinutes,ledger}) => {
    const m = c.mandate;
    if (target.repositoryId === poSandbox.id) {
      const run = ledger?.runs?.find(item => item.id === runId);
      check(positive(runId) && run?.revision === revision && run.dispatcherId === dispatcherId &&
        run.targetDigest === scopeDigest(target) && time < run.until);
    }
    check(c.enabled && c.revision === revision && positive(time) && time >= c.from && time < c.until &&
      target.repositoryId === m.repositoryId && target.baseRef === m.baseRef &&
      target.attesterAppId === m.attesterAppId && target.stateSeedSha === m.seed &&
      [...actors.values()].includes(dispatcherId) && positive(freeMinutes) && freeMinutes >= m.minutesPerRun &&
      history.every(row => row.target.repositoryId === target.repositoryId && row.startedAt <= time));
    return m;
  };
  const readControl = () => transact(snapshot => {
    const m = current(snapshot);
    return {scope:m.scope,target,revision,executionAllowed:true,stopClear:true,budgetAllows:true};
  });
  const start = entry => transact(snapshot => {
    const m = current(snapshot);
    const {history,time,ledger} = snapshot;
    check(isDeepStrictEqual(target,entry.target) && entry.audit.decision === 'would-squash' &&
      positive(entry.checkId));
    if (ledger?.consumed?.includes(scopeDigest([target.repositoryId,target.pr,target.headSha])) ||
        history.some(row => !row.result ||
        (row.target.pr === target.pr && row.target.headSha === target.headSha)) ||
        history.length >= m.maxAttempts || history.length >= Math.floor(m.includedMinutes / m.minutesPerRun) ||
        history.some(row => time - row.startedAt < m.minIntervalMs)) return null;
    const id = randomUUID();
    history.push(structuredClone({...entry,id,revision,dispatcherId,startedAt:time,phase:'prepared',
      executorId:m.scope.executorId,minutes:m.minutesPerRun,runId:runId ?? null}));
    return {id};
  });
  // A competing recovery can close a prepared claim. Only a successful
  // CAS to sending permits the one PUT. A lost CAS response never permits it.
  const beginSend = claim => transact(snapshot => {
    current(snapshot);
    const row = snapshot.history.at(-1);
    check(row?.id === claim.id && row.phase === 'prepared' && !row.result &&
      row.revision === revision && isDeepStrictEqual(row.target,target));
    row.phase = 'sending';
    row.sendingAt = snapshot.time;
  });
  const complete = (claim,result) => transact(({history,time}) => {
    const row = history.at(-1);
    check(row && row.id === claim.id && !row.result && row.startedAt <= time &&
      isDeepStrictEqual(row.target,target) &&
      ((row.phase === 'prepared' && result.status === 'denied' && result.reason === 'changed-before-send') ||
       (row.phase === 'sending' && result.status === 'merged' && sha(result.sha))));
    row.result = structuredClone(result);
    row.finishedAt = time;
  });
  // Each executor invocation owns its handle. Never share a mutable claim
  // between parallel invocations of createR2Executor.
  function execution(squash,checks,now = Date.now) {
    let claim, green;
    return {
      claimId: () => claim?.id,
      checks: {read: async actual => {
        const observed = await checks.read(actual);
        green = structuredClone(observed);
        return observed;
      }},
      claims: {start: async entry => {
        check(!claim);
        claim = await start(entry);
        return claim;
      }, complete},
      squash: async actual => {
        check(claim && isDeepStrictEqual(target,actual));
        await beginSend(claim);
        try {
          const latest = await checks.read(actual);
          await readControl();
          check(green?.conclusion === 'success' && positive(green.expiresAt) &&
            isDeepStrictEqual(green,latest) && now() < green.expiresAt);
        } catch (error) {
          await transact(({history,time}) => {
            const row = history.at(-1);
            check(row.id === claim.id && row.phase === 'sending' && !row.result);
            row.result = {status:'denied',reason:'failed-final-check-before-send'};
            row.finishedAt = time;
          });
          throw error;
        }
        return squash(actual);
      },
    };
  }
  return {readControl,execution,complete};
}

// A prepared row proves the atomic send gate was never passed. Recovery
// races the original sender on the same CAS, leaving the head consumed.
export function recoverPrepared(transact, id) {
  return transact(({history,time}) => {
    const row = history.at(-1);
    check(row && row.id === id && !row.result && row.phase === 'prepared' &&
      positive(time) && time >= row.startedAt);
    row.result = {status:'denied',reason:'recovered-before-send'};
    row.finishedAt = time;
  });
}

// Wrap ONLY the executor's dedicated GitHub fetch. A 405/409 from a GET,
// a thrown error carrying status or a failed readback cannot release a claim.
export function trackRefusal(transact, target, claimId, fetch) {
  const repo = structuralProfile(target.repositoryId).repo;
  const endpoint = 'https://api.github.com/repos/' + repo + '/pulls/' + target.pr + '/merge';
  return async (url,options) => {
    if (options?.method !== 'PUT') return fetch(url,options);
    check(url === endpoint && options.redirect === 'error');
    const body = JSON.parse(options.body);
    check(body.sha === target.headSha && body.merge_method === 'squash');
    const response = await fetch(url,options);
    if ([405,409].includes(response.status) && response.url === endpoint && response.redirected === false) {
      const requestId = response.headers.get('x-github-request-id');
      check(typeof requestId === 'string' && /^[a-z0-9:-]{1,128}$/i.test(requestId));
      await transact(({history,time}) => {
        const row = history.at(-1);
        check(row && row.id === claimId() && !row.result && row.phase === 'sending' &&
          isDeepStrictEqual(row.target,target) && positive(time) && time >= row.sendingAt);
        row.result = {status:'denied',reason:'github-rejected',httpStatus:response.status,requestId};
        row.finishedAt = time;
      });
    }
    return response;
  };
}

// Read-only GitHub recovery. No PUT or inference from elapsed time.
export async function recoverMerged(transact,get) {
  const row = await transact(({history}) => structuredClone(history.at(-1)));
  check(row && !row.result && row.phase === 'sending');
  const t = row.target;
  const pr = await get('/pulls/' + t.pr);
  check(pr.number === t.pr && pr.merged === true && pr.merged_by.id === row.executorId &&
    pr.head.sha === t.headSha && pr.base.repo.id === t.repositoryId && pr.base.ref === t.baseRef &&
    sha(pr.merge_commit_sha));
  const result = await get('/git/commits/' + pr.merge_commit_sha);
  const head = await get('/git/commits/' + t.headSha);
  check(result.sha === pr.merge_commit_sha && result.parents.length === 1 &&
    result.parents[0].sha === t.baseSha && head.sha === t.headSha &&
    sha(result.tree.sha) && head.tree.sha === result.tree.sha);
  await structuralSession({transact,target:t}).complete(row,{status:'merged',sha:result.sha});
}

// A single trusted journal orders observed revocations and claims. The
// transport alone cannot prove writer exclusivity or that all stops reached
// this journal. Require those proofs from the isolated deployment adapter.
// A dedicated executor preflight must run before attest, also on stop.
// The attester receives a reader with no capability to advance the ref.
export function checkpoint(options) {
  return openJournal(options,'checkpoint')(() => undefined);
}

export function journal(options) {
  check(['attester','executor'].includes(options.role));
  return openJournal(options,options.role);
}

function openJournal({transport, repositoryId, verifyTip, now = Date.now}, role) {
  check(['attester','executor','checkpoint'].includes(role));
  const ref = 'refs/heads/' + structuralProfile(repositoryId).claimBranch;
  const path = 'state/a19.json';
  return async operation => {
    const parentSha = await transport.readRef(ref);
    check(sha(parentSha));
    const content = await transport.readFileAtCommit(parentSha, path);
    check(typeof content === 'string' && Buffer.byteLength(content) <= 32768);
    const state = JSON.parse(content);
    check(state.version === 2 && state.repositoryId === repositoryId && Array.isArray(state.history));
    const {freeMinutes, control, controlSha, confirm} = await verifyTip(parentSha, structuredClone(state));
    const time = now();
    check(positive(time) && time >= state.updatedAt && control.mandate.repositoryId === repositoryId);
    // Persist changes (including stop) separately, then require a fresh request.
    if (repositoryId === poSandbox.id) check(sha(controlSha) && typeof confirm === 'function' &&
      state.ledger?.window === scopeDigest(control.mandate.scope));
    const changed = !isDeepStrictEqual(state.marks, control.marks) ||
      (controlSha !== undefined && state.controlSha !== controlSha);
    if (changed) {
      check(role === 'checkpoint' && state.marks?.length === 3 && control.marks.length === 3 &&
        state.marks.every((old,i) => control.marks[i].sequence > old.sequence ||
          isDeepStrictEqual(control.marks[i],old)));
      state.marks = control.marks;
      if (controlSha !== undefined) state.controlSha = controlSha;
    }
    const before = contentDigest();
    function contentDigest() { return scopeDigest([state.history,state.ledger ?? null]); }
    const result = changed ? null : operation({history:state.history,ledger:state.ledger,control,time,freeMinutes});
    check(!result?.then);
    if (!changed && before === contentDigest()) {
      check(await transport.readRef(ref) === parentSha);
      if (confirm) await confirm();
      return result;
    }
    check(role !== 'attester');
    // Reserve room to close the last claim even when the ledger is nearly full.
    const next = JSON.stringify({...state,updatedAt:time}) + '\n';
    check(Buffer.byteLength(next) <= 32768);
    if (!changed && state.history.at(-1)?.phase === 'prepared' && !state.history.at(-1).result)
      check(Buffer.byteLength(next) <= 30000);
    const candidate = await transport.createStateCommit({parentSha,path,content:next});
    check(sha(candidate) && candidate !== parentSha);
    if (confirm) await confirm();
    check(await transport.advanceRef({ref,expectedSha:parentSha,sha:candidate,force:false}) === true);
    if (changed) return control.revision;
    return result;
  };
}
