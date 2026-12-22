// DEV-004 pilot policy. This module performs no I/O other than a caller-supplied
// compare-and-set store. The future transport must authenticate GitHub events,
// normalize them, and supply a fresh, independently obtained PR snapshot.
export const PILOT_PATH = 'docs/dev-004-pilot-fixture.md';
const MAX_DURATION_MS = 60 * 60 * 1000;
const MAX_STOP_ATTEMPTS = 16;
const SHA = /^[a-f0-9]{40}$/;
const TERMINAL = new Set(['approved', 'blocked', 'expired', 'stopped']);
const ACTOR = {
  activate: 'ownerId',
  dispatch: 'leadId',
  'push-observed': 'implementerId',
  'pr-ready': 'implementerId',
  review: 'reviewerId',
  ci: 'ciAppId',
  tick: 'dispatcherId',
  'launch-unknown': 'dispatcherId',
};

export function createPilot(scope) {
  const ids = ['repositoryId', 'issueNumber', 'ownerId', 'leadId', 'dispatcherId', 'implementerId', 'reviewerId', 'ciAppId'];
  if (ids.some(key => !Number.isSafeInteger(scope[key]) || scope[key] <= 0) ||
      new Set([scope.ownerId, scope.dispatcherId, scope.implementerId, scope.reviewerId, scope.ciAppId]).size !== 5 ||
      scope.leadId === scope.implementerId || scope.leadId === scope.ciAppId ||
      typeof scope.revision !== 'string' || !SHA.test(scope.revision) ||
      typeof scope.branch !== 'string' || !/^docs\/dev-004-pilot-[a-z0-9-]+$/.test(scope.branch) ||
      !Number.isSafeInteger(scope.notBefore) || !Number.isSafeInteger(scope.deadline) ||
      scope.deadline <= scope.notBefore || scope.deadline - scope.notBefore > MAX_DURATION_MS) {
    throw new Error('Invalid DEV-004 pilot scope');
  }
  return {
    scope: { ...scope },
    phase: 'paused',
    version: 0,
    events: [],
    claimedLaunches: [],
    stopReason: null,
    prNumber: null,
    headSha: null,
    reviews: 0,
    repairs: 0,
    launch: null,
  };
}

function trustedEvent({ scope }, event) {
  if (!event || event.repositoryId !== scope.repositoryId ||
      event.issueNumber !== scope.issueNumber || event.revision !== scope.revision ||
      typeof event.deliveryId !== 'string' || !/^[a-zA-Z0-9_-]{1,100}$/.test(event.deliveryId)) return false;
  if (event.type === 'pause') return event.actorId === scope.ownerId || event.actorId === scope.leadId;
  return Object.hasOwn(ACTOR, event.type) && event.actorId === scope[ACTOR[event.type]];
}

function matchesPr(state, event, pr) {
  const { scope, prNumber } = state;
  return pr && pr.repositoryId === scope.repositoryId && pr.headRepositoryId === scope.repositoryId &&
    pr.authorId === scope.implementerId && pr.base === 'main' && pr.branch === scope.branch &&
    pr.open === true && pr.draft === false && Number.isSafeInteger(pr.number) && pr.number > 0 &&
    (prNumber === null || prNumber === pr.number) && event.prNumber === pr.number &&
    typeof pr.headSha === 'string' && SHA.test(pr.headSha) && event.headSha === pr.headSha;
}

function inScope(pr) {
  const file = pr.files?.[0];
  return Array.isArray(pr.files) && pr.files.length === 1 && file?.path === PILOT_PATH && file.mode === '100644' &&
    (file.change === 'added' || file.change === 'modified');
}

// The adapter supplies the result of the configured required check, with its
// verified source and tested head. Missing or unverified CI never counts.
function ciResult(state, pr) {
  if (pr.ci?.appId !== state.scope.ciAppId || pr.ci?.headSha !== pr.headSha) return 'pending';
  return pr.ci.result === 'success' || pr.ci.result === 'pending' ? pr.ci.result : 'failed';
}

function stop(phase, reason) {
  // Clear the claimable pointer but retain claim history for reconciliation.
  return { patch: { phase, launch: null, stopReason: reason } };
}

function reserve(state, event, kind, patch) {
  const launch = {
    id: event.deliveryId,
    kind,
    prNumber: patch.prNumber ?? state.prNumber,
    headSha: patch.headSha ?? state.headSha,
    status: 'reserved',
  };
  return { patch: { ...patch, launch } };
}

function decide(state, { event, pr, now }) {
  if (!Number.isSafeInteger(now) || !trustedEvent(state, event)) return 'unauthorized';
  if (state.events.some(record => record.id === event.deliveryId)) return 'duplicate';
  if (TERMINAL.has(state.phase)) return 'terminal';
  if (event.type === 'pause') return stop('stopped', 'paused');
  // The scheduler records expiry; a push outside the window cannot create an audit receipt.
  if (now >= state.scope.deadline && event.type === 'push-observed') return 'deadline';
  if (now >= state.scope.deadline) return stop('expired', 'deadline');
  if (now < state.scope.notBefore) return 'not-started';

  switch (event.type) {
    case 'activate':
      return state.phase === 'paused' ? { patch: { phase: 'ready' } } : 'wrong-phase';
    case 'dispatch':
      return state.phase === 'ready'
        ? reserve(state, event, 'implement', { phase: 'implementing' })
        : 'wrong-phase';
    case 'push-observed':
      if (!['implementing', 'repairing'].includes(state.phase) ||
          state.launch?.status !== 'claimed' || event.launchId !== state.launch.id) return 'unclaimed-launch';
      if (typeof event.headSha !== 'string' || !SHA.test(event.headSha) ||
          event.headSha === '0'.repeat(40) || event.headSha === state.headSha) return 'invalid-push-head';
      if (state.events.some(record => record.type === 'push-observed' && record.launchId === event.launchId)) {
        return 'push-already-recorded';
      }
      return { patch: {}, push: { launchId: event.launchId, headSha: event.headSha } };
    case 'tick':
      return 'no-change';
    case 'launch-unknown':
      if (state.launch?.id === event.launchId && state.launch.status === 'claimed') {
        return stop('blocked', 'uncertain-launch');
      }
      return state.claimedLaunches.some(launch => launch.id === event.launchId)
        ? 'launch-superseded' : 'unknown-launch';
  }

  if (!matchesPr(state, event, pr)) return 'invalid-or-stale-pr';
  if (event.type === 'review' && event.verdict !== 'APPROVED' && event.verdict !== 'CHANGES_REQUESTED') {
    return 'no-explicit-verdict';
  }

  if (event.type === 'pr-ready') {
    if (state.phase !== 'implementing' && state.phase !== 'repairing') return 'wrong-phase';
    if (state.launch?.status !== 'claimed') return 'unclaimed-launch';
    if (pr.headSha === state.headSha) return 'duplicate-head';
    if (!inScope(pr)) return stop('blocked', 'out-of-scope');
    // Only implementation and the single repair can supply a reviewable head.
    if (ciResult(state, pr) === 'failed') return stop('blocked', 'ci-failed');
    return reserve(state, event, 'review', {
      phase: 'reviewing',
      prNumber: pr.number,
      headSha: pr.headSha,
      reviews: state.reviews + 1,
    });
  }

  if (pr.headSha !== state.headSha) return 'stale-head';
  if (!inScope(pr)) return stop('blocked', 'out-of-scope');
  const ci = ciResult(state, pr);
  if (event.type === 'ci' && (state.phase === 'reviewing' || state.phase === 'awaiting-ci')) {
    if (ci === 'failed') return stop('blocked', 'ci-failed');
    if (ci === 'success' && state.phase === 'awaiting-ci') return stop('approved', 'complete');
    return 'no-change';
  }
  if (event.type !== 'review' || state.phase !== 'reviewing') return 'wrong-phase';
  if (state.launch?.status !== 'claimed') return 'unclaimed-launch';
  if (ci === 'failed') return stop('blocked', 'ci-failed');
  if (event.verdict === 'APPROVED') {
    return ci === 'success' ? stop('approved', 'complete') : { patch: { phase: 'awaiting-ci', launch: null } };
  }
  if (event.repairWithinScope !== true) return stop('blocked', 'repair-out-of-scope');
  if (state.repairs >= 1) return stop('blocked', 'repair-limit');
  return reserve(state, event, 'repair', { phase: 'repairing', repairs: state.repairs + 1 });
}

// The store must atomically write the entire new record iff the version
// matches. Only stops independent of PR metadata can retry here.
export async function recordPilotEvent(store, input) {
  for (let attempt = 0; attempt < MAX_STOP_ATTEMPTS; attempt += 1) {
    const state = await store.read();
    const result = decide(state, input);
    if (typeof result === 'string') return { changed: false, reason: result };
    const next = {
      ...state,
      ...result.patch,
      events: [...state.events, {
        id: input.event.deliveryId, type: input.event.type, actorId: input.event.actorId, at: input.now, ...result.push,
      }],
      version: state.version + 1,
    };
    if (await store.compareAndSet(state.version, next)) {
      return {
        changed: true, phase: next.phase, headSha: next.headSha,
        reservation: next.launch?.status === 'reserved' ? next.launch.id : undefined,
        stop: next.stopReason ?? undefined,
      };
    }
    if (!['paused', 'deadline', 'uncertain-launch'].includes(next.stopReason)) {
      return { changed: false, reason: 'version-conflict' };
    }
  }
  // The live gateway must deny work if it cannot persist a requested stop.
  return { changed: false, reason: 'stop-not-persisted' };
}

// Only an internal dispatcher may call this. A persisted reservation can be
// claimed once. Never retry a claimed launch after an uncertain provider call.
export async function claimPilotLaunch(store, { id, now }) {
  const state = await store.read();
  if (!Number.isSafeInteger(now) || now < state.scope.notBefore || now >= state.scope.deadline ||
      TERMINAL.has(state.phase) || state.launch?.id !== id || state.launch.status !== 'reserved') return null;
  const launch = { ...state.launch, status: 'claimed' };
  const next = {
    ...state,
    launch,
    claimedLaunches: [...state.claimedLaunches, { ...launch, claimedAt: now }],
    version: state.version + 1,
  };
  return (await store.compareAndSet(state.version, next)) ? launch : null;
}
