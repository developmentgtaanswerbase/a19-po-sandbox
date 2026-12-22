import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { createPilot } from './dispatcher.mjs';

export const PILOT_STATE_REF = 'refs/heads/automation/dev-004-state';
export const PILOT_STATE_PATH = 'state/dev-004-pilot.json';
const SHA = /^[a-f0-9]{40}$/;
const DELIVERY = /^[A-Za-z0-9_-]{1,100}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const MAX_BYTES = 32_768;

const STOP_REASONS = {
  paused: [null],
  ready: [null],
  implementing: [null],
  reviewing: [null],
  repairing: [null],
  'awaiting-ci': [null],
  approved: ['complete'],
  stopped: ['paused'],
  expired: ['deadline'],
  blocked: ['uncertain-launch', 'out-of-scope', 'ci-failed', 'repair-out-of-scope', 'repair-limit'],
};
const EVENT_TYPES = ['activate', 'dispatch', 'push-observed', 'pr-ready', 'review', 'ci', 'tick', 'launch-unknown', 'pause'];
const SCOPE_KEYS = [
  'repositoryId', 'issueNumber', 'ownerId', 'leadId', 'dispatcherId', 'implementerId', 'reviewerId',
  'ciAppId', 'revision', 'branch', 'notBefore', 'deadline',
];
const BASE_KEYS = ['scope', 'phase', 'version', 'events', 'claimedLaunches', 'stopReason',
  'prNumber', 'headSha', 'reviews', 'repairs', 'launch'];
const LAUNCH_KEYS = ['id', 'kind', 'prNumber', 'headSha', 'status'];

export class PilotStateUpdateUncertainError extends Error {
  constructor(options) {
    super('Pilot state ref update could not be reconciled; stop and reread before acting.', options);
    this.name = 'PilotStateUpdateUncertainError';
  }
}

const matches = (pattern, value) => typeof value === 'string' && pattern.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const hasKeys = (value, keys) => value !== null && typeof value === 'object' &&
  !Array.isArray(value) && Object.keys(value).length === keys.length &&
  keys.every(k => Object.hasOwn(value, k));
const prBound = (number, sha) => (number === null && sha === null) || (positive(number) && matches(SHA, sha));
const encodeState = state => JSON.stringify({ schemaVersion: 1, writeId: randomUUID(), state }) + '\n';

// Prepare a paused first record for the authorized Dispatcher bootstrap.
// Protection and remote ref creation belong to that separate operation.
export function preparePilotGenesis(scope) {
  if (!hasKeys(scope, SCOPE_KEYS)) throw new Error('Invalid DEV-004 storage scope');
  return { ref: PILOT_STATE_REF, path: PILOT_STATE_PATH, content: encodeState(createPilot(scope)) };
}

function validEvent(event) {
  const keys = ['id', 'type', 'actorId', 'at'];
  const push = event?.type === 'push-observed';
  if (push) keys.push('launchId', 'headSha');
  return hasKeys(event, keys) && matches(DELIVERY, event.id) &&
    EVENT_TYPES.includes(event.type) && positive(event.actorId) && Number.isSafeInteger(event.at) &&
    (!push || (matches(DELIVERY, event.launchId) && matches(SHA, event.headSha) && event.headSha !== '0'.repeat(40)));
}

function validLaunch(launch, eventIds, historical) {
  const keys = historical ? [...LAUNCH_KEYS, 'claimedAt'] : LAUNCH_KEYS;
  return hasKeys(launch, keys) && eventIds.has(launch.id) && prBound(launch.prNumber, launch.headSha) &&
    ['implement', 'repair', 'review'].includes(launch.kind) &&
    (launch.kind === 'implement' ? launch.prNumber === null : launch.prNumber !== null) &&
    (historical ? launch.status === 'claimed' && Number.isSafeInteger(launch.claimedAt)
      : ['claimed', 'reserved'].includes(launch.status));
}

function validateState(state, scope) {
  if (!hasKeys(state, BASE_KEYS) || !isDeepStrictEqual(state.scope, scope) ||
      !Object.hasOwn(STOP_REASONS, state.phase) || !STOP_REASONS[state.phase].includes(state.stopReason) ||
      !prBound(state.prNumber, state.headSha) ||
      ![0, 1, 2].includes(state.reviews) || ![0, 1].includes(state.repairs) ||
      !Array.isArray(state.events) || state.events.length > 10 || !state.events.every(validEvent) ||
      !Array.isArray(state.claimedLaunches) || state.claimedLaunches.length > 4 ||
      state.version !== state.events.length + state.claimedLaunches.length) {
    throw new Error('Invalid DEV-004 pilot state');
  }
  if (state.version === 0 && !isDeepStrictEqual(state, createPilot(scope))) {
    throw new Error('Invalid DEV-004 initial state');
  }
  if ((state.reviews === 0) !== (state.prNumber === null) ||
      (state.repairs > 0 && state.reviews === 0) ||
      (['reviewing', 'repairing', 'awaiting-ci', 'approved'].includes(state.phase) && state.prNumber === null)) {
    throw new Error('Invalid DEV-004 PR state');
  }
  const eventIds = new Set(state.events.map(e => e.id));
  const claims = state.claimedLaunches;
  const claimIds = new Set(claims.map(c => c?.id));
  const launchKind = { implementing: 'implement', reviewing: 'review', repairing: 'repair' };
  const expectedLaunch = Object.hasOwn(launchKind, state.phase) ? launchKind[state.phase] : null;
  const pushes = state.events.filter(event => event.type === 'push-observed');
  if (pushes.length > 2 || new Set(pushes.map(event => event.launchId)).size !== pushes.length ||
      pushes.some(event => event.actorId !== scope.implementerId ||
        !claims.some(claim => claim?.id === event.launchId && ['implement', 'repair'].includes(claim.kind) &&
          claim.claimedAt <= event.at)) ||
      eventIds.size !== state.events.length || claimIds.size !== claims.length ||
      !claims.every(c => validLaunch(c, eventIds, true)) ||
      (expectedLaunch === null ? state.launch !== null :
        !validLaunch(state.launch, eventIds, false) || state.launch.kind !== expectedLaunch ||
        state.launch.prNumber !== state.prNumber || state.launch.headSha !== state.headSha ||
        claimIds.has(state.launch.id) !== (state.launch.status === 'claimed'))) {
    throw new Error('Invalid DEV-004 pilot history');
  }
  return state;
}

function requireAppendOnly(previous, next) {
  for (const key of ['events', 'claimedLaunches']) {
    if (!isDeepStrictEqual(previous[key], next[key].slice(0, previous[key].length))) {
      throw new Error('DEV-004 history must be append-only');
    }
  }
}

// The adapter has no network or credentials. A transport must read a file by
// immutable commit, create a single-parent commit modifying only the supplied
// path, and advance only by expected old ref and fast-forward. Its false
// result means a confirmed conflict with no write. Throw on uncertain results.
export function createPilotGitStore({ transport, scope }) {
  if (!hasKeys(scope, SCOPE_KEYS)) throw new Error('Invalid DEV-004 storage scope');
  if (typeof transport?.isAncestor !== 'function') throw new Error('DEV-004 transport must verify commit ancestry');
  const expectedScope = createPilot(scope).scope;
  let lastSeen;
  let pending = Promise.resolve();

  // Keep observations and acknowledged writes ordered within this instance.
  // Across instances the protected ref is the durable source of that order.
  function serialize(operation) {
    const result = pending.then(operation);
    pending = result.catch(() => {});
    return result;
  }

  async function readSnapshot() {
    const sha = await transport.readRef(PILOT_STATE_REF);
    if (!matches(SHA, sha)) throw new Error('DEV-004 state ref is missing or invalid');
    const content = await transport.readFileAtCommit(sha, PILOT_STATE_PATH);
    if (typeof content !== 'string' || Buffer.byteLength(content) > MAX_BYTES) {
      throw new Error('DEV-004 state file is missing or too large');
    }
    let envelope;
    try { envelope = JSON.parse(content); } catch { throw new Error('DEV-004 state file is not valid JSON'); }
    if (!hasKeys(envelope, ['schemaVersion', 'writeId', 'state']) || envelope.schemaVersion !== 1 ||
        !matches(UUID, envelope.writeId)) throw new Error('Invalid DEV-004 state envelope');
    const state = validateState(envelope.state, expectedScope);
    if (lastSeen) {
      if (state.version < lastSeen.state.version ||
          (state.version === lastSeen.state.version && sha !== lastSeen.sha)) {
        throw new Error('DEV-004 state version regressed or changed at the same version');
      }
      if (state.version > lastSeen.state.version) {
        if (sha === lastSeen.sha || await transport.isAncestor(lastSeen.sha, sha) !== true) {
          throw new Error('DEV-004 state commit ancestry could not be verified');
        }
        requireAppendOnly(lastSeen.state, state);
      }
    }
    lastSeen = { sha, state };
    return lastSeen;
  }

  async function compareAndSet(version, next) {
    if (!Number.isSafeInteger(version) || version < 0 || next?.version !== version + 1) {
      throw new Error('Invalid DEV-004 state version');
    }
    const current = await readSnapshot();
    if (current.state.version !== version) return false;
    validateState(next, expectedScope);
    requireAppendOnly(current.state, next);
    // Unique contents for each attempt: identical state and parent must
    // not yield a shared candidate commit that two callers can claim.
    const content = encodeState(next);
    const candidate = await transport.createStateCommit({ parentSha: current.sha, path: PILOT_STATE_PATH, content });
    if (!matches(SHA, candidate) || candidate === current.sha) throw new Error('Invalid DEV-004 state commit');
    try {
      const advanced = await transport.advanceRef({ ref: PILOT_STATE_REF, expectedSha: current.sha, sha: candidate, force: false });
      if (advanced === true) {
        lastSeen = { sha: candidate, state: next };
        return true;
      }
      if (advanced === false) return false;
      throw new Error('No definite DEV-004 ref update result');
    } catch (cause) {
      // Never submit the ref update a second time. Only this unique commit
      // as current head proves the write can be acknowledged safely.
      let observed;
      try { observed = await readSnapshot(); } catch {
        throw new PilotStateUpdateUncertainError({ cause });
      }
      if (observed.sha === candidate && isDeepStrictEqual(observed.state, next)) return true;
      throw new PilotStateUpdateUncertainError({ cause });
    }
  }

  return {
    read: () => serialize(async () => structuredClone((await readSnapshot()).state)),
    compareAndSet: (version, next) => {
      const candidateState = structuredClone(next);
      return serialize(() => compareAndSet(version, candidateState));
    },
  };
}
