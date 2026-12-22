// AUT-01B/AUT-03A write gateway: the decision that precedes the one publisher
// write of the documentation pilot. Pure and credential-free. The publisher
// calls it with the state it read itself from the protected ref, the content of
// the single artifact file and the current head of the pilot branch.
//
// The artifact is never trusted beyond equality: only the two fixed fixture
// versions are accepted, and the publisher writes this module's constant, so a
// rename, symlink, executable bit, traversal or extra file cannot be expressed.
import { PILOT_PATH } from './dispatcher.mjs';

// The exact bytes are part of the pilot scope the Product Owner confirms.
export const FIXTURE = Object.freeze({
  implement: '# Autonome ontwikkelproef\n\nStatus: proeftekst.\n',
  repair: '# Autonome ontwikkelproef\n\nStatus: proef afgerond.\n',
});
const KIND = { implementing: 'implement', repairing: 'repair' };

const refuse = reason => Object.assign(new Error(`Pilot gateway refused: ${reason}`), { reason });

// The one launch that may write now: the claimed implementation or repair of a
// pilot inside its window. A paused, stopped or expired pilot has none, so a
// stop denies the write. Throws otherwise.
export function claimedFixtureLaunch(state, now) {
  const scope = state?.scope;
  if (!scope || !Number.isSafeInteger(now) || now < scope.notBefore || now >= scope.deadline) throw refuse('outside-window');
  const kind = KIND[state.phase];
  if (!kind || state.launch?.status !== 'claimed' || state.launch.kind !== kind) throw refuse('no-claimed-launch');
  const create = kind === 'implement';
  return { launchId: state.launch.id, kind, create, parent: create ? scope.revision : state.headSha };
}

// Returns what the publisher may write, or throws.
export function planFixtureWrite({ state, content, branchHead, now }) {
  const { launchId, kind, create, parent } = claimedFixtureLaunch(state, now);
  if (content !== FIXTURE[kind]) throw refuse('content-not-allowed');
  // The first write creates the branch from the pinned base. The single repair
  // fast-forwards exactly the head that was admitted for review.
  if (create ? branchHead !== null : (parent === null || branchHead !== parent)) throw refuse('branch-state');
  return { launchId, branch: state.scope.branch, path: PILOT_PATH, content: FIXTURE[kind], parent, create };
}
