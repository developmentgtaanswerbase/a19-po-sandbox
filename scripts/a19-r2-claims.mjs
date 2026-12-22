import { randomUUID } from 'node:crypto';

export const A19_STATE_PATH = 'state/a19.json';
const sha = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);

// Only the PO-pinned seed can authorize a start. The state ref must prohibit
// deletion and non-fast-forward updates. An extra commit can then deny service,
// but cannot reopen a consumed slot or cause a merge.
export function createR2Claims(transport, { seedRevision, stateRef, now = Date.now }) {
  if (!sha(seedRevision) || !/^refs\/heads\/[a-z0-9-]+(?:\/[a-z0-9-]+)*$/.test(stateRef)) {
    throw new Error('Invalid A19 claim binding');
  }
  async function snapshot() {
    const revision = await transport.readRef(stateRef);
    if (!sha(revision)) throw new Error('A19 claim ref unavailable');
    const content = await transport.readFileAtCommit(revision, A19_STATE_PATH);
    if (typeof content !== 'string' || Buffer.byteLength(content) > 8192) throw new Error('A19 claim state unavailable');
    const state = JSON.parse(content);
    if (state?.version !== 1 || !Object.hasOwn(state, 'slot')) throw new Error('Invalid A19 claim state');
    return { revision, state };
  }
  async function write(parentSha, state) {
    const candidate = await transport.createStateCommit({
      parentSha, path: A19_STATE_PATH, content: JSON.stringify(state) + '\n',
    });
    if (!sha(candidate)) throw new Error('A19 claim candidate unavailable');
    try {
      return await transport.advanceRef({ ref: stateRef, expectedSha: parentSha, sha: candidate, force: false }) === true
        ? candidate : null;
    } catch (error) {
      if (await transport.readRef(stateRef).catch(() => null) !== candidate) throw error;
      return candidate;
    }
  }
  return {
    async start(entry) {
      const { revision, state } = await snapshot();
      if (revision !== seedRevision || state.slot !== null) return null;
      const id = randomUUID();
      const slot = { id, status: 'started', startedAt: now(), ...entry };
      const started = await write(revision, { version: 1, slot });
      return started && { id, revision: started };
    },
    async complete(claim, result) {
      const { revision, state } = await snapshot();
      if (claim?.revision !== revision || state.slot?.status !== 'started' || state.slot.id !== claim.id ||
          (result?.status !== 'denied' && (result?.status !== 'merged' || !sha(result.sha)))) {
        throw new Error('A19 claim outcome unavailable');
      }
      const slot = { ...state.slot, status: 'terminal', finishedAt: now(), result };
      if (!await write(revision, { version: 1, slot })) throw new Error('A19 completion was not confirmed');
    },
  };
}
