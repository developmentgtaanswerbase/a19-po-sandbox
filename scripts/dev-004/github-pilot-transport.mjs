// DEV-004 GitHub transport for the pilot state store. It implements the
// interface expected by createPilotGitStore on top of a caller-supplied fetch
// and token provider. It holds no credentials, reads no environment variables,
// writes no logs and is not wired into any running process.
//
// Results follow the adapter contract: advanceRef returns false only for a
// confirmed conflict without a write, and every uncertain outcome throws.
import { createHash, randomUUID } from 'node:crypto';
import { PILOT_PATH } from './dispatcher.mjs';
import { createPilotGitStore, PILOT_STATE_PATH, PILOT_STATE_REF } from './git-pilot-store.mjs';
import { observePilotPullRequest, prMetadata } from './github-pilot-observer.mjs';
import { claimedFixtureLaunch, FIXTURE, planFixtureWrite } from './pilot-gateway.mjs';

const API = 'https://api.github.com';
const GRAPHQL = `${API}/graphql`;
const UPDATE_REFS = 'mutation DevPilotUpdateRefs($input: UpdateRefsInput!) { updateRefs(input: $input) { clientMutationId } }';
const API_VERSION = '2022-11-28';
const SHA = /^[a-f0-9]{40}$/;
const NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$/;
const MAX_BYTES = 32_768;
const MAX_FIXTURE_BYTES = 4096;
const DEFAULT_TIMEOUT_MS = 10_000;
const REF_PATH = PILOT_STATE_REF.replace(/^refs\//, '');
const COMMIT_MESSAGE = 'chore(dev-004): update pilot state';
const PILOT_BRANCH = /^docs\/dev-004-pilot-[a-z0-9-]+$/;

// Errors carry only a fixed message and, where known, a safe reason code and
// HTTP status. They never wrap a lower-level error, its message or its stack,
// because those can contain request details such as credentials.
export class PilotTransportError extends Error {
  constructor(message, { reason, status } = {}) {
    super(`DEV-004 transport: ${message}`);
    this.name = 'PilotTransportError';
    if (reason !== undefined) this.reason = reason;
    if (status !== undefined) this.status = status;
  }
}

const isSha = value => typeof value === 'string' && SHA.test(value);
const isPlainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const fail = message => { throw new PilotTransportError(message); };
const blobSha = content => createHash('sha1')
  .update(`blob ${Buffer.byteLength(content)}\0`).update(content).digest('hex');

function requireRef(name) {
  if (name !== PILOT_STATE_REF) fail('only the fixed pilot state ref is allowed');
}
function requirePath(path) {
  if (path !== PILOT_STATE_PATH) fail('only the fixed pilot state file is allowed');
}
function requireSha(value, label) {
  if (!isSha(value)) fail(`invalid ${label}`);
}

export function createGitHubPilotTransport({
  fetch, getToken, owner, repo, repositoryId, timeoutMs = DEFAULT_TIMEOUT_MS,
  stateRef = PILOT_STATE_REF, statePath = PILOT_STATE_PATH, now = Date.now,
} = {}) {
  const sandboxClaim = repositoryId === 1501246584 && owner === 'codexgtaanswerbase' &&
    repo === 'r1-branch-rules-sandbox' && stateRef === 'refs/heads/a19-claim' && statePath === 'state/a19.json';
  if (!sandboxClaim && ![[PILOT_STATE_REF, PILOT_STATE_PATH], ['refs/heads/automation/aut-002-state', 'state/aut-002.json'],
    ['refs/heads/automation/a19-state', 'state/a19.json']].some(([ref, path]) => ref === stateRef && path === statePath)) fail('invalid state destination');
  const targetRef = stateRef;
  const targetPath = statePath;
  const targetRefPath = targetRef.replace(/^refs\//, '');
  const checkRef = name => { if (name !== targetRef) fail('only the fixed pilot state ref is allowed'); };
  const checkPath = path => { if (path !== targetPath) fail('only the fixed pilot state file is allowed'); };
  if (typeof fetch !== 'function') fail('fetch must be supplied by the caller');
  if (typeof getToken !== 'function') fail('getToken must be supplied by the caller');
  if (typeof owner !== 'string' || !NAME.test(owner) || typeof repo !== 'string' || !NAME.test(repo)) {
    fail('invalid repository name');
  }
  if (!Number.isSafeInteger(repositoryId) || repositoryId <= 0) fail('invalid repository id');
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 60_000) fail('invalid timeout');

  const base = `${API}/repos/${owner}/${repo}`;
  let verifiedRepository;

  // Every request goes to the fixed repository or the GraphQL endpoint. The
  // token travels only in the Authorization header. Failures of getToken and
  // fetch are replaced by fixed errors; their original text is discarded.
  async function send(method, route, { body, allow = [], url = `${base}${route}` } = {}) {
    let token;
    try { token = await getToken(); } catch {
      throw new PilotTransportError('token provider failed', { reason: 'token-provider' });
    }
    if (typeof token !== 'string' || token.length === 0 || /[\s]/.test(token)) {
      throw new PilotTransportError('token provider returned no usable token', { reason: 'token-provider' });
    }
    let response;
    try {
      response = await fetch(url, {
        method,
        headers: {
          Accept: 'application/vnd.github+json',
          Authorization: `Bearer ${token}`,
          'X-GitHub-Api-Version': API_VERSION,
          'User-Agent': 'gta-answerbase-dev004-pilot',
          ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (error) {
      const timeout = error?.name === 'TimeoutError' || error?.name === 'AbortError';
      throw new PilotTransportError(`${method} ${route} did not complete`, { reason: timeout ? 'timeout' : 'network' });
    }
    const status = response?.status;
    if (!Number.isSafeInteger(status)) fail(`${method} ${route} returned no status`);
    const ok = status >= 200 && status < 300;
    if (!ok && !allow.includes(status)) {
      throw new PilotTransportError(`${method} ${route} returned ${status}`, { reason: 'http-status', status });
    }
    let json = null;
    try { json = await response.json(); } catch {
      if (ok) fail(`${method} ${route} returned an unreadable body`);
    }
    return { status, ok, json };
  }

  // Resolves once per instance to the repository's GraphQL node ID, after
  // checking that the numeric ID matches the pilot scope.
  async function verifyRepository() {
    verifiedRepository ??= (async () => {
      const { json } = await send('GET', '');
      if (json?.id !== repositoryId) fail('repository id does not match the pilot scope');
      if (typeof json?.node_id !== 'string' || !/^[A-Za-z0-9_=-]{1,100}$/.test(json.node_id)) {
        fail('repository node id is missing or malformed');
      }
      return json.node_id;
    })();
    try { return await verifiedRepository; } catch (error) { verifiedRepository = undefined; throw error; }
  }

  async function api(method, route, options) {
    await verifyRepository();
    return send(method, route, options);
  }

  async function readRef(name) {
    checkRef(name);
    const { status, json } = await api('GET', `/git/ref/${targetRefPath}`, { allow: [404] });
    if (status === 404) return null;
    if (json?.ref !== targetRef || json?.object?.type !== 'commit' || !isSha(json?.object?.sha)) {
      fail('state ref response is malformed');
    }
    return json.object.sha;
  }

  async function readFileAtCommit(sha, path) {
    requireSha(sha, 'commit');
    checkPath(path);
    const { status, json } = await api('GET', `/contents/${targetPath}?ref=${sha}`, { allow: [404] });
    if (status === 404) return null;
    if (json?.type !== 'file' || json?.path !== targetPath || json?.encoding !== 'base64' ||
        typeof json?.content !== 'string' || !isSha(json?.sha)) {
      fail('state file response is malformed');
    }
    const content = Buffer.from(json.content.replace(/\n/g, ''), 'base64').toString('utf8');
    if (blobSha(content) !== json.sha) fail('state file content does not match its blob id');
    return content;
  }

  async function compare(baseSha, headSha) {
    const { json } = await api('GET', `/compare/${baseSha}...${headSha}`);
    if (!['ahead', 'behind', 'identical', 'diverged'].includes(json?.status)) fail('compare response is malformed');
    return json;
  }

  async function isAncestor(ancestorSha, descendantSha) {
    requireSha(ancestorSha, 'ancestor');
    requireSha(descendantSha, 'descendant');
    const result = await compare(ancestorSha, descendantSha);
    if (result.status === 'identical') return true;
    if (result.status === 'ahead') {
      if (result.merge_base_commit?.sha !== ancestorSha) fail('compare merge base is inconsistent');
      return true;
    }
    return false;
  }

  // Creates one single-parent commit that adds or modifies exactly one regular
  // file and independently re-checks the resulting diff. It moves no ref.
  async function commitOneFile({ parentSha, path, content, message, status, maxBytes }) {
    requireSha(parentSha, 'parent');
    if (typeof content !== 'string' || Buffer.byteLength(content) > maxBytes) fail('file content is missing or too large');

    const parent = (await api('GET', `/git/commits/${parentSha}`)).json;
    if (parent?.sha !== parentSha || !isSha(parent?.tree?.sha)) fail('parent commit response is malformed');

    const blob = (await api('POST', '/git/blobs', { body: { content, encoding: 'utf-8' } })).json;
    if (blob?.sha !== blobSha(content)) fail('created blob does not match the file content');

    const tree = (await api('POST', '/git/trees', {
      body: { base_tree: parent.tree.sha, tree: [{ path, mode: '100644', type: 'blob', sha: blob.sha }] },
    })).json;
    if (!isSha(tree?.sha) || tree.sha === parent.tree.sha) fail('created tree is malformed or unchanged');

    const commit = (await api('POST', '/git/commits', {
      body: { message, tree: tree.sha, parents: [parentSha] },
    })).json;
    if (!isSha(commit?.sha) || commit.sha === parentSha || commit?.tree?.sha !== tree.sha ||
        !Array.isArray(commit?.parents) || commit.parents.length !== 1 || commit.parents[0]?.sha !== parentSha) {
      fail('created commit is not a single-parent child of the expected head');
    }

    // Independent check of the final diff: exactly one commit ahead, and only
    // the expected file changed in the expected way.
    const diff = await compare(parentSha, commit.sha);
    if (diff.status !== 'ahead' || diff.ahead_by !== 1 || diff.behind_by !== 0 ||
        !Array.isArray(diff.files) || diff.files.length !== 1 ||
        diff.files[0]?.filename !== path || diff.files[0]?.status !== status) {
      fail('created commit changes more than the expected file');
    }
    return commit.sha;
  }

  async function createStateCommit({ parentSha, path, content } = {}) {
    requireSha(parentSha, 'parent');
    checkPath(path);
    return commitOneFile({ parentSha, path: targetPath, content, message: COMMIT_MESSAGE, status: 'modified', maxBytes: MAX_BYTES });
  }

  async function advanceRef({ ref, expectedSha, sha, force } = {}) {
    checkRef(ref);
    requireSha(expectedSha, 'expected head');
    requireSha(sha, 'candidate');
    if (force !== false) fail('force updates are never sent');
    if (sha === expectedSha) fail('candidate equals the expected head');
    return compareAndSetRef(targetRef, expectedSha, sha, () => readRef(targetRef));
  }

  // One atomic compare-and-set through GraphQL updateRefs: GitHub applies the
  // update only while the ref is exactly beforeOid, and force=false also
  // requires a fast-forward. The mutation is sent once per call; this function
  // never retries it.
  //
  // - Each call sends a fresh clientMutationId. Only a reply without errors
  //   whose updateRefs payload is a plain object returning that same ID
  //   counts as success. A missing, empty or mismatched confirmation throws,
  //   and the adapter reconciles by re-reading the ref.
  // - A GraphQL error is a rejection with no write. It counts as a conflict
  //   (false) only when a re-read shows the ref at a commit other than the
  //   expected head that does not contain the candidate. A ref still at the
  //   expected head means the rejection had another cause, such as a rule or
  //   permission, so it throws.
  // - Network errors, timeouts, HTTP errors and unreadable or ambiguous
  //   replies throw, and the adapter reconciles by re-reading.
  async function compareAndSetRef(name, expectedSha, sha, readCurrent) {
    const repositoryNodeId = await verifyRepository();
    const clientMutationId = randomUUID();
    const { json } = await send('POST', '/graphql', {
      url: GRAPHQL,
      body: {
        query: UPDATE_REFS,
        variables: { input: {
          clientMutationId,
          repositoryId: repositoryNodeId,
          refUpdates: [{ name, beforeOid: expectedSha, afterOid: sha, force: false }],
        } },
      },
    });
    if (!isPlainObject(json)) fail('ref update reply is ambiguous');
    const errors = json.errors;
    const payload = isPlainObject(json.data) ? json.data.updateRefs : undefined;
    if (errors === undefined || errors === null) {
      if (isPlainObject(payload) && payload.clientMutationId === clientMutationId) return true;
      fail('ref update reply does not confirm this mutation');
    }
    if (!Array.isArray(errors) || errors.length === 0) fail('ref update reply is ambiguous');
    if (payload !== null && payload !== undefined) fail('ref update reply is ambiguous');

    const after = await readCurrent();
    if (after === null || after === expectedSha || after === sha) {
      fail('ref update was rejected without a confirmed conflict');
    }
    if (await isAncestor(sha, after)) fail('ref update was rejected but the candidate is in the ref history');
    return false;
  }

  const observe = (scope, prNumber) => observePilotPullRequest(
    async route => (await api('GET', route)).json,
    { owner, repo, repositoryId, async graphql(query, variables) {
      const { json } = await api('POST', '/graphql', { url: GRAPHQL, body: { query, variables } });
      if (json?.errors || !json?.data) fail('review evidence unavailable');
      return json.data;
    } },
    scope,
    prNumber,
  );

  async function readPilotBranch(scope) {
    if (scope?.repositoryId !== repositoryId || typeof scope.branch !== 'string' ||
        !PILOT_BRANCH.test(scope.branch)) fail('invalid pilot branch scope');
    const ref = 'refs/heads/' + scope.branch;
    const { status, json } = await api('GET', '/git/ref/heads/' + scope.branch, { allow: [404] });
    if (status === 404) return null;
    if (json?.ref !== ref || json.object?.type !== 'commit' || !isSha(json.object.sha)) {
      fail('pilot branch ref is malformed');
    }
    return json.object.sha;
  }

  // Publisher side of the pilot. Construct a separate instance with the
  // publisher's credential; the Dispatcher instance must never publish. The
  // caller names the launch it holds and hands over the artifact file, nothing
  // else: branch, parent and bytes come from the protected state ref, which only
  // the Dispatcher writes, and from the gateway.
  function pilotStateReader(scope) {
    if (scope?.repositoryId !== repositoryId || typeof scope.branch !== 'string' || !PILOT_BRANCH.test(scope.branch)) {
      fail('invalid pilot publication scope');
    }
    return createPilotGitStore({ transport: { readRef, readFileAtCommit, isAncestor }, scope });
  }

  function requireLaunch(state, launchId) {
    const launch = claimedFixtureLaunch(state, now());
    if (launch.launchId !== launchId) {
      throw new PilotTransportError('this launch does not hold the claim', { reason: 'stale-launch' });
    }
    return launch;
  }

  // Returns the new head, or false for a confirmed conflict without a write.
  // Refusals throw with a reason and move no ref. Stop and claim are read again
  // immediately before the ref write; a stop landing after that read still lets
  // this one claimed write finish. Every uncertain outcome throws and is never
  // retried: the caller records the launch as unknown instead of republishing.
  async function publishPilotCommit(scope, { launchId, content } = {}) {
    const store = pilotStateReader(scope);
    const admit = async () => {
      const state = await store.read();
      requireLaunch(state, launchId);
      const branchHead = await readPilotBranch(scope);
      try {
        return planFixtureWrite({ state, content, branchHead, now: now() });
      } catch (error) {
        if (error.reason === 'branch-state') return null;
        throw error;
      }
    };
    const plan = await admit();
    if (!plan) return false;
    const sha = await commitOneFile({
      parentSha: plan.parent, path: PILOT_PATH, content: plan.content, status: plan.create ? 'added' : 'modified',
      message: 'docs(aut-01b): pilot fixture', maxBytes: MAX_FIXTURE_BYTES,
    });
    if (!await admit()) return false;

    const branchRef = 'refs/heads/' + scope.branch;
    if (plan.create) {
      // POST refuses an existing ref, so it is already create-if-absent.
      const { status, json } = await api('POST', '/git/refs', { body: { ref: branchRef, sha }, allow: [422] });
      const after = await readPilotBranch(scope);
      if (status === 422) {
        // A rule or permission refusal leaves no branch: not a conflict.
        if (after === null || after === sha) fail('pilot branch creation was rejected without a confirmed conflict');
        return false;
      }
      if (after !== sha || json?.object?.sha !== sha) fail('pilot branch update is not confirmed');
      // Only this confirmed create may open the PR; see ensurePilotPullRequest.
      mayOpenPr.set(launchId, sha);
      return sha;
    }
    // A REST fast-forward does not compare the old head; the repair must.
    if (!await compareAndSetRef(branchRef, plan.parent, sha, () => readPilotBranch(scope))) return false;
    if (await readPilotBranch(scope) !== sha) fail('pilot branch update is not confirmed');
    return sha;
  }

  // The right to POST the PR is the one successful creation of the pilot branch:
  // GitHub refuses a second create, planFixtureWrite refuses a create once the
  // branch exists, and no other instance holds this entry. A restart, a second
  // instance or a lost reply therefore leaves nobody with the right, and the PR
  // is read back, never posted blind. A crash between branch and PR leaves the
  // launch unconfirmed (fail-closed), never a second PR.
  const mayOpenPr = new Map();

  // The one pilot PR of this launch, bound to repository, publisher, branch and
  // the commit just published. The implementation opens it, the repair must
  // find it. It is posted at most once per launch, and only by the instance that
  // created the branch: after a lost or unreadable reply it is read back only.
  async function ensurePilotPullRequest(scope, { launchId, headSha } = {}) {
    const store = pilotStateReader(scope);
    requireSha(headSha, 'published head');
    const admit = async () => {
      const state = await store.read();
      const launch = requireLaunch(state, launchId);
      if (await readPilotBranch(scope) !== headSha) fail('the pilot branch is not at the published commit');
      return { ...launch, prNumber: state.prNumber };
    };
    const launch = await admit();

    const diff = await compare(launch.parent, headSha);
    if (diff.status !== 'ahead' || diff.ahead_by !== 1 || !Array.isArray(diff.files) || diff.files.length !== 1 ||
        diff.files[0]?.filename !== PILOT_PATH || diff.files[0]?.sha !== blobSha(FIXTURE[launch.kind])) {
      fail('the published head is not the fixture commit of this launch');
    }

    const matches = pr => {
      const found = prMetadata(pr);
      return Number.isSafeInteger(found.number) && found.number > 0 && found.state === 'open' && found.draft === false &&
        found.authorId === scope.implementerId && found.repositoryId === repositoryId &&
        found.headRepositoryId === repositoryId && found.base === 'main' && found.branch === scope.branch &&
        found.headSha === headSha && (launch.prNumber === null || found.number === launch.prNumber);
    };
    const head = encodeURIComponent(`${owner}:${scope.branch}`);
    const findOpen = async () => {
      const open = (await api('GET', `/pulls?state=open&base=main&per_page=2&head=${head}`)).json;
      if (!Array.isArray(open) || open.length > 1) fail('ambiguous pilot pull request');
      if (open.length && !matches(open[0])) fail('the open pilot pull request does not match the publisher and head');
      return open[0]?.number ?? null;
    };

    const existing = await findOpen();
    if (existing !== null) return existing;
    if (!launch.create) fail('the pilot pull request of the repair is missing');
    await admit();
    // Check and use up the right in one synchronous step, so overlapping calls
    // cannot both pass.
    if (mayOpenPr.get(launchId) !== headSha) fail('pilot pull request creation is unconfirmed');
    mayOpenPr.delete(launchId);
    let pr;
    try {
      pr = (await api('POST', '/pulls', { body: {
        title: 'docs: autonomous development pilot fixture', head: scope.branch, base: 'main', draft: false,
        body: `Automated documentation pilot for issue #${scope.issueNumber}. Do not merge before the pilot is accepted.`,
      } })).json;
    } catch (error) {
      const found = await findOpen();
      if (found !== null) return found;
      throw error;
    }
    if (!matches(pr)) fail('the created pilot pull request does not match the publisher and head');
    return pr.number;
  }

  async function verifyDispatchTarget(scope, label) {
    if (scope?.repositoryId !== repositoryId || !Number.isSafeInteger(scope.issueNumber) ||
        scope.issueNumber <= 0 || !isSha(scope.revision)) fail('invalid pilot dispatch scope');
    const [main, issue] = await Promise.all([
      api('GET', '/git/ref/heads/main'),
      api('GET', '/issues/' + scope.issueNumber),
    ]);
    const ref = main.json;
    const target = issue.json;
    return ref?.ref === 'refs/heads/main' && ref.object?.type === 'commit' && ref.object.sha === scope.revision &&
      target?.number === scope.issueNumber && target.state === 'open' && !target.pull_request &&
      Array.isArray(target.labels) && target.labels.some(item => item?.id === label.id && item.name === label.name);
  }

  async function readProtectionRules(scope) {
    if (scope?.repositoryId !== repositoryId || typeof scope.branch !== 'string' ||
        !PILOT_BRANCH.test(scope.branch)) fail('invalid pilot protection scope');
    const readRules = async branch => (await api('GET', '/rules/branches/' + encodeURIComponent(branch))).json;
    const [stateRules, branchRules] = await Promise.all([
      readRules(targetRefPath.replace(/^heads\//, '')), readRules(scope.branch),
    ]);
    return { stateRules, branchRules };
  }

  return {
    readRef, readFileAtCommit, isAncestor, createStateCommit, advanceRef, observe, readPilotBranch, readProtectionRules,
    publishPilotCommit, ensurePilotPullRequest, verifyDispatchTarget,
  };
}
