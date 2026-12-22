import { isDeepStrictEqual } from 'node:util';
import { createPilot, PILOT_PATH } from './dispatcher.mjs';

const CHECK_NAME = 'Typecheck, Tests and Build';
const SHA = /^[a-f0-9]{40}$/;
const isSha = value => typeof value === 'string' && SHA.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const unavailable = reason => ({ status: 'unavailable', reason });
const ORIGINAL_APPROVAL = `query($id:ID!){node(id:$id){... on PullRequestReview{
  id state body lastEditedAt editor{login} author{login} commit{oid}
}}}`;

export async function verifyOriginalApproval(graphql, review, headSha) {
  if (typeof review?.node_id !== 'string' || typeof review.user?.login !== 'string') return false;
  try {
    const { node } = await graphql(ORIGINAL_APPROVAL, { id: review.node_id });
    return node?.id === review.node_id && node.state === 'APPROVED' && node.body === review.body &&
      node.commit?.oid === headSha && node.author?.login === review.user.login &&
      node.lastEditedAt === null && node.editor === null;
  } catch { return false; }
}

export function prMetadata(pr) {
  return {
    number: pr?.number,
    state: pr?.state,
    draft: pr?.draft,
    authorId: pr?.user?.id,
    repositoryId: pr?.base?.repo?.id,
    headRepositoryId: pr?.head?.repo?.id,
    base: pr?.base?.ref,
    baseSha: pr?.base?.sha,
    branch: pr?.head?.ref,
    headSha: pr?.head?.sha,
    changedFiles: pr?.changed_files,
  };
}

async function readFileScope(get, pr) {
  const route = '/pulls/' + pr.number;
  const files = await get(route + '/files?per_page=2');
  if (!Array.isArray(files) || files.length !== 1 ||
      files[0]?.filename !== PILOT_PATH || !['added', 'modified'].includes(files[0]?.status) ||
      !isSha(files[0]?.sha)) return false;

  const commit = await get('/git/commits/' + pr.headSha);
  if (commit?.sha !== pr.headSha || !isSha(commit.tree?.sha)) return false;
  const root = await get('/git/trees/' + commit.tree.sha);
  if (!Array.isArray(root?.tree)) return false;
  const directory = root.tree.find(entry => entry?.path === 'docs');
  if (root?.sha !== commit.tree.sha || root.truncated !== false ||
      directory?.type !== 'tree' || directory.mode !== '040000' || !isSha(directory.sha)) return false;
  const docs = await get('/git/trees/' + directory.sha);
  if (!Array.isArray(docs?.tree)) return false;
  const file = docs.tree.find(entry => 'docs/' + entry?.path === PILOT_PATH);
  const valid = docs?.sha === directory.sha && docs.truncated === false &&
    file?.type === 'blob' && file.mode === '100644' && file.sha === files[0].sha;
  return valid ? { path: PILOT_PATH, change: files[0].status, mode: file.mode } : null;
}

function latestReview(reviews, reviewerId, headSha) {
  if (!Array.isArray(reviews) || reviews.length >= 100) return { status: 'unavailable' };
  const decisive = reviews.filter(review => review?.user?.id === reviewerId &&
    ['APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'].includes(review.state));
  if (decisive.some(review => !positive(review.id) || !isSha(review.commit_id) ||
      !Number.isFinite(Date.parse(review.submitted_at))) ||
      new Set(decisive.map(review => review.id)).size !== decisive.length) return { status: 'unavailable' };
  decisive.sort((a, b) => Date.parse(b.submitted_at) - Date.parse(a.submitted_at) || b.id - a.id);
  const review = decisive[0];
  if (!review) return { status: 'missing' };
  // GitHub can update the review's commit_id without changing the reviewer's verdict.
  const verdictSha = typeof review.body === 'string' ? /\b[a-f0-9]{40}\b/.exec(review.body)?.[0] : undefined;
  const current = review.commit_id === headSha && (review.state !== 'APPROVED' || verdictSha === headSha);
  return {
    status: review.state === 'DISMISSED' ? 'dismissed' :
      current ? review.state : 'stale',
    id: review.id,
    headSha: review.commit_id,
    reviewerId,
  };
}

export async function readCi(get, pr, appId, { requireBase = false, workflow = 'ci.yml' } = {}) {
  if (!/^[a-z0-9-]+\.yml$/.test(workflow)) throw new Error('Invalid CI workflow');
  const results = await get('/commits/' + pr.headSha + '/check-runs?filter=latest&per_page=100');
  if (!Array.isArray(results?.check_runs) || results.total_count !== results.check_runs.length ||
      results.check_runs.length >= 100) return { status: 'unavailable' };
  const candidates = results.check_runs.filter(run => run?.name === CHECK_NAME && run.app?.id === appId);
  if (!candidates.length) return { status: 'missing' };
  const [check] = candidates;
  if (candidates.length !== 1 || !positive(check.id) || check.head_sha !== pr.headSha ||
      !['completed', 'in_progress', 'queued', 'requested', 'waiting', 'pending'].includes(check.status)) {
    return { status: 'unavailable' };
  }
  // The Actions app is shared by workflows. Require the actual check run to
  // be a job of the repository's approved workflow for this PR and head.
  const runs = await get('/actions/workflows/' + workflow + '/runs?event=pull_request&per_page=100&head_sha=' + pr.headSha);
  if (!Array.isArray(runs?.workflow_runs) || runs.total_count !== runs.workflow_runs.length ||
      runs.workflow_runs.length >= 100) return { status: 'unavailable' };
  const workflowRuns = runs.workflow_runs.filter(run => positive(run?.id) && positive(run.run_attempt) &&
    run.repository?.id === pr.repositoryId && run.head_repository?.id === pr.headRepositoryId &&
    run.event === 'pull_request' && run.head_branch === pr.branch && run.head_sha === pr.headSha &&
    run.check_suite_id === check.check_suite?.id && positive(run.check_suite_id) &&
    run.path === '.github/workflows/' + workflow);
  if (workflowRuns.length !== 1) return { status: 'unavailable' };
  const [run] = workflowRuns;
  if (requireBase && (run.status !== 'completed' || run.conclusion !== 'success' ||
      !run.pull_requests?.some(link => link.number === pr.number && link.head?.sha === pr.headSha &&
        link.base?.sha === pr.baseSha && link.base?.repo?.id === pr.repositoryId))) return { status: 'unavailable' };
  const jobs = await get('/actions/runs/' + run.id + '/attempts/' + run.run_attempt + '/jobs?per_page=100');
  if (!Array.isArray(jobs?.jobs) || jobs.total_count !== jobs.jobs.length ||
      jobs.jobs.length >= 100) return { status: 'unavailable' };
  const matches = jobs.jobs.filter(job => job?.run_id === run.id && job.head_sha === pr.headSha &&
    job.name === CHECK_NAME && positive(job.id) && job.check_run_url === jobUrl(pr, check.id));
  if (matches.length !== 1 || matches[0].conclusion !== check.conclusion ||
      matches[0].status !== check.status) return { status: 'unavailable' };
  return {
    status: check.status === 'completed' ? (check.conclusion === 'success' ? 'success' : 'failed') : 'pending',
    checkId: check.id,
    runId: run.id,
    appId,
    headSha: pr.headSha,
  };
}

function jobUrl(pr, checkId) {
  return 'https://api.github.com/repos/' + pr.repository + '/check-runs/' + checkId;
}

export async function observePilotPullRequest(get, { owner, repo, repositoryId, graphql }, scope, knownPrNumber = null) {
  const { scope: expected } = createPilot(scope);
  if (expected.repositoryId !== repositoryId ||
      (knownPrNumber !== null && !positive(knownPrNumber))) throw new Error('Invalid DEV-007 observation scope');

  const issue = await get('/issues/' + expected.issueNumber);
  if (issue?.number !== expected.issueNumber || issue?.pull_request || !['open', 'closed'].includes(issue?.state)) {
    return unavailable('unverified-issue');
  }
  if (issue.state === 'closed') return { status: 'issue-closed' };
  let number = knownPrNumber;
  if (number === null) {
    const head = encodeURIComponent(owner + ':' + expected.branch);
    const candidates = await get('/pulls?state=open&base=main&per_page=2&head=' + head);
    if (!Array.isArray(candidates) || candidates.length > 1) return unavailable('ambiguous-pull-request');
    if (!candidates.length) return { status: 'waiting-for-pull-request' };
    number = candidates[0]?.number;
    if (!positive(number)) return unavailable('unverified-pull-request');
  }

  const route = '/pulls/' + number;
  const before = prMetadata(await get(route));
  if (before.number !== number || before.repositoryId !== repositoryId ||
      before.headRepositoryId !== repositoryId || before.authorId !== expected.implementerId ||
      before.base !== 'main' || before.branch !== expected.branch ||
      !isSha(before.baseSha) || !isSha(before.headSha)) return unavailable('unverified-pull-request');
  if (before.state === 'closed') return { status: 'pull-request-closed', number, headSha: before.headSha };
  if (before.state !== 'open' || before.draft !== false) return unavailable('pull-request-not-ready');
  const file = before.changedFiles === 1 && await readFileScope(get, before);
  if (!file) return unavailable('out-of-scope-diff');

  const [ci, reviews] = await Promise.all([
    readCi(get, { ...before, repository: owner + '/' + repo }, expected.ciAppId),
    get(route + '/reviews?per_page=100'),
  ]);
  let review = latestReview(reviews, expected.reviewerId, before.headSha);
  if (review.status === 'APPROVED' &&
      !await verifyOriginalApproval(graphql, reviews.find(entry => entry.id === review.id), before.headSha)) {
    review = { status: 'unavailable' };
  }
  if (!isDeepStrictEqual(before, prMetadata(await get(route)))) return unavailable('pull-request-changed');
  return {
    status: 'observed',
    number,
    branch: expected.branch,
    headSha: before.headSha,
    file,
    ci,
    review,
  };
}
