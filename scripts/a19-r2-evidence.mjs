import { prMetadata, readCi, verifyOriginalApproval } from './dev-004/github-pilot-observer.mjs';
import { A19_CHECK } from './a19-r2-github.mjs';

const CI = 'Typecheck, Tests and Build';
const CI_APP = 15368;
const WEB_FLOW_ID = 19864447;
const MERGE_SETTINGS = {
  allow_auto_merge: false,
  allow_squash_merge: true,
  allow_merge_commit: false,
  allow_rebase_merge: false,
};
const sha = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);
const id = value => Number.isSafeInteger(value) && value > 0;
const THREADS = `query($owner:String!,$repo:String!,$pr:Int!){
  repository(owner:$owner,name:$repo){pullRequest(number:$pr){
    headRefOid baseRefOid reviewDecision
    reviewThreads(first:100){nodes{isResolved}pageInfo{hasNextPage}}}}}`;

function complete(items) {
  if (!Array.isArray(items) || items.length >= 100 || items.includes(undefined)) throw new Error('Incomplete A19 evidence');
  return items;
}

export function rulesMatch(rules, attesterAppId) {
  const of = type => rules.filter(rule => rule.type === type).map(rule => rule.parameters);
  const requires = (context, app, strict) => of('required_status_checks').some(p =>
    (!strict || p.strict_required_status_checks_policy === true) &&
    p.required_status_checks?.some(c => c.context === context && c.integration_id === app));
  return requires(CI, CI_APP, true) && requires(A19_CHECK, attesterAppId, false) &&
    of('pull_request').some(p => p.required_approving_review_count >= 1 && p.dismiss_stale_reviews_on_push === true &&
      p.require_last_push_approval === true && p.required_review_thread_resolution === true &&
      p.require_code_owner_review === true && p.allowed_merge_methods?.length === 1 && p.allowed_merge_methods[0] === 'squash') &&
    ['deletion', 'required_linear_history', 'non_fast_forward'].every(type => of(type).length > 0);
}

async function lastPusher(get, branch, headSha) {
  const ref = encodeURIComponent('refs/heads/' + branch);
  const batches = await Promise.all(['push', 'force_push', 'branch_creation'].map(type =>
    get(`/activity?ref=${ref}&activity_type=${type}&per_page=100`).then(complete)));
  const events = batches.flat().filter(event => event.after === headSha);
  if (!events.length || events.some(event => !id(event.actor?.id) || !Number.isFinite(Date.parse(event.timestamp)))) return null;
  events.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
  const [last, other] = events;
  return other?.timestamp === last.timestamp && other.actor.id !== last.actor.id ? null : last.actor.id;
}

async function treeAt(get, commitSha) {
  const commit = await get('/git/commits/' + commitSha);
  if (commit?.sha !== commitSha || !sha(commit.tree?.sha)) throw new Error('A19 tree unavailable');
  const tree = await get(`/git/trees/${commit.tree.sha}?recursive=1`);
  if (tree?.sha !== commit.tree.sha || tree.truncated !== false || !Array.isArray(tree.tree)) throw new Error('Incomplete A19 tree');
  return new Map(tree.tree.filter(entry => entry.type === 'blob').map(entry => [entry.path, entry.mode]));
}

export function createR2Collector({ owner, repo, get, graphql, profile, role }) {
  return async (target, scope) => {
    const { pr: number, headSha, baseSha, baseRef, repositoryId, attesterAppId } = target;
    const route = '/pulls/' + number;
    const [info, raw, base] = await Promise.all([get(''), get(route), get('/git/ref/heads/' + baseRef)]);
    const pr = { ...prMetadata(raw), repository: owner + '/' + repo };
    // GitHub omits merge settings from repository metadata without Contents: write.
    // The executor must verify all settings before claiming and before sending.
    const mergeSettingsMatch = Object.entries(MERGE_SETTINGS).every(([key, expected]) =>
      info[key] === expected || (role === 'attester' && !Object.hasOwn(info, key)));
    if (info.id !== repositoryId || info.default_branch !== baseRef || !mergeSettingsMatch ||
        pr.number !== number || pr.repositoryId !== repositoryId || pr.headRepositoryId !== repositoryId ||
        pr.base !== baseRef || pr.baseSha !== baseSha || pr.headSha !== headSha ||
        base.ref !== 'refs/heads/' + baseRef || base.object?.type !== 'commit' || base.object.sha !== baseSha) return { complete: false };
    const [files, commits, reviews, compare, baseModes, headModes, rules, slotRules, controlRules, graph, pusher, ci] = await Promise.all([
      get(route + '/files?per_page=100').then(complete),
      get(route + '/commits?per_page=100').then(complete),
      get(route + '/reviews?per_page=100').then(complete),
      get(`/compare/${baseSha}...${headSha}`),
      treeAt(get, baseSha), treeAt(get, headSha),
      get('/rules/branches/' + baseRef),
      get('/rules/branches/' + encodeURIComponent(profile.claimBranch)),
      get('/rules/branches/' + encodeURIComponent(profile.controlBranch)),
      graphql(THREADS, { owner, repo, pr: number }),
      lastPusher(get, pr.branch, headSha),
      readCi(get, pr, CI_APP, { requireBase: true, workflow: profile.ci }),
    ]);
    const reviewView = graph.repository?.pullRequest;
    if (reviewView?.headRefOid !== headSha || reviewView.baseRefOid !== baseSha ||
        reviewView.reviewThreads?.pageInfo?.hasNextPage !== false ||
        !Array.isArray(reviewView.reviewThreads.nodes) || files.length !== pr.changedFiles ||
        commits.length !== raw.commits || compare.status !== 'ahead') return { complete: false };
    const decisive = reviews.filter(review => ['APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'].includes(review.state));
    if (decisive.some(review => !id(review.id) || !id(review.user?.id) || !sha(review.commit_id) ||
        !Number.isFinite(Date.parse(review.submitted_at))) ||
        new Set(decisive.map(review => review.id)).size !== decisive.length) return { complete: false };
    decisive.sort((a, b) => Date.parse(a.submitted_at) - Date.parse(b.submitted_at) || a.id - b.id);
    const latest = new Map(decisive.map(review => [review.user.id, review]));
    const review = latest.get(scope.reviewerId);
    const approved = reviewView.reviewDecision === 'APPROVED' &&
      ![...latest.values()].some(entry => entry.state === 'CHANGES_REQUESTED') &&
      review?.state === 'APPROVED' && await verifyOriginalApproval(graphql, review, headSha);
    return {
      complete: true, repositoryId, headRepositoryId: pr.headRepositoryId, actorId: scope.executorId,
      rulesMatch: rulesMatch(rules, attesterAppId) &&
        ['deletion', 'non_fast_forward'].every(type => slotRules.some(rule => rule.type === type)) &&
        ['deletion', 'non_fast_forward', 'update'].every(type => controlRules.some(rule => rule.type === type)),
      pr: number, headSha, baseSha, baseRef, state: pr.state.toUpperCase(),
      draft: pr.draft, mergeBaseSha: compare.merge_base_commit?.sha, mergeable: raw.mergeable === true,
      threadsResolved: reviewView.reviewThreads.nodes.every(thread => thread?.isResolved === true),
      prAuthorId: pr.authorId, lastPusherId: pusher,
      files: files.map(file => ({ path: file.filename, change: file.status, baseMode: baseModes.get(file.filename), mode: headModes.get(file.filename) })),
      commits: commits.map(commit => ({
        oid: commit.sha, parent: commit.parents[0]?.sha, singleParent: commit.parents.length === 1,
        attributionVerified: id(commit.author?.id) && id(commit.committer?.id) &&
          commit.commit?.verification?.verified === true && commit.commit.verification.reason === 'valid',
        contributors: [...new Set([commit.author?.id,
          commit.committer?.id === WEB_FLOW_ID && commit.author?.id === scope.implementerId &&
            pusher === scope.implementerId ? commit.author.id : commit.committer?.id,
          ...Array.from(commit.commit.message.matchAll(/^co-authored-by:.*$/gim), match => match[0])])],
      })),
      effectiveReview: approved && {
          id: review.id, state: review.state, actorId: review.user.id, commitSha: review.commit_id,
          verdictSha: typeof review.body === 'string' ? /\b[a-f0-9]{40}\b/.exec(review.body)?.[0] : undefined,
        },
      requiredCI: {
        id: ci.checkId, name: CI, appId: ci.appId, headSha: ci.headSha, baseSha,
        workflow: '.github/workflows/' + profile.ci, latest: ci.status === 'success', conclusion: ci.status,
      },
    };
  };
}
