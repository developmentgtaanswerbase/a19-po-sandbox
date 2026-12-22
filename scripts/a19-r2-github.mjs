const API = 'https://api.github.com';
export const A19_CHECK = 'A19 R2 attestation';
const sha = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);
const id = value => Number.isSafeInteger(value) && value > 0;
const name = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,98}$/;
const bindingPattern = /^[a-f0-9]{64}$/;

export function createR2GitHub({ owner, repo, repositoryId, role, executorActorId, getToken, fetch = globalThis.fetch }) {
  if (!name.test(owner ?? '') || !name.test(repo ?? '') || !id(repositoryId) ||
      !['attester', 'executor'].includes(role) || (role === 'executor' && !id(executorActorId)) ||
      typeof getToken !== 'function') throw new Error('Invalid A19 transport');
  const base = `${API}/repos/${owner}/${repo}`;
  let repositoryVerified = false;
  async function send(url, method = 'GET', body) {
    try {
      const token = await getToken();
      if (typeof token !== 'string' || !/^ghs_[A-Za-z0-9._-]+$/.test(token)) throw new Error();
      const response = await fetch(url, {
        method, redirect: 'error', signal: AbortSignal.timeout(10_000),
        headers: {
          Accept: 'application/vnd.github+json', Authorization: 'Bearer ' + token,
          'X-GitHub-Api-Version': '2022-11-28', ...(body && { 'Content-Type': 'application/json' }),
        },
        body: body && JSON.stringify(body),
      });
      if (!response.ok) return { status: response.status };
      return { status: response.status, data: await response.json() };
    } catch { throw new Error('A19 GitHub request outcome unavailable'); }
  }
  async function request(target, path, status = 200, method, body) {
    // The final check read verifies this fixed repository before the control
    // read. Avoid another network round trip between that read and the PUT.
    const repositoryMatches = method === 'PUT' ? repositoryVerified : (await send(base)).data?.id === repositoryId;
    if (target.repositoryId !== repositoryId || !sha(target.headSha) || !id(target.pr) ||
        !id(target.attesterAppId) || !repositoryMatches) {
      throw new Error('A19 repository mismatch');
    }
    repositoryVerified = true;
    const result = await send(base + path, method, body);
    if (result.status !== status) {
      const error = new Error('A19 unexpected GitHub response');
      error.status = result.status;
      throw error;
    }
    return result.data;
  }
  const reader = {
    async get(path) {
      if (typeof path !== 'string' || (path !== '' && !/^\/[A-Za-z0-9._~?&=/%+-]+$/.test(path)) ||
          path.split(/[/?]/).some(part => part === '..')) throw new Error('Invalid A19 read path');
      const { status, data } = await send(base + path);
      if (status !== 200) throw new Error('A19 evidence unavailable');
      return data;
    },
    async graphql(query, variables) {
      if (!query.startsWith('query(')) throw new Error('Invalid A19 query');
      const { status, data } = await send(API + '/graphql', 'POST', { query, variables });
      if (status !== 200 || data?.errors || !data?.data) throw new Error('A19 evidence unavailable');
      return data.data;
    },
  };
  const normalize = (check, target) => {
    if (!id(check?.id) || check.app?.id !== target.attesterAppId ||
        check.name !== A19_CHECK || check.head_sha !== target.headSha) throw new Error('A19 check identity mismatch');
    const match = /^a19:([a-f0-9]{64}):(\d{13})$/.exec(check.external_id ?? '');
    return {
      id: check.id, appId: check.app.id, headSha: check.head_sha,
      conclusion: check.status === 'completed' ? check.conclusion : null,
      binding: match?.[1], expiresAt: match && Number(match[2]),
    };
  };
  async function find(target) {
    const query = new URLSearchParams({ check_name: A19_CHECK, app_id: String(target.attesterAppId), filter: 'all', per_page: '100' });
    const response = await request(target, `/commits/${target.headSha}/check-runs?${query}`);
    if (!Array.isArray(response?.check_runs) || response.total_count !== response.check_runs.length ||
        response.check_runs.length >= 100) throw new Error('Incomplete A19 check history');
    return response.check_runs.map(check => normalize(check, target));
  }
  const checks = {
    async read(target) {
      const runs = await find(target);
      if (runs.length !== 1) return null;
      return runs[0];
    },
  };
  if (role === 'attester') {
    const update = (target, run, body) => run
      ? request(target, '/check-runs/' + run.id, 200, 'PATCH', body)
      : request(target, '/check-runs', 201, 'POST', { name: A19_CHECK, head_sha: target.headSha, ...body });
    const fail = async target => {
      const runs = await find(target);
      const body = { status: 'completed', conclusion: 'failure', external_id: 'a19:revoked' };
      for (const run of runs.length ? runs : [null]) {
        const result = normalize(await update(target, run, body), target);
        if (result.conclusion !== 'failure') throw new Error('A19 revocation unconfirmed');
      }
    };
    return {
      reader,
      checks: {
        ...checks, fail,
        async pass(target, { binding, expiresAt }) {
          if (!bindingPattern.test(binding) || !/^\d{13}$/.test(String(expiresAt))) throw new Error('Invalid A19 binding');
          const runs = await find(target);
          if (runs.length > 1) throw new Error('Conflicting A19 check runs');
          return normalize(await update(target, runs[0], {
            status: 'completed', conclusion: 'success', external_id: `a19:${binding}:${expiresAt}`,
          }), target);
        },
      },
    };
  }
  return {
    reader,
    checks,
    async squash(target) {
      const data = await request(target, `/pulls/${target.pr}/merge`, 200, 'PUT', {
        merge_method: 'squash', sha: target.headSha, commit_title: `docs: authorized A19 update (#${target.pr})`,
        commit_message: 'Merged under the A19 routine documentation scope.',
      });
      if (data?.merged !== true || !sha(data.sha)) throw new Error('A19 merge outcome unconfirmed');
      const [pr, result, reviewed] = await Promise.all([
        request(target, `/pulls/${target.pr}`),
        request(target, '/git/commits/' + data.sha),
        request(target, '/git/commits/' + target.headSha),
      ]);
      if (pr?.number !== target.pr || pr.merged !== true || pr.merge_commit_sha !== data.sha ||
          pr.merged_by?.id !== executorActorId || pr.head?.sha !== target.headSha ||
          pr.base?.repo?.id !== repositoryId || pr.base?.ref !== target.baseRef ||
          result?.sha !== data.sha || result.parents?.length !== 1 || result.parents[0]?.sha !== target.baseSha ||
          reviewed?.sha !== target.headSha || !sha(result.tree?.sha) || reviewed.tree?.sha !== result.tree.sha) {
        throw new Error('A19 merge readback did not match authorization');
      }
      return { status: 'merged', sha: data.sha };
    },
  };
}
