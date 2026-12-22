const profiles = new Map([
  [1501246584, { repo: 'codexgtaanswerbase/r1-branch-rules-sandbox', ref: 'refs/heads/r1-target',
    workflow: 'a19-r2-sandbox.yml', ci: 'r1-fixture.yml', claimBranch: 'a19-claim', controlBranch: 'a19-control' }],
  [1465918147, { repo: 'developmentgtaanswerbase/gta-answerbase', ref: 'refs/heads/main',
    workflow: 'a19-r2-live.yml', ci: 'ci.yml', claimBranch: 'automation/a19-state',
    controlBranch: 'automation/aut-002-control', live: true }],
]);

export const a19RunnerProfile = repositoryId => profiles.get(repositoryId);

export function trustedR2Runner(env, mode, target) {
  const profile = a19RunnerProfile(target?.repositoryId);
  if (!profile || !['attest', 'execute', 'revoke'].includes(mode) ||
      env.GITHUB_ACTIONS !== 'true' || env.GITHUB_RUN_ATTEMPT !== '1' ||
      Number(env.GITHUB_REPOSITORY_ID) !== target.repositoryId || env.GITHUB_REPOSITORY !== profile.repo ||
      env.GITHUB_REF !== profile.ref || env.A19_TRUSTED_REF !== profile.ref ||
      env.GITHUB_WORKFLOW_REF !== profile.repo + '/.github/workflows/' + profile.workflow + '@' + profile.ref ||
      (mode !== 'revoke' && (!/^[a-f0-9]{40}$/.test(target.baseSha ?? '') ||
        env.GITHUB_SHA !== target.baseSha || env.GITHUB_WORKFLOW_SHA !== target.baseSha)) ||
      'refs/heads/' + target.baseRef !== profile.ref) return false;
  if (env.GITHUB_EVENT_NAME !== 'workflow_dispatch') return false;
  const actor = env.A19_DISPATCHER;
  if (!actor || env.GITHUB_ACTOR !== actor || env.GITHUB_TRIGGERING_ACTOR !== actor) return false;
  return !profile.live || env.A19_LIVE_ENABLED === 'true' || mode === 'revoke';
}
