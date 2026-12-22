// A19 offline policy simulation. Inputs are synthetic, normalized evidence.
const answerbaseRepositoryId = 1465918147;
const sha = (value) => typeof value === "string" && /^[0-9a-f]{40}$/.test(value);
const id = (value) => Number.isSafeInteger(value) && value > 0;
const sorted = (values) => [...values].sort();
const safeDocumentation = (path) =>
  typeof path === "string" &&
  /^docs\/(?:[a-z0-9][a-z0-9_-]*\/)*[a-z0-9][a-z0-9_-]*\.md$/.test(path) &&
  !/^docs\/(?:automation|deployment|infrastructure|operations|security)\//.test(path);

function assess(scope, intent, evidence, repositoryId, baseRef, ciWorkflow) {
  if (!evidence || evidence.complete !== true || !Array.isArray(evidence.files) ||
      !Array.isArray(evidence.commits) ||
      evidence.files.includes(undefined) || evidence.commits.includes(undefined)) {
    return "unknown-evidence";
  }

  if (!scope || scope.active !== true || !id(scope.id) || !id(scope.version) ||
      scope.class !== "routine-documentation" || !id(scope.executorId) ||
      !id(scope.implementerId) || !id(scope.reviewerId) ||
      new Set([scope.executorId, scope.implementerId, scope.reviewerId]).size !== 3 ||
      !Array.isArray(scope.paths) ||
      !Number.isSafeInteger(scope.startsAt) || !Number.isSafeInteger(scope.expiresAt) ||
      !Number.isSafeInteger(evidence.observedAt) ||
      evidence.observedAt < scope.startsAt || evidence.observedAt >= scope.expiresAt ||
      scope.repositoryId !== repositoryId || evidence.actorId !== scope.executorId) {
    return "scope";
  }
  if (evidence.stopClear !== true || evidence.budgetAllows !== true ||
      evidence.rulesMatch !== true) return "control";
  if (evidence.repositoryId !== repositoryId || evidence.headRepositoryId !== repositoryId ||
      evidence.pr !== intent.pr || evidence.baseRef !== baseRef ||
      evidence.state !== "OPEN" || evidence.draft !== false) return "target";
  if (evidence.headSha !== intent.headSha) return "head";
  if (evidence.baseSha !== intent.baseSha || evidence.mergeBaseSha !== intent.baseSha ||
      evidence.mergeable !== true) return "base";
  if (evidence.threadsResolved !== true) return "threads";

  if (evidence.files.length === 0 || !evidence.files.every((file) =>
    file?.change === "modified" && file.baseMode === "100644" &&
    file.mode === "100644" && safeDocumentation(file.path) &&
    scope.paths.includes(file.path)) ||
    new Set(evidence.files.map((file) => file.path)).size !== evidence.files.length) {
    return "reserved-or-unscoped";
  }

  // The trusted collector must reconcile signers, pushers and co-authorship.
  // The fixture only permits one attributed implementer and linear commits.
  if (evidence.prAuthorId !== scope.implementerId ||
      evidence.lastPusherId !== scope.implementerId || evidence.commits.length === 0 ||
      !evidence.commits.every((commit, index) =>
        commit?.attributionVerified === true && sha(commit.oid) &&
        commit.parent === (index === 0 ? intent.baseSha : evidence.commits[index - 1].oid) &&
        commit.singleParent === true && Array.isArray(commit.contributors) &&
        commit.contributors.length === 1 && commit.contributors[0] === scope.implementerId) ||
      new Set(evidence.commits.map((commit) => commit.oid)).size !== evidence.commits.length ||
      evidence.commits.at(-1).oid !== intent.headSha) return "authorship";

  const review = evidence.effectiveReview;
  if (!review || !id(review.id) || review.state !== "APPROVED" ||
      review.actorId !== scope.reviewerId || review.commitSha !== intent.headSha ||
      review.verdictSha !== intent.headSha) return "review";

  const ci = evidence.requiredCI;
  if (!ci || !id(ci.id) || ci.name !== "Typecheck, Tests and Build" ||
      ci.appId !== 15368 || ci.workflow !== ciWorkflow ||
      ci.headSha !== intent.headSha || ci.baseSha !== intent.baseSha ||
      ci.latest !== true || ci.conclusion !== "success") return "ci";

  return null;
}

function evidenceForAudit(evidence) {
  return {
    actorId: evidence.actorId,
    ciId: evidence.requiredCI.id,
    reviewerId: evidence.effectiveReview.actorId,
    reviewId: evidence.effectiveReview.id,
    paths: Object.freeze(sorted(evidence.files.map((file) => file.path))),
    commits: Object.freeze(evidence.commits.map((commit) => commit.oid)),
  };
}

export function createMergeSimulation({ repositoryId = answerbaseRepositoryId,
  baseRef = "main", ciWorkflow = ".github/workflows/ci.yml" } = {}) {
  const simulated = new Set();

  return (scope, intent, first, final) => {
    const target = {
      repositoryId,
      scopeId: id(scope?.id) ? scope.id : null,
      scopeVersion: id(scope?.version) ? scope.version : null,
      pr: id(intent?.pr) ? intent.pr : null,
      baseSha: sha(intent?.baseSha) ? intent.baseSha : null,
      headSha: sha(intent?.headSha) ? intent.headSha : null,
    };
    const result = (reason, audit = {}) => Object.freeze({
      ...target,
      actorId: id(scope?.executorId) ? scope.executorId : null,
      reviewerId: id(scope?.reviewerId) ? scope.reviewerId : null,
      ...audit,
      decision: reason ? "denied" : "would-squash",
      reason,
      outcome: "simulation-only",
    });

    if (!target.pr || !target.baseSha || !target.headSha || target.baseSha === target.headSha) {
      return result("intent");
    }
    const firstDenial = assess(scope, intent, first, repositoryId, baseRef, ciWorkflow);
    if (firstDenial) return result(firstDenial);

    // Revalidate the entire policy, then compare the evidence used to decide.
    const finalDenial = assess(scope, intent, final, repositoryId, baseRef, ciWorkflow);
    if (finalDenial) return result(finalDenial);
    if (final.observedAt <= first.observedAt) return result("race");
    const audit = evidenceForAudit(final);
    if (JSON.stringify(evidenceForAudit(first)) !== JSON.stringify(audit)) {
      return result("race", audit);
    }

    // Synchronous and local to this instance. This models deduplication,
    // without claiming cross-process exclusion or persisting an execution grant.
    const key = `${target.pr}/${target.headSha}`;
    if (simulated.has(key)) return result("duplicate", audit);
    simulated.add(key);
    return result(null, audit);
  };
}
