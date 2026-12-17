"use strict";

const MARKER = "<!-- wobbegong:linux-secure-dm-storage-ci:v1 -->";
const TITLE = "Automated: Linux secure DM/storage compatibility failure";
const LEGACY_MARKER = "<!-- wobbegong:linux-native-storage-ci:v1 -->";
const LEGACY_TITLE = "Automated: Linux native encrypted-storage compatibility failure";
const REPORTER_HEALTH_MARKER = "<!-- wobbegong:linux-compatibility-reporter-health:v1 -->";
const REPORTER_HEALTH_TITLE = "Automated: Linux compatibility reporter failure";
const AUTOMATION_LABEL = "wobbegong-ci:linux-compatibility";
const AUTOMATION_LABEL_COLOR = "b60205";
const MAX_MATCHING_ISSUES = 100;
const MAX_ISSUE_BODY_CHARS = 2048;
const WRITE_EVENTS = new Set(["push", "schedule", "workflow_dispatch"]);

function isAuthorizedWriteContext(context) {
  return (
    WRITE_EVENTS.has(context?.eventName) &&
    context?.ref === "refs/heads/main"
  );
}

function boundedToken(value, fallback, maximum, pattern) {
  const candidate = String(value ?? "");
  if (!candidate || candidate.length > maximum || !pattern.test(candidate)) {
    return fallback;
  }
  return candidate;
}

function boundedRunId(context) {
  return boundedToken(context.runId, "unknown", 20, /^[0-9]+$/);
}

function boundedServerOrigin(context) {
  try {
    const parsed = new URL(String(context.serverUrl || "https://github.com"));
    if (
      parsed.protocol !== "https:" ||
      parsed.username ||
      parsed.password ||
      parsed.origin.length > 200
    ) {
      return "https://github.com";
    }
    return parsed.origin;
  } catch {
    return "https://github.com";
  }
}

function runUrl(context) {
  const owner = boundedToken(context.repo?.owner, "unknown", 100, /^[A-Za-z0-9_.-]+$/);
  const repository = boundedToken(context.repo?.repo, "unknown", 100, /^[A-Za-z0-9_.-]+$/);
  return `${boundedServerOrigin(context)}/${owner}/${repository}/actions/runs/${boundedRunId(context)}`;
}

function boundedBody(context, result = "failure") {
  const sha = boundedToken(context.sha, "unknown", 64, /^[A-Fa-f0-9]+$/).slice(0, 12);
  const boundedResult = ["failure", "cancelled", "skipped", "success"].includes(result)
    ? result
    : "unknown";
  const body = [
    MARKER,
    "",
    "The Linux secure DM and encrypted-storage compatibility workflow did not complete successfully.",
    "",
    `- Workflow run: [${boundedRunId(context)}](${runUrl(context)})`,
    `- Commit: \`${sha}\``,
    `- Bounded result: \`${boundedResult}\``,
    "- Evidence matrix: Ubuntu 22.04, Ubuntu 24.04, Debian 12, Fedora 44",
    "- Boundaries: canonical identity/recovery wire + independent structural decoders + atomic Olm/HPKE/repository evidence + registered schema-19–22 selected-history recovery/restart + cooperative owned deletion + native structured repository restart + SQLCipher 4 + encrypted Secret Service session",
    "",
    "The issue intentionally omits logs, paths, secure-store attributes, SQL,",
    "keys, credentials, message data, and backend exception strings. Inspect the",
    "access-controlled Actions run. When present, classify the failure by its bounded",
    "`WB-END-*` or `WB-LNX-*` code; compiler, test-harness, and infrastructure",
    "failures may have no Wobbegong code. Do not change a production gate in response.",
  ].join("\n");
  if (body.length > MAX_ISSUE_BODY_CHARS) {
    throw new Error("linux_reporter.issue_body_bound");
  }
  return body;
}

function hasAutomationLabel(issue) {
  return Array.isArray(issue.labels) && issue.labels.some((label) =>
    (typeof label === "string" ? label : label?.name) === AUTOMATION_LABEL,
  );
}

async function ensureAutomationLabel(github, context) {
  const request = {
    owner: context.repo.owner,
    repo: context.repo.repo,
    name: AUTOMATION_LABEL,
  };
  try {
    await github.rest.issues.getLabel(request);
  } catch (error) {
    if (error?.status !== 404) {
      throw error;
    }
    try {
      await github.rest.issues.createLabel({
        ...request,
        color: AUTOMATION_LABEL_COLOR,
        description: "Owned by the redacted Linux compatibility CI reporter",
      });
    } catch (createError) {
      if (createError?.status !== 422) {
        throw createError;
      }
      // A concurrent run may have created the label after our 404. Only
      // accept 422 when a fresh lookup proves that the required label exists.
      await github.rest.issues.getLabel(request);
    }
  }
}

async function boundedOpenIssues(github, context) {
  const response = await github.rest.issues.listForRepo({
    owner: context.repo.owner,
    repo: context.repo.repo,
    state: "open",
    labels: AUTOMATION_LABEL,
    sort: "updated",
    direction: "desc",
    per_page: MAX_MATCHING_ISSUES,
    page: 1,
  });
  if (!Array.isArray(response?.data)) {
    throw new Error("linux_reporter.invalid_issue_list");
  }
  return response.data.slice(0, MAX_MATCHING_ISSUES).filter(
    (issue) =>
      issue.state === "open" &&
      Number.isSafeInteger(issue.number) &&
      issue.number > 0 &&
      !issue.pull_request &&
      hasAutomationLabel(issue),
  );
}

async function matchingIssues(github, context) {
  const issues = await boundedOpenIssues(github, context);
  return issues.filter(
    (issue) =>
      typeof issue.body === "string" &&
      ((issue.title === TITLE && issue.body.includes(MARKER)) ||
        (issue.title === LEGACY_TITLE && issue.body.includes(LEGACY_MARKER))),
  );
}

async function resolveReporterHealthIssues(github, context) {
  const issues = await boundedOpenIssues(github, context);
  const runId = boundedRunId(context);
  for (const issue of issues) {
    if (
      issue.title === REPORTER_HEALTH_TITLE &&
      typeof issue.body === "string" &&
      issue.body.includes(REPORTER_HEALTH_MARKER)
    ) {
      await github.rest.issues.createComment({
        owner: context.repo.owner,
        repo: context.repo.repo,
        issue_number: issue.number,
        body: `Reporter recovered in workflow run ${runId}; closing automatically.`,
      });
      await github.rest.issues.update({
        owner: context.repo.owner,
        repo: context.repo.repo,
        issue_number: issue.number,
        state: "closed",
      });
    }
  }
}

function isCurrentIssue(issue) {
  return issue.title === TITLE && issue.body.includes(MARKER);
}

async function report({ github, context, result }) {
  if (!["failure", "cancelled", "skipped", "success"].includes(result)) {
    return { action: "ignored", issue: null };
  }
  if (!isAuthorizedWriteContext(context)) {
    return { action: "ignored", issue: null };
  }
  await ensureAutomationLabel(github, context);

  const matches = await matchingIssues(github, context);
  const open = matches.filter((issue) => issue.state === "open");
  const primary =
    open.find(isCurrentIssue) ||
    open[0] ||
    matches.find(isCurrentIssue) ||
    matches[0] ||
    null;

  if (result === "success") {
    for (const issue of open) {
      await github.rest.issues.createComment({
        owner: context.repo.owner,
        repo: context.repo.repo,
        issue_number: issue.number,
        body: `Recovered in [workflow run ${boundedRunId(context)}](${runUrl(context)}). Closing automatically; production gates remain unchanged.`,
      });
      await github.rest.issues.update({
        owner: context.repo.owner,
        repo: context.repo.repo,
        issue_number: issue.number,
        state: "closed",
      });
    }
    await resolveReporterHealthIssues(github, context);
    return { action: open.length ? "closed" : "unchanged", issue: primary?.number || null };
  }

  let issueNumber;
  if (primary) {
    issueNumber = primary.number;
    await github.rest.issues.update({
      owner: context.repo.owner,
      repo: context.repo.repo,
      issue_number: issueNumber,
      title: TITLE,
      body: boundedBody(context, result),
      state: "open",
    });
  } else {
    const created = await github.rest.issues.create({
      owner: context.repo.owner,
      repo: context.repo.repo,
      title: TITLE,
      body: boundedBody(context, result),
      labels: [AUTOMATION_LABEL],
    });
    issueNumber = created.data.number;
    if (!Number.isSafeInteger(issueNumber) || issueNumber <= 0) {
      throw new Error("linux_reporter.invalid_created_issue");
    }
  }

  const afterUpsert = await matchingIssues(github, context);
  const active = afterUpsert
    .filter((issue) => issue.state === "open")
    .sort((left, right) => {
      const formatOrder = Number(isCurrentIssue(right)) - Number(isCurrentIssue(left));
      return formatOrder || left.number - right.number;
    });
  const canonicalNumber = active[0]?.number || issueNumber;
  for (const duplicate of active.slice(1)) {
    await github.rest.issues.createComment({
      owner: context.repo.owner,
      repo: context.repo.repo,
      issue_number: duplicate.number,
      body: `Superseded by #${canonicalNumber}; closing this duplicate automation issue.`,
    });
    await github.rest.issues.update({
      owner: context.repo.owner,
      repo: context.repo.repo,
      issue_number: duplicate.number,
      state: "closed",
    });
  }

  await resolveReporterHealthIssues(github, context);

  return { action: primary ? "updated" : "created", issue: canonicalNumber };
}

module.exports = {
  AUTOMATION_LABEL,
  LEGACY_MARKER,
  LEGACY_TITLE,
  MARKER,
  MAX_ISSUE_BODY_CHARS,
  MAX_MATCHING_ISSUES,
  REPORTER_HEALTH_MARKER,
  REPORTER_HEALTH_TITLE,
  TITLE,
  boundedBody,
  isAuthorizedWriteContext,
  report,
};
