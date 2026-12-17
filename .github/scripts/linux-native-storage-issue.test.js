"use strict";

const assert = require("node:assert/strict");
const {
  AUTOMATION_LABEL,
  LEGACY_MARKER,
  LEGACY_TITLE,
  MARKER,
  MAX_ISSUE_BODY_CHARS,
  MAX_MATCHING_ISSUES,
  REPORTER_HEALTH_MARKER,
  REPORTER_HEALTH_TITLE,
  boundedBody,
  isAuthorizedWriteContext,
  report,
} = require("./linux-native-storage-issue.js");

const context = {
  repo: { owner: "example", repo: "wobbegong" },
  runId: 42,
  serverUrl: "https://github.example",
  sha: "0123456789abcdef",
  eventName: "push",
  ref: "refs/heads/main",
};

function mock(
  existing,
  { invalidIssueList = false, labelCreateRace = false, missingLabel = false } = {},
) {
  const calls = [];
  const labelCalls = [];
  const listCalls = [];
  let next = 100;
  let page = 0;
  let labelLookup = 0;
  const github = {
    rest: {
      issues: {
        listForRepo: async (input) => {
          listCalls.push(input);
          if (invalidIssueList) {
            return { data: null };
          }
          if (Array.isArray(existing[0])) {
            const selected = existing[Math.min(page, existing.length - 1)];
            page += 1;
            return { data: selected };
          }
          return { data: existing };
        },
        getLabel: async (input) => {
          labelCalls.push(["get-label", input]);
          labelLookup += 1;
          if (missingLabel && (!labelCreateRace || labelLookup === 1)) {
            const error = new Error("not found");
            error.status = 404;
            throw error;
          }
          return { data: { name: AUTOMATION_LABEL } };
        },
        createLabel: async (input) => {
          labelCalls.push(["create-label", input]);
          if (labelCreateRace) {
            const error = new Error("already exists");
            error.status = 422;
            throw error;
          }
          return { data: input };
        },
        create: async (input) => {
          calls.push(["create", input]);
          return { data: { number: next++ } };
        },
        update: async (input) => {
          calls.push(["update", input]);
          return { data: input };
        },
        createComment: async (input) => {
          calls.push(["comment", input]);
          return { data: input };
        },
      },
    },
  };
  return { github, calls, labelCalls, listCalls };
}

async function main() {
  assert.equal(isAuthorizedWriteContext(context), true);
  assert.equal(isAuthorizedWriteContext({ ...context, eventName: "schedule" }), true);
  assert.equal(isAuthorizedWriteContext({ ...context, eventName: "workflow_dispatch" }), true);
  assert.equal(isAuthorizedWriteContext({ ...context, eventName: "pull_request" }), false);
  assert.equal(isAuthorizedWriteContext({ ...context, ref: "refs/heads/topic" }), false);
  assert.equal(isAuthorizedWriteContext({}), false);

  const body = boundedBody(context);
  assert(body.includes(MARKER));
  assert(body.includes("Ubuntu 22.04"));
  assert(body.includes("canonical identity/recovery wire + independent structural decoders"));
  assert(body.includes("atomic Olm/HPKE/repository evidence"));
  assert(body.includes("registered schema-19–22 selected-history recovery/restart"));
  assert(body.includes("cooperative owned deletion"));
  assert(body.includes("native structured repository restart"));
  assert(body.includes("WB-END-*"));
  assert(body.includes("Bounded result: `failure`"));
  assert(body.length <= MAX_ISSUE_BODY_CHARS);
  for (const forbidden of ["/home/", "PRAGMA key", "token=", "sealed-test-canary"]) {
    assert(!body.includes(forbidden));
  }

  const hostileBody = boundedBody(
    {
      repo: { owner: "bad]\nowner", repo: "r".repeat(5000) },
      runId: "42)\n- injected: true",
      serverUrl: "javascript:alert(1)",
      sha: "`\nsecret=fixture",
    },
    "failure\n- injected",
  );
  assert(hostileBody.length <= MAX_ISSUE_BODY_CHARS);
  assert(hostileBody.includes("[unknown](https://github.com/unknown/unknown/actions/runs/unknown)"));
  assert(hostileBody.includes("Commit: `unknown`"));
  assert(hostileBody.includes("Bounded result: `unknown`"));
  assert(!hostileBody.includes("injected: true"));
  assert(!hostileBody.includes("javascript:"));

  const fresh = mock([]);
  assert.deepEqual(await report({ github: fresh.github, context, result: "failure" }), {
    action: "created",
    issue: 100,
  });
  assert.equal(fresh.calls[0][0], "create");
  assert.deepEqual(fresh.calls[0][1].labels, [AUTOMATION_LABEL]);
  assert.equal(fresh.listCalls[0].state, "open");
  assert.equal(fresh.listCalls[0].labels, AUTOMATION_LABEL);
  assert.equal(fresh.listCalls[0].per_page, MAX_MATCHING_ISSUES);
  assert.equal(fresh.listCalls[0].page, 1);

  const missingLabel = mock([], { missingLabel: true });
  await report({ github: missingLabel.github, context, result: "failure" });
  assert.deepEqual(missingLabel.labelCalls.map((call) => call[0]), [
    "get-label",
    "create-label",
  ]);

  const labelRace = mock([], { missingLabel: true, labelCreateRace: true });
  await report({ github: labelRace.github, context, result: "failure" });
  assert.deepEqual(labelRace.labelCalls.map((call) => call[0]), [
    "get-label",
    "create-label",
    "get-label",
  ]);

  const openIssue = {
    number: 7,
    state: "open",
    title: "Automated: Linux secure DM/storage compatibility failure",
    body: MARKER,
    labels: [{ name: AUTOMATION_LABEL }],
  };
  const update = mock([openIssue]);
  assert.deepEqual(await report({ github: update.github, context, result: "failure" }), {
    action: "updated",
    issue: 7,
  });
  assert.equal(update.calls[0][0], "update");
  assert.equal(update.calls[0][1].state, "open");

  const legacyIssue = {
    number: 6,
    state: "open",
    title: LEGACY_TITLE,
    body: LEGACY_MARKER,
    labels: [{ name: AUTOMATION_LABEL }],
  };
  const migration = mock([legacyIssue]);
  assert.deepEqual(await report({ github: migration.github, context, result: "failure" }), {
    action: "updated",
    issue: 6,
  });
  assert.equal(migration.calls[0][1].title, "Automated: Linux secure DM/storage compatibility failure");
  assert(migration.calls[0][1].body.includes(MARKER));

  const mixedFormats = mock([openIssue, legacyIssue]);
  assert.deepEqual(await report({ github: mixedFormats.github, context, result: "failure" }), {
    action: "updated",
    issue: 7,
  });
  assert(
    mixedFormats.calls.some(
      (call) =>
        call[0] === "update" &&
        call[1].issue_number === 6 &&
        call[1].state === "closed",
    ),
  );
  assert(
    !mixedFormats.calls.some(
      (call) =>
        call[0] === "update" &&
        call[1].issue_number === 7 &&
        call[1].state === "closed",
    ),
  );

  const recovery = mock([openIssue]);
  assert.deepEqual(await report({ github: recovery.github, context, result: "success" }), {
    action: "closed",
    issue: 7,
  });
  assert.deepEqual(recovery.calls.map((call) => call[0]), ["comment", "update"]);
  assert.equal(recovery.calls[1][1].state, "closed");

  const closedAndOpen = mock([{ ...openIssue, number: 5, state: "closed" }, openIssue]);
  assert.deepEqual(await report({ github: closedAndOpen.github, context, result: "success" }), {
    action: "closed",
    issue: 7,
  });
  assert(!closedAndOpen.calls.some((call) => call[1].issue_number === 5));

  const reporterHealthIssue = {
    number: 9,
    state: "open",
    title: REPORTER_HEALTH_TITLE,
    body: REPORTER_HEALTH_MARKER,
    labels: [{ name: AUTOMATION_LABEL }],
  };
  const reporterRecovery = mock([reporterHealthIssue]);
  await report({ github: reporterRecovery.github, context, result: "success" });
  assert(
    reporterRecovery.calls.some(
      (call) =>
        call[0] === "update" &&
        call[1].issue_number === 9 &&
        call[1].state === "closed",
    ),
  );

  const duplicate = mock([openIssue, { ...openIssue, number: 8 }]);
  await report({ github: duplicate.github, context, result: "failure" });
  assert(duplicate.calls.some((call) => call[0] === "update" && call[1].issue_number === 8 && call[1].state === "closed"));

  const raced = mock([
    [],
    [
      { ...openIssue, number: 100 },
      { ...openIssue, number: 101 },
    ],
  ]);
  const raceResult = await report({ github: raced.github, context, result: "failure" });
  assert.deepEqual(raceResult, { action: "created", issue: 100 });
  assert(raced.calls.some((call) => call[0] === "update" && call[1].issue_number === 101 && call[1].state === "closed"));

  const forged = mock([{ ...openIssue, labels: [] }]);
  assert.deepEqual(await report({ github: forged.github, context, result: "failure" }), {
    action: "created",
    issue: 100,
  });

  const cancelled = mock([]);
  assert.deepEqual(await report({ github: cancelled.github, context, result: "cancelled" }), {
    action: "created",
    issue: 100,
  });
  assert(cancelled.calls[0][1].body.includes("Bounded result: `cancelled`"));

  const skipped = mock([]);
  assert.deepEqual(await report({ github: skipped.github, context, result: "skipped" }), {
    action: "created",
    issue: 100,
  });
  assert(skipped.calls[0][1].body.includes("Bounded result: `skipped`"));

  const invalidList = mock([], { invalidIssueList: true });
  await assert.rejects(
    report({ github: invalidList.github, context, result: "failure" }),
    /linux_reporter\.invalid_issue_list/,
  );

  const ignored = mock([]);
  assert.deepEqual(await report({ github: ignored.github, context, result: "queued" }), {
    action: "ignored",
    issue: null,
  });
  assert.equal(ignored.calls.length, 0);
  assert.equal(ignored.labelCalls.length, 0);

  for (const unauthorizedContext of [
    { ...context, eventName: "pull_request" },
    { ...context, eventName: "pull_request_target" },
    { ...context, ref: "refs/heads/topic" },
    {},
  ]) {
    const unauthorized = mock([]);
    assert.deepEqual(
      await report({
        github: unauthorized.github,
        context: unauthorizedContext,
        result: "failure",
      }),
      { action: "ignored", issue: null },
    );
    assert.equal(unauthorized.calls.length, 0);
    assert.equal(unauthorized.labelCalls.length, 0);
    assert.equal(unauthorized.listCalls.length, 0);
  }
}

main().catch((error) => {
  process.stderr.write(`${error.stack}\n`);
  process.exitCode = 1;
});
