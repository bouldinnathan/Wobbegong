async function run(data) {
  window.inboxTestResult = null;
  const field = id => document.getElementById(id);
  const visible = id => !!field(id)?.getClientRects().length;
  const click = selector => document.querySelector(selector).click();
  const set = (id, value) => {
    const node = field(id);
    node.value = value;
    node.dispatchEvent(new Event("input", { bubbles: true }));
    if (node.tagName === "SELECT") node.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const pass = id => set(id, "disposable linked phone fixture");
  const contains = (id, text) => field(id).textContent.includes(text);
  let stage = "start";
  async function wait(label, ready, timeout = 18000) {
    stage = label;
    const deadline = performance.now() + timeout;
    while (!ready()) {
      if (performance.now() >= deadline) throw new Error();
      await new Promise(resolve => setTimeout(resolve, 100));
    }
  }
  function submit(action, { sync = false, day = false, background = false, remember = false, input = "", selected = false,
      router = data.router, contact = data.peer, display } = {}) {
    // The camera test must use the scanned value without writing a
    // replacement from the operator's copy of the router invitation.
    const scannedReply = action === "reply_inbox" && data.scanned && data.afterReply;
    if (scannedReply) {
      stage = "scanned_reply";
      if (field("device-text-action").value !== action || field("device-text-contact").value !== data.peer ||
          field("device-text-router").value !== router || !contains("device-text-status", "Router scanned") ||
          field("device-text-input").value || field("device-text-consent").checked ||
          field("device-text-remember").checked || field("device-text-pass").value) throw new Error();
    } else set("device-text-action", action);
    if (selected || scannedReply) {
      stage = "selected_contact";
      if (field("device-text-contact").value !== data.peer || field("device-text-choices").children.length) {
        throw new Error();
      }
    } else {
      set("device-text-contact", contact);
    }
    if (!scannedReply && visible("device-text-router")) set("device-text-router", router);
    if (display) {
      stage = "single_display";
      const id = "device-text-single-display";
      if (!visible(id) || field(id).value !== "latest" || field("device-text-choices").querySelector("input:checked")) {
        throw new Error();
      }
      pass("device-text-pass");
      click("#device-text-consent");
      set(id, display);
      if (field(id).value !== display || field("device-text-pass").value || field("device-text-consent").checked) {
        throw new Error();
      }
    }
    if (data.sharing && action === "request_inbox") {
      stage = "sharing_consent";
      set("device-text-duration", data.sharing);
      if (!contains("device-text-consent-label", "copy new replies between")) throw new Error();
      if (data.sharing === "day_with_setup_and_replies" &&
          !contains("device-text-consent-label", "24 hours and 15 minutes with linked reply sharing from")) throw new Error();
    }
    if (day) {
      stage = "day_consent";
      const lifetime = data.duration === "day_with_setup" ? "24 hours and 15 minutes" : "24 hours";
      set("device-text-duration", data.duration);
      if (!contains("device-text-consent-label", lifetime + " from")) throw new Error();
    }
    if (sync) {
      stage = "sync_consent";
      if (!visible("device-text-sync") || field("device-text-sync").checked) throw new Error();
      click("#device-text-sync");
    }
    if (background) {
      stage = "background_consent";
      if (data.other) {
        const choices = [...field("device-text-choices").querySelectorAll("input")];
        if (choices.length !== 1 || choices[0].value !== data.other || choices[0].checked) throw new Error();
        choices[0].click();
      }
      if (!visible("device-text-background") || field("device-text-background").checked) throw new Error();
      click("#device-text-background");
      if (!field("device-text-background").checked || field("device-text-sync").checked) throw new Error();
      if (data.secondOnly) {
        stage = "background_subset";
        const boxes = [...field("device-text-background-choices").querySelectorAll("input")];
        if (boxes.length !== 2 || boxes[0].value !== data.peer || boxes[1].value !== data.other ||
            !boxes.every(box => box.checked) || !visible("device-text-background-group")) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        boxes[0].click();
        if (boxes[0].checked || !boxes[1].checked || field("device-text-pass").value ||
            field("device-text-consent").checked || !contains("device-text-background-summary", "1 inbox for background") ||
            field("device-text-choices").querySelector("input:checked")?.value !== data.other) throw new Error();
      }
    }
    if (remember) {
      stage = "remember_consent";
      if (!visible("device-text-remember") || field("device-text-remember").checked) throw new Error();
      click("#device-text-remember");
    }
    if (input) set("device-text-input", input);
    if (data.afterReply && action === "reply_inbox") {
      stage = "send_mail_consent";
      const id = "device-text-background-after-reply";
      if (!visible(id) || field(id).checked || field("device-text-contact").value !== data.peer) throw new Error();
      click("#" + id);
      if (!field(id).checked || field("device-text-consent").checked || field("device-text-later").checked ||
          field("device-text-wait-after-reply").checked || field("device-text-pass").value) throw new Error();
    }
    if (data.waitAfterReply && action === "reply_inbox") {
      stage = "send_wait_consent";
      if (!visible("device-text-wait-after-reply") || field("device-text-wait-after-reply").checked) throw new Error();
      click("#device-text-wait-after-reply");
      if (!contains("device-text-submit", "Send and wait") || field("device-text-consent").checked) throw new Error();
    }
    pass("device-text-pass");
    if (visible("device-text-consent")) click("#device-text-consent");
    click("#device-text-submit");
  }
  async function fillCopy() {
    if (!data.scanned) return set("history-sealed", data.copy);
    await wait("copy_scan", () => field("history-sealed").value === data.copy);
    if (field("history-target-pass").value || !contains("history-target-status", "Encrypted copy scanned") ||
        !visible("history-request-result")) throw new Error();
  }
  function expectOnce(...texts) {
    stage = "duplicate_or_missing";
    const rows = Array.from(field("device-text-messages").querySelectorAll("article p"));
    for (const text of texts) {
      if (rows.filter(row => row.textContent === text).length !== 1) throw new Error();
    }
  }
  async function expectSynced(label) {
    await wait(label, () => !field("device-text-submit").disabled);
    if (contains("device-text-status", "History is up to date")) return;
    // Only send a bounded diagnostic to the host, never the WebView contents.
    stage = contains("device-text-status", "No history update") ? "sync_waiting"
      : contains("device-text-status", "No history shared") ? "sync_unconfigured"
      : contains("device-text-status", "Saved part") ? "sync_incomplete" : "sync_error";
    throw new Error();
  }
  async function reopen(offline = false, page = "", fromAlert = false) {
    const startup = field("link-new").open && contains("gate-vault-discovery", "Saved device link found");
    if (fromAlert || startup) {
      await wait(fromAlert ? "alert_sign_in" : "saved_sign_in", () => field("link-new").open && visible("link-password") &&
        document.activeElement === field("link-password"));
      if (startup && visible("link-first-time")) throw new Error();
      if (field("link-confirm").value || field("link-device-id").textContent ||
          field("link-account-id").textContent || !visible("link-resume-activity")) throw new Error();
    }
    stage = "clear_on_background";
    if (visible("history-view") || visible("device-text") || field("link-password").value ||
        field("link-new").open !== (fromAlert || startup) || field("history-view").textContent || field("history-inbox").children.length ||
        field("device-text-saved").options.length || field("device-text-router-saved").textContent ||
        field("device-text-remember").checked || field("device-text-after-renewal").checked ||
        field("link-saved-chats").children.length || field("link-waiting-inboxes").children.length ||
        field("link-search").value || field("link-matches").children.length ||
        field("link-inbox-groups").children.length || field("link-history-groups").children.length ||
        field("link-expired-replies").children.length ||
        field("device-text-messages").textContent || field("device-text-choices").children.length ||
        field("device-text-pending").children.length || field("device-text-unconfirmed").children.length ||
        contains("device-text-title", "Reply pending")) throw new Error();
    if (!fromAlert && !startup) click("#link-new > summary");
    const button = page ? "link-resume-" + page : "link-resume";
    if (page === "read" || page === "replies") {
      const kinds = document.getElementById("link-read-kind");
      if (kinds && !kinds.open) click("#link-read-kind > summary");
    }
    if (page) await wait("read_available", () => visible(button));
    pass("link-password");
    click("#" + button);
    await wait("reopen", () => (page ? !visible("link-start") : contains("link-new-status", "Account link confirmed")) &&
      field("link-device-id").textContent === data.key && contains("link-account-id", data.account));
    if (page) {
      if (field("link-password").value || field("history-target-pass").value || field("device-text").open) throw new Error();
      return;
    }
    click("#device-text-title");
    await wait("inbox", () => field("device-text-action").value === (offline ? "request" : "request_inbox"));
  }
  function selectReminder(selector, action, label) {
    // A reminder must never reuse a different chat's draft or authorization.
    set("device-text-action", "reply_inbox");
    set("device-text-contact", data.other);
    set("device-text-router", data.router);
    set("device-text-input", "Unsent draft");
    pass("device-text-pass");
    click("#device-text-consent");
    if (!field("device-text-consent").checked || field("device-text-contact").value !== data.other) throw new Error();
    const buttons = [...document.querySelectorAll(selector)];
    const matches = label ? buttons.filter(button => button.textContent === label) : buttons;
    if (matches.length !== 1) throw new Error();
    matches[0].click();
    if (field("device-text-action").value !== action || field("device-text-contact").value !== data.peer ||
        field("device-text-router").value || field("device-text-pass").value || field("device-text-input").value ||
        field("device-text-consent").checked || field("device-text-sync").checked ||
        field("device-text-background").checked || document.querySelector("#device-text-choices input:checked")) {
      throw new Error();
    }
  }
  function chooseConversation(label, action, router = "", other = null) {
    stage = "find_conversation";
    if (!field("link-directory").open) click("#link-directory > summary");
    set("link-search", data.peer);
    const list = field("link-matches");
    const row = list.querySelector("article");
    if (!visible("link-matches") || list.children.length !== 1 || row.querySelector("code").textContent !== data.peer ||
        list.scrollWidth > list.clientWidth || row.textContent.includes("While away")) throw new Error();
    stage = "choose_conversation";
    const button = [...row.querySelectorAll("button")].find(item => item.textContent === label);
    if (!button || (action === "reply_inbox" && !row.textContent.includes("Access ends")) ||
        (action === "review_queue_inbox" && row.textContent.includes("Write a message"))) throw new Error();
    button.click();
    const checked = [...field("device-text-choices").querySelectorAll("input:checked")];
    if (field("device-text-action").value !== action || field("device-text-contact").value !== data.peer ||
        field("device-text-router").value !== router || field("device-text-input").value ||
        field("device-text-pass").value || field("device-text-consent").checked ||
        field("device-text-sync").checked || field("device-text-background").checked ||
        field("device-text-messages").textContent || field("history-view").textContent ||
        (other ? checked.length !== 1 || checked[0].value !== other : checked.length)) throw new Error();
  }
  function reviewGroup(id, action, contacts, expectedRouter = data.router) {
    stage = "review_group";
    set("device-text-action", "reply_inbox");
    set("device-text-contact", data.other);
    set("device-text-input", "Unsent draft");
    pass("device-text-pass");
    click("#device-text-consent");
    const buttons = [...field(id).querySelectorAll("button")].filter(button =>
      id === "link-unfinished-chats" ? button.textContent === "Review sync for 2 chats"
      : id === "device-text-pending" || (id === "link-waiting-inboxes" && data.across)
        ? button.textContent === "Review retry for 2 renewals"
      : id === "link-waiting-inboxes" && action === "receive_inbox" ? button.textContent === "Review setup for 2 inboxes"
      : id === "link-waiting-inboxes" && action !== "fetch_inbox" ? button.textContent === (action === "send_request_inbox"
        ? "Review retry for 2 requests" : "Renew missed setup for 2 inboxes")
      : id === "link-expired-replies" ? button.textContent === "Review shared history for 2 chats"
      : id === "link-inbox-groups" && action === "sync_history" ? button.textContent === "Review sync for 2 chats"
      : action === "fetch_inbox" ? button.textContent === "Review 2 confirmations"
      : action === "send_renewal_inbox" ? button.textContent === "Renew 2 inboxes"
      : action === "receive_inbox" ? button.textContent === "Receive only" : button.textContent.startsWith("Review "));
    if (buttons.length !== 1 || !visible(id)) throw new Error();
    buttons[0].click();
    const selected = [field("device-text-contact").value,
      ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), box => box.value)];
    if (selected.length !== contacts.length || !contacts.every(contact => selected.includes(contact)) ||
        field("device-text-action").value !== action || field("device-text-router").value !== expectedRouter ||
        field("device-text-pass").value || field("device-text-input").value || field("device-text-consent").checked ||
        field("device-text-sync").checked || field("device-text-background").checked ||
        field("device-text-remember").checked || field("device-text-submit").disabled) throw new Error();
  }
  function chooseHistoryRouter(fromInbox = false) {
    stage = fromInbox ? "pair_inbox_router" : "pair_history_router";
    const label = fromInbox ? "Use matching inbox router" : "Use matching history router";
    if (!visible("device-text-use-router") || !contains("device-text-use-router", label) ||
        field("device-text-router-saved").textContent !== data.router) throw new Error();
    pass("device-text-pass");
    click("#device-text-consent");
    click("#device-text-use-router");
    if (field("device-text-router").value !== data.router || field("device-text-pass").value ||
        field("device-text-consent").checked || field("device-text-after-renewal").checked ||
        field("device-text-sync").checked || field("device-text-remember").checked) throw new Error();
  }
  async function openChatAction(label, action, router = "") {
    if (!field("history-target").open) click("#history-target > summary");
    await wait("saved_picker", () => visible("history-saved"));
    stage = "saved_selection";
    set("history-saved", data.peer);
    if (field("history-saved").value !== data.peer || field("history-view").textContent ||
        field("history-target-pass").value) throw new Error();
    pass("history-target-pass");
    click('button[value="history_show"]');
    await wait("saved_action", () => contains("history-view", data.peer) && contains("history-inbox", label));
    if (action !== "reply_inbox" && contains("history-inbox", "Reply from this device")) throw new Error();
    const button = [...field("history-inbox").querySelectorAll("button")].find(b => b.textContent === label);
    button.click();
    if (field("device-text-action").value !== action || field("device-text-contact").value !== data.peer ||
        field("device-text-router").value !== router || field("device-text-pass").value ||
        field("device-text-input").value || field("device-text-consent").checked ||
        field("history-inbox").children.length || field("history-view").textContent) throw new Error();
  }
  function expectSingleCheck(action, waiting = false) {
    if (!visible("device-text-submit") || field("device-text-submit").disabled ||
        field("device-text-action").value !== action || field("device-text-contact").value !== data.peer ||
        field("device-text-router").value !== data.router || field("device-text-wait-for-text").checked !== waiting ||
        field("device-text-pass").value || field("device-text-input").value || field("device-text-consent").checked ||
        field("device-text-remember").checked || field("device-text-background").checked ||
        field("device-text-sync").checked || field("device-text-code").value ||
        document.querySelector("#device-text-choices input:checked")) throw new Error();
  }
  function expectNoPendingReply() {
    stage = "reply_cleanup";
    if (visible("device-text-retries") || field("device-text-unconfirmed").children.length ||
        contains("device-text-title", "Reply pending")) throw new Error();
  }
  async function appendOffline(text, count) {
    stage = "append_offline";
    const actions = field("device-text-reply-here").querySelectorAll("button");
    [...actions].find(button => button.textContent === "Queue another reply").click();
    if (field("device-text-pass").value || field("device-text-consent").checked ||
        field("device-text-contact").value !== data.peer || field("device-text-router").value !== data.router ||
        !contains("device-text-consent-label", "Do not connect")) throw new Error();
    set("device-text-input", text);
    pass("device-text-pass");
    click("#device-text-consent");
    click("#device-text-submit");
    await wait("saved_followup", () => contains("device-text-status", count + " replies pending"));
    if (contains("device-text-messages", text) || field("device-text-input").value) throw new Error();
  }
  try {
    const reply = { ok: true };
    switch (data.step) {
      case "restored_lock":
      case "relink_request":
      case "request": {
        if (data.step !== "request") {
          await wait("restore_sign_in", () => visible("link-resume-last") && visible("link-password"));
          if (!data.disconnected || visible("link-replace-review") || field("link-password").value) throw new Error();
          pass("link-password");
          click("#link-resume-last");
          await wait("restore_lock", () => visible("link-replace-review") &&
            contains("link-new-status", "Account link revoked") && field("link-device-id").textContent === data.key);
          if (!visible("link-apply") || !contains("link-account-id", data.account) || visible("history-target") ||
              visible("device-text") || field("history-view").textContent || field("link-saved-chats").children.length ||
              field("link-replace-review").open) throw new Error();
          if (data.step === "restored_lock") break;
          click("#link-replace-review > summary");
          stage = "replace_consent";
          if (!visible("link-replace-password") || field("link-replace-password").value ||
              field("link-replace-confirm").checked || field("link-replace-confirm").checkValidity()) throw new Error();
          click("#link-replace-confirm");
          pass("link-replace-password");
          click("#link-replace button");
          await wait("replacement_request", () => contains("link-new-status", "must approve") &&
            visible("link-request-code") && field("link-device-id").textContent !== data.key);
          if (visible("link-replace-review") || field("link-replace-password").value ||
              field("link-replace-confirm").checked || field("link-account-id").textContent) throw new Error();
        } else {
          click('[data-gate-tab="create"]');
          if (!visible("gate-create-passphrase")) throw new Error();
          pass("gate-create-passphrase");
          click("#link-new > summary");
          await wait("existing_account", () => visible("link-password") && !visible("gate-create-form") &&
            !visible("gate-unlock-form") && !field("gate-create-passphrase").value);
          pass("link-password");
          pass("link-confirm");
          click("#link-request");
          await wait("enrollment", () => contains("link-new-status", "Request ready"));
        }
        reply.key = field("link-device-id").textContent;
        reply.code = field("link-request-code").value;
        reply.image = field("link-new-qr").toDataURL().split(",")[1];
        click("#link-device-source > summary");
        await wait("device_id", () => visible("link-device-source-qr") && !visible("link-new-qr"));
        if (field("link-device-groups").textContent !== reply.key.match(/.{8}/g).join(" ")) throw new Error();
        reply.device_image = field("link-device-source-qr").toDataURL().split(",")[1];
        click("#link-device-source > summary");
        break;
      }
      case "relink_pending":
        await wait("new_sign_in", () => visible("link-password") && !visible("link-first-time"));
        pass("link-password");
        click("#link-resume");
        await wait("pending_new_key", () => visible("link-request-code") &&
          field("link-device-id").textContent === data.key && field("link-request-code").value === data.code);
        if (visible("link-replace-review") || visible("link-apply") || visible("history-target")) throw new Error();
        set("link-proof", data.oldApproval);
        set("link-original-id", data.account);
        pass("link-finish-password");
        click("#link-finish-only");
        await wait("old_approval_denied", () => contains("link-new-status", "Could not verify this link"));
        if (visible("history-target") || field("link-finish-password").value) throw new Error();
        break;
      case "approval":
        await wait("approval_scan", () => field("link-proof").value === data.approval);
        if (field("link-original-id").value || field("link-finish-password").value ||
            visible("link-id-review")) throw new Error();
        break;
      case "confirm":
        if (data.scanned) {
          await wait("account_scan", () => field("link-original-id").value === data.account);
          if (field("link-proof").value !== data.approval || field("link-finish-password").value ||
              !visible("link-id-review") || field("link-id-scanned").textContent !== data.account ||
              !field("link-original-id").readOnly || field("link-id-checked").checked ||
              field("link-id-checked").checkValidity()) throw new Error();
          click("#link-id-checked");
        } else {
          set("link-proof", data.approval);
          set("link-original-id", data.account);
        }
        pass("link-finish-password");
        if (data.direct_sync) {
          click("#link-sync-options > summary");
          click("#link-finish-group");
          await wait("group_request", () => visible("history-request-result"));
          reply.code = field("history-request-code").value;
          if (!reply.code.startsWith("WBG-SHARED-CHATS-1:") || field("history-target-pass").value ||
              field("link-finish-password").value || field("history-view").textContent) throw new Error();
          break;
        }
        const oneTime = !data.first_share;
        click(oneTime ? "#link-finish-copy" : "#link-finish-only");
        await wait("confirmation", () => contains("link-new-status", "Account link confirmed"));
        if (oneTime) {
          await wait("first_copy", () => visible("history-request-result"));
          reply.code = field("history-request-code").value;
          if (!reply.code.startsWith("WBG-HISTORY-2:") || field("history-target-pass").value ||
              field("link-finish-password").value || field("history-start-sharing").open) throw new Error();
          break;
        }
        stage = "first_share";
        if (!visible("link-first-share")) throw new Error();
        click("#link-first-share button");
        await wait("first_share_form", () => visible("history-target-pass") && field("history-start-sharing").open);
        if (field("history-target-pass").value || visible("history-request-result")) throw new Error();
        click("#history-start-sharing > summary");
        pass("history-target-pass");
        click('button[value="history_request"]');
        await wait("history_request", () => visible("history-request-result"));
        reply.code = field("history-request-code").value;
        if (!reply.code.startsWith("WBG-HISTORY-2:")) throw new Error();
        break;
      case "resume_sync_request":
        await reopen();
        stage = "pending_update";
        if (!visible("link-first-share") || !contains("link-first-share", "Continue pending update")) throw new Error();
        click("#link-first-share button");
        await wait("pending_form", () => visible("history-target-pass") && !field("history-start-sharing").open);
        if (field("history-request-code").value || field("history-target-pass").value) throw new Error();
        pass("history-target-pass");
        click('button[value="history_resume"]');
        await wait("resume_sync_request", () => visible("history-request-result"));
        reply.code = field("history-request-code").value;
        if (!reply.code.startsWith("WBG-SHARED-CHATS-1:") || field("history-target-pass").value ||
            field("history-view").textContent || field("history-sealed").value) throw new Error();
        break;
      case "manual_page":
      case "manual_done": {
        const partial = data.step === "manual_page";
        set("history-sealed", data.copy);
        pass("history-target-pass");
        click('button[value="history_import"]');
        await wait("manual_import", () => contains("history-page-label",
          partial ? "History incomplete" : "Caught up through the last export"));
        if (field("history-request-code").value || field("history-request-contact").textContent ||
            visible("link-unfinished") !== partial || field("history-saved").value !== data.peer) throw new Error();
        const texts = [...field("history-view").querySelectorAll("article p")].map(p => p.textContent);
        const expected = ["Before linking", ...Array.from({length:10}, (_, i) =>
          "Recovery diver " + i + " " + "x".repeat(6500))];
        stage = "manual_texts";
        if (texts.length < 2 || (partial ? texts.length >= expected.length : texts.length !== expected.length) ||
            texts[0] !== expected[0] || expected.slice(1 - texts.length).some((text, i) => text !== texts[i + 1]) ||
            contains("history-page-label", "pending edits or deletions") !== partial) throw new Error();
        break;
      }
      case "resume_manual": {
        await reopen();
        stage = "manual_reminder";
        const buttons = field("link-unfinished-chats").querySelectorAll("button");
        if (!visible("link-unfinished") || buttons.length !== 1 || buttons[0].textContent !== "Read or continue") {
          throw new Error();
        }
        buttons[0].click();
        await wait("manual_selection", () => visible("history-continue") && field("history-saved").value === data.peer);
        if (field("history-saved-id").textContent !== data.peer || field("history-view").textContent ||
            field("history-target-pass").value || visible("history-older") || visible("history-newer") ||
            field("history-request-code").value || visible("history-request-result")) throw new Error();
        pass("history-target-pass");
        click('button[value="history_show"]');
        await wait("retained_recent", () => contains("history-view", "Before linking") &&
          contains("history-page-label", "History incomplete") && visible("history-continue"));
        set("history-saved", data.peer);
        if (field("history-view").textContent || !visible("history-continue")) throw new Error();
        pass("history-target-pass");
        click("#history-continue");
        await wait("manual_request", () => visible("history-request-result"));
        reply.code = field("history-request-code").value;
        if (field("history-request-contact").textContent !== data.peer || !reply.code.startsWith("WBG-CATCHUP-1:")) {
          throw new Error();
        }
        break;
      }
      case "relink_done":
        stage = "new_empty_profile";
        if (field("history-saved").options.length || field("history-view").textContent ||
            field("link-history-groups").children.length || field("link-inbox-groups").children.length ||
            field("link-saved-chats").children.length || visible("link-replace-review")) throw new Error();
        await fillCopy();
        pass("history-target-pass");
        click('button[value="history_import"]');
        await wait("new_copy", () => contains("history-roster", data.key) &&
          contains("history-view", "Before linking") && field("history-saved").value === data.peer);
        if (field("history-saved").options.length !== 1 || contains("history-roster", data.oldKey) ||
            visible("history-sync") || !contains("history-inbox", "Set up this inbox")) throw new Error();
        break;
      case "history":
        await fillCopy();
        pass("history-target-pass");
        click('button[value="history_import"]');
        await wait("roster", () => contains("history-roster", "This device") &&
          contains("history-roster", data.key));
        if (data.multiple) {
          stage = "contact_selection";
          if (field("history-saved").options.length !== 2) throw new Error();
          if (data.mixed) {
            stage = "mixed_transfer";
            if (!contains("history-target-status", "Recent chats updated (1). Contacts updated without texts (1)") ||
                field("history-saved").value !== data.peer || !contains("history-view", "Before linking") ||
                field("history-view").querySelectorAll("article").length !== 1 || visible("history-sync")) throw new Error();
          } else if (!contains("history-target-status", "Contacts updated without texts (2)") ||
              field("history-view").textContent) throw new Error();
          for (const id of data.mixed ? [data.other] : [data.peer, data.other]) {
            set("history-saved", id);
            if (field("history-saved").value !== id) throw new Error();
            pass("history-target-pass");
            click('button[value="history_show"]');
            await wait("contact_only", () => contains("history-view", id) && contains("history-inbox", "Set up this inbox"));
            if (field("history-view").querySelector("article") || visible("history-sync")) throw new Error();
          }
        } else {
          if (!contains("history-view", "Before linking")) {
            pass("history-target-pass");
            click('button[value="history_show"]');
          }
          await wait("history", () => contains("history-view", "Before linking"));
        }
        click('#history-receive details:has(button[value="history_catchup"]) > summary');
        pass("history-target-pass");
        click(data.multiple ? 'button[value="history_shared_request"]' : 'button[value="history_catchup"]');
        await wait("catchup_request", () => visible("history-request-result"));
        reply.code = field("history-request-code").value;
        break;
      case "share": {
        const marker = data.partial ? "Recovery " : "Before linking";
        await fillCopy();
        pass("history-target-pass");
        click('button[value="history_import"]');
        await wait("share", () => contains("history-target-status", "Shared history configured") &&
          contains("history-view", marker));
        if (data.other) {
          if (!contains("history-target-status", data.triple ? "configured for 3" : "configured for 2") ||
              field("history-saved").value !== data.peer) throw new Error();
          if (data.partial && !contains("history-inbox", "Set up 2 inboxes")) throw new Error();
          for (const contact of [data.other, data.peer]) {
            set("history-saved", contact);
            if (field("history-target-pass").value || visible("history-sync")) throw new Error();
            pass("history-target-pass");
            click('button[value="history_show"]');
            await wait("shared_copy", () => visible("history-sync") && contains("history-view", contact) &&
              contains("history-view", marker));
            if (data.large_copy) {
              const longer = "Larger QR transfer " + "z".repeat(4300);
              const copies = [...field("history-view").querySelectorAll("article p")]
                .filter(row => row.textContent === longer).length;
              if (copies !== (contact === data.peer ? 1 : 0)) throw new Error();
            }
            if (data.partial && (!contains("history-page-label", "History incomplete") ||
                field("history-view").querySelectorAll("article").length !== 1)) throw new Error();
          }
        }
        click("#history-sync");
        await wait("sync_shortcut", () => visible("device-text-action") &&
          field("device-text-action").value === "sync_history" && field("device-text-contact").value === data.peer);
        if (field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        if (data.save_setup) {
          stage = "save_setup_route";
          const other = [...field("device-text-choices").querySelectorAll("input")].find(box => box.value === data.other);
          if (other?.value !== data.other || other.checked) throw new Error();
          other.click();
          set("device-text-router", data.router);
          click("#device-text-remember");
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("saved_setup_routes", () => contains("device-text-status", "2 of 2 chats up to date"));
          const rows = [...field("device-text-messages").querySelectorAll("article")];
          if (rows.length !== 2 || rows.some(row => !row.textContent.includes("Router saved on this device"))) throw new Error();
          if (!data.triple) {
            stage = "setup_after_sync";
            const setup = [...field("device-text-reply-here").querySelectorAll("button")]
              .find(button => button.textContent === "Set up 2 inboxes");
            if (!setup) throw new Error();
            setup.click();
            const extra = field("device-text-choices").querySelectorAll("input:checked");
            if (field("device-text-action").value !== "send_request_inbox" ||
                field("device-text-contact").value !== data.peer || extra.length !== 1 || extra[0].value !== data.other ||
                field("device-text-router").value !== data.router || field("device-text-remember").checked ||
                field("device-text-pass").value || field("device-text-consent").checked ||
                field("device-text-duration").value !== "preview" || field("device-text-code").value) throw new Error();
          }
        }
        break;
      }
      case "late_request":
        if (!field("history-target").open) click("#history-target > summary");
        await wait("late_open", () => visible("history-target-pass"));
        pass("history-target-pass");
        click('button[value="history_request"]');
        await wait("late_request", () => visible("history-request-result") &&
          field("history-request-code").value.startsWith("WBG-HISTORY-2:"));
        reply.code = field("history-request-code").value;
        break;
      case "late_import": {
        if (!field("history-target").open) click("#history-target > summary");
        await wait("late_reader", () => visible("history-sealed"));
        set("history-sealed", data.copy);
        pass("history-target-pass");
        click('button[value="history_import"]');
        await wait("late_import", () => contains("history-view", data.peer));
        const texts = [...field("history-view").querySelectorAll("article p")].map(p => p.textContent);
        stage = "late_order";
        const expected = ["Before linking", "Started on the phone", "Second contact only", "For the second contact"];
        if (texts.length !== expected.length || expected.some((text, i) => text !== texts[i])) throw new Error();
        stage = "late_contact";
        if (!contains("history-inbox", "Reply from this device") || visible("history-sync") ||
            field("history-target-pass").value || field("history-sealed").value) throw new Error();
        // Leave this copy open. The next step must switch to the first
        // contact in the reader before preparing its reply.
        break;
      }
      case "sibling_send": {
        stage = "first_check_selection";
        const review = [...field("device-text-reply-here").querySelectorAll("button")]
          .find(button => button.textContent === "Review inbox after approval");
        if (!review || !field("device-text-code").value) throw new Error();
        review.click();
        expectSingleCheck("check_inbox");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("sharing_ready", () => contains("device-text-status", "Linked reply sharing allowed"));
        submit("reply_inbox", { input: "Written on Android", remember: data.waitAfterReply });
        if (data.waitAfterReply) {
          await wait("send_wait_started", () => contains("device-text-status", "listening after delivery"));
          if (field("device-text-pass").value || field("device-text-wait-after-reply").checked) throw new Error();
          break;
        }
        await wait("sharing_sent", () => contains("device-text-status", "Reply delivered"));
        expectOnce("Written on Android");
        break;
      }
      case "sibling_answer":
        await wait("send_wait_answer", () => !field("device-text-submit").disabled, 27000);
        if (!contains("device-text-status", "Reply delivered") ||
            !contains("device-text-status", "Router saved on this device") ||
            field("device-text-router-saved").textContent !== data.router || field("device-text-remember").checked ||
            !contains("device-text-status", "New texts received")) throw new Error();
        expectOnce("Written on Android", "Answer after delivery");
        break;
      case "delivery_interrupted":
      case "send_interrupted":
      case "one_interrupted": {
        await wait("wait_ended", () => !field("device-text-submit").disabled, 33000);
        if (data.step === "delivery_interrupted") {
          stage = "receipt_preserved";
          if (!contains("device-text-status", "Reply delivered. The connection ended before the wait finished.") ||
              contains("device-text-status", "Reply pending")) throw new Error();
          expectOnce("Written on Android");
        } else if (data.step === "send_interrupted") {
          stage = "unconfirmed_queue";
          if (!contains("device-text-status", "Connection lost") ||
              !contains("device-text-status", "2 replies pending") ||
              !contains("device-text-status", "One reply awaits a receipt") ||
              !contains("device-text-status", "One unsent draft") ||
              contains("device-text-status", "Reply delivered") ||
              contains("device-text-reply-here", "Check inbox to send pending replies")) throw new Error();
        } else {
          stage = "one_incomplete";
          const rows = [...field("device-text-messages").querySelectorAll("article")];
          if (!contains("device-text-status", "Checked 1 of 2 inboxes. A connection ended early") ||
              rows.length !== 2 || !rows[0].textContent.includes("New texts received") ||
              !rows[0].textContent.includes("Saved one reply") || !rows[1].textContent.includes("Connection lost") ||
              rows[1].querySelector("code").textContent !== data.peer ||
              contains("device-text-messages", "After the Linux reply")) throw new Error();
        }
        stage = "receive_again";
        const review = [...field("device-text-reply-here").querySelectorAll("button")]
          .find(button => button.textContent === "Recheck 1 inbox · Receive only");
        if (!review) throw new Error();
        review.click();
        if (field("device-text-contact").value !== data.peer || field("device-text-action").value !== "receive_inbox" ||
            field("device-text-router").value !== data.router || field("device-text-single-display").value !== "summary" ||
            field("device-text-choices").querySelector("input:checked") || field("device-text-input").value ||
            field("device-text-pass").value || field("device-text-consent").checked || field("device-text-sync").checked ||
            field("device-text-wait-for-text").checked || field("device-text-remember").checked) throw new Error();
        break;
      }
      case "retry_listen":
        stage = "reviewed_listen";
        if (field("device-text-action").value !== "receive_inbox" || field("device-text-contact").value !== data.peer ||
            field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        if (data.incoming) click("#device-text-wait-for-text");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("listen_restored", () => contains("device-text-status", "Chat left closed."), 34000);
        if (!contains("device-text-status", data.incoming ? "New texts received" : "No new texts") ||
            field("device-text-messages").children.length || contains("device-text-status", "Reply delivered") ||
            contains("device-text-status", "Connection lost") || contains("device-text-reply-here", "Recheck")) throw new Error();
        break;
      case "mixed_wait": {
        if (!data.disconnected) throw new Error();
        await wait("mixed_sign_in", () => field("link-new").open && visible("link-password"));
        await reopen();
        set("device-text-action", "receive_inbox");
        set("device-text-contact", data.peer);
        stage = "mixed_choices";
        const other = [...field("device-text-choices").querySelectorAll("input")].find(box => box.value === data.other);
        if (!other || other.checked) throw new Error();
        other.click();
        // Adding a second chat clears a router saved only for the first.
        // Verify the final selection before filling the common address.
        if (field("device-text-router").value || !field("device-text-summary").checked ||
            field("device-text-sync").checked) throw new Error();
        set("device-text-router", data.router);
        if (!other.checked || field("device-text-router").value !== data.router) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("mixed_disconnected", () => contains("device-text-status", "Checked 0 of 2"));
        stage = "mixed_recheck";
        const recheck = [...field("device-text-reply-here").querySelectorAll("button")]
          .find(button => button.textContent === "Recheck 2 inboxes · Receive only");
        if (!recheck) throw new Error();
        recheck.click();
        const selected = [...field("device-text-choices").querySelectorAll("input:checked")];
        if (field("device-text-contact").value !== data.peer || selected.length !== 1 || selected[0].value !== data.other ||
            field("device-text-action").value !== "receive_inbox" || field("device-text-router").value !== data.router ||
            field("device-text-pass").value || field("device-text-consent").checked || field("device-text-sync").checked ||
            field("device-text-wait-for-text").checked || !field("device-text-summary").checked) throw new Error();
        click("#device-text-wait-for-text");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("mixed_wait_started", () => contains("device-text-status", "Waiting up to 30 seconds"));
        // Keep the router absent through the initial connection attempt.
        await new Promise(resolve => setTimeout(resolve, 2000));
        if (!field("device-text-submit").disabled) throw new Error();
        break;
      }
      case "mixed_collect": {
        if (!data.recovered) await wait("mixed_receive", () => contains("device-text-status", "Checked 2 of 2"), 33000);
        stage = "mixed_summary";
        if (field("history-view").textContent || field("history-target").open ||
            contains("device-text-messages", "Written on Linux") || contains("device-text-messages", "Separate unread chat") ||
            contains("device-text-messages", "After the Linux reply")) throw new Error();
        submit("receive_inbox", {display:"summary"});
        await wait("single_summary", () => contains("device-text-status", "Chat left closed."));
        if (!contains("device-text-status", "1 new text · 1 unseen linked reply") ||
            field("device-text-messages").children.length || field("device-text-pass").value ||
            field("device-text-single-display").value !== "latest" || field("device-text-consent").checked ||
            !contains("device-text-reply-here", "Read saved copy")) throw new Error();
        break;
      }
      case "mixed_read": {
        if (!data.disconnected) throw new Error();
        await wait("offline_sign_in", () => field("link-new").open && visible("link-password"));
        await reopen(false, "activity");
        stage = "mixed_reminders";
        const choices = [...field("link-saved-chats").querySelectorAll("button")];
        if (choices.length !== 2 || ![data.peer, data.other].every(id => choices.some(b => b.value === id)) ||
            !contains("link-new-status", "Several chats have new activity") ||
            field("history-target").open || field("history-view").textContent) throw new Error();
        choices.find(b => b.value === data.peer).click();
        await wait("mixed_picker", () => visible("history-activity"));
        if (field("history-saved").value !== data.peer || !contains("history-unopened", "(1)") ||
            !contains("history-linked-replies", "(1)") || field("history-target-pass").value) throw new Error();
        pass("history-target-pass");
        click("#history-activity");
        const view = field("history-view");
        await wait("mixed_offline", () => contains("history-view", "After the Linux reply"));
        const rows = [...view.querySelectorAll("article")];
        const texts = rows.map(row => row.querySelector("p")?.textContent);
        stage = "mixed_order";
        for (const text of ["Written on Android", "Written on Linux", "After the Linux reply"]) {
          if (texts.filter(body => body === text).length !== 1) throw new Error();
        }
        const linux = texts.indexOf("Written on Linux");
        if (linux >= texts.indexOf("After the Linux reply") || texts.includes("Separate unread chat") ||
            !rows[linux].querySelector("small").textContent.startsWith("You · Another linked device · ") ||
            document.activeElement !== rows[linux] || field("history-target-pass").value) throw new Error();
        stage = "mixed_remaining";
        const remaining = [...field("link-saved-chats").querySelectorAll("button")];
        if (remaining.length !== 1 || remaining[0].value !== data.other || visible("history-activity") ||
            visible("history-linked-replies") || visible("history-unopened")) throw new Error();
        break;
      }
      case "mixed_reply":
      case "mixed_chosen": {
        const replies = data.step === "mixed_reply";
        if (replies) await reopen();
        set("device-text-action", "receive_inbox");
        set("device-text-contact", data.other);
        set("device-text-router", data.router);
        stage = "chosen_contacts";
        const second = [...field("device-text-choices").querySelectorAll("input")].find(box => box.value === data.peer);
        if (!second || second.checked) throw new Error();
        second.click();
        const options = [...field("device-text-read-chats").querySelectorAll("input")];
        if (options.length !== 2 || options[1].value !== data.peer || !field("device-text-summary").checked ||
            !options[1].parentElement.textContent.includes(data.peer)) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        const choice = replies ? field("device-text-read-replies") : options[1];
        choice.click();
        if (field("device-text-consent").checked || field("device-text-pass").value ||
            field("device-text-summary").checked || !choice.checked) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("chosen_receive", () => contains("device-text-status", "Checked 2 of 2"));
        stage = "chosen_page";
        const unread = field("link-saved-chats").querySelectorAll("button");
        const page = field("device-text-messages");
        if (unread.length !== 1 || unread[0].value !== data.other ||
            page.textContent.includes("Separate unread chat") || !field("device-text-summary").checked ||
            field("device-text-read-chats").querySelector("input:checked")) throw new Error();
        expectOnce("Written on Linux", "Second Linux reply");
        if (replies) {
          stage = "group_reply_only";
          const last = [...page.querySelectorAll("article.outgoing")].at(-1);
          if (!contains("device-text-reply-here", "Go to first linked reply") || choice.checked ||
              last?.querySelector("p")?.textContent !== "Second Linux reply" ||
              last.querySelector("small").textContent !== "You · Another linked device") throw new Error();
          break;
        }
        expectOnce("Open this chat only");
        stage = "chosen_reply";
        const actions = [...page.querySelectorAll(".opened-chat-actions button")];
        if (!actions.some(button => button.textContent === "Wait for texts")) throw new Error();
        actions.find(button => button.textContent === "Reply in this chat").click();
        expectSingleCheck("reply_inbox");
        if (!contains("device-text-thread-messages", "Open this chat only") ||
            contains("device-text-thread-messages", "Separate unread chat") || page.textContent) throw new Error();
        break;
      }
      case "siblings_received":
      case "siblings_done": {
        await reopen();
        if (!field("link-directory").open) click("#link-directory > summary");
        set("link-search", data.peer);
        await wait("sharing_reopened", () => contains("link-matches", "Linked reply sharing allowed"));
        if (data.copied && (field("link-saved-chats").children.length ||
            contains("link-new-status", "Saved one reply"))) throw new Error();
        if (data.mixed) {
          const unread = field("link-saved-chats").querySelectorAll("button");
          if (unread.length !== 1 || unread[0].value !== data.other) throw new Error();
        }
        if (data.copied) {
          chooseConversation("Wait for texts", "receive_inbox", data.router);
          expectSingleCheck("receive_inbox", true);
        }
        submit("receive_inbox");
        await wait("sharing_copy", () => contains("device-text-status",
          data.copied || data.mixed ? "No new texts" : "Saved one reply from another linked device"));
        expectOnce("Written on Android", "Written on Linux");
        const outgoing = [...field("device-text-messages").querySelectorAll("article.outgoing p")];
        const expected = data.mixed ? ["Written on Android", "Written on Linux", "Second Linux reply"]
          : ["Written on Android", "Written on Linux"];
        if (outgoing.length !== expected.length || outgoing.some((row, i) => row.textContent !== expected[i])) throw new Error();
        const checkOrigins = () => {
          const labels = [...field("device-text-messages").querySelectorAll("article.outgoing small")];
          if (labels.length !== expected.length || labels[0].textContent !== "You" ||
              labels.slice(1).some(label => label.textContent !== "You · Another linked device")) throw new Error();
        };
        checkOrigins();
        submit("receive_inbox");
        await wait("sharing_repeat", () => contains("device-text-status", "No new texts"));
        expectOnce("Written on Android", "Written on Linux");
        if (data.copied) expectOnce("After the short check");
        if (data.mixed) expectOnce("After the Linux reply", "Second Linux reply", "Open this chat only");
        checkOrigins();
        if (data.mixed) {
          submit("receive_inbox", {contact:data.other, display:"oldest"});
          await wait("single_oldest", () => contains("device-text-status", "Opened saved page 1."));
          expectOnce("Separate unread chat");
          stage = "single_isolation";
          if (!contains("device-text-reply-here", "Go to first new text") ||
              contains("device-text-messages", "Written on Linux") || field("link-saved-chats").children.length ||
              field("device-text-single-display").value !== "latest" || field("device-text-pass").value) throw new Error();
        }
        break;
      }
      case "sharing_paused": {
        await fillCopy();
        pass("history-target-pass");
        click('button[value="history_import"]');
        await wait("updated_roster", () => contains("history-roster", data.key) &&
          !contains("history-roster", data.removed) && !visible("history-request-result"));
        if (field("history-view").childElementCount || !contains("history-target-status", "Review affected inboxes")) throw new Error();
        click("#history-target-status button");
        await wait("sharing_paused", () => visible("link-matches") && contains("link-matches", "Device list changed"));
        stage = "paused_chat";
        const rows = [...field("link-matches").querySelectorAll("article")];
        const paused = rows[0];
        const has = (row, label) => [...row.querySelectorAll("button")].some(button => button.textContent === label);
        if (field("link-search").value || paused?.querySelector("code")?.textContent !== data.peer ||
            !paused.textContent.includes("Device list changed") || has(paused, "Write a message") ||
            !has(paused, "Renew this inbox") || !has(paused, "Receive only")) {
          throw new Error();
        }
        if (data.other) {
          stage = "independent_chat";
          const other = rows.find(row => row.querySelector("code")?.textContent === data.other);
          if (rows.length !== 2 || !other || other.textContent.includes("Device list changed") ||
              !has(other, "Write a message")) throw new Error();
        }
        submit("receive_inbox");
        await wait("paused_receive", () => contains("device-text-status", "Sending and retries paused"));
        expectOnce("Written on Android", "Written on Linux");
        break;
      }
      case "sharing_renewed":
        submit("finish_inbox", { input: data.copy });
        await wait("renewal_confirmed", () => contains("device-text-status", "Renewal confirmed"));
        submit("receive_inbox");
        await wait("renewal_ready", () => contains("device-text-status", "You can reply"));
        if (contains("device-text-status", "Linked reply sharing allowed")) throw new Error();
        submit("reply_inbox", { input: "After renewal" });
        await wait("renewed_send", () => contains("device-text-status", "Reply delivered"));
        expectOnce("Written on Android", "Written on Linux", "After renewal");
        break;
      case "resume":
        await wait("saved_sign_in", () => field("link-new").open && contains("gate-vault-discovery", "Saved device link found"));
        await reopen();
        if (!data.router.startsWith("127.0.0.1:")) {
          // A different canonical key at the approved address must fail before enrollment.
          const router = data.router.replace(/#(.)/, (_, first) => first === "A" ? "#B" : "#A");
          submit(data.routed ? "send_request_inbox" : "request_inbox", { router });
          await wait("wrong_router", () => contains("device-text-status", "Check the IDs, router key"));
          if (visible("device-text-output")) throw new Error();
        }
        if (data.routed) {
          const saved = data.saved_setup ? data.router : "";
          await openChatAction("Set up this inbox", "send_request_inbox", saved);
          chooseConversation("Set up this inbox", "send_request_inbox", saved);
          if (data.other) {
            stage = "group_setup";
            const boxes = field("device-text-choices").querySelectorAll("input");
            if (boxes.length !== 1 || boxes[0].value !== data.other || boxes[0].checked) throw new Error();
            if (!data.saved_setup) set("device-text-router", data.router);
            pass("device-text-pass");
            click("#device-text-consent");
            if (data.saved_setup) chooseConversation("Set up 2 inboxes", "send_request_inbox", saved, data.other);
            else boxes[0].click();
            if (field("device-text-pass").value || field("device-text-consent").checked ||
                field("device-text-choices").querySelector("input:checked")?.value !== data.other ||
                field("device-text-sync").checked) throw new Error();
            pass("device-text-pass");
            click("#device-text-consent");
            click("#device-text-submit");
            await wait("group_requests", () => !field("device-text-submit").disabled);
            const rows = field("device-text-messages").querySelectorAll("article");
            if (rows.length !== 2 || visible("device-text-output") || field("device-text-code").value ||
                field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
            for (const [index, id] of [data.peer, data.other].entries()) {
              if (rows[index].querySelector("code").textContent !== id ||
                  !rows[index].textContent.includes("Delivery unconfirmed") ||
                  !rows[index].textContent.includes("Both approvals due by") ||
                  !rows[index].textContent.includes("Inbox deadline")) throw new Error();
            }
            stage = "review_first_check";
            click("#device-text-reply-here button");
            const selected = field("device-text-choices").querySelectorAll("input:checked");
            if (field("device-text-action").value !== "check_inbox" ||
                field("device-text-contact").value !== data.peer || selected.length !== 1 ||
                selected[0].value !== data.other || field("device-text-router").value !== data.router ||
                field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
            break;
          }
          submit("send_request_inbox", { selected: true });
          await wait("routed_initial", () => !field("device-text-submit").disabled &&
            contains("device-text-status", data.disconnected ? "Could not send over the shared route" : "Delivery unconfirmed"));
          if (!contains("device-text-status", "Inbox deadline")) throw new Error();
          // The fallback stays on the phone. The driver returns only success.
          if (!visible("device-text-output") || visible("device-text-input") ||
              field("device-text-pass").value || field("device-text-consent").checked ||
              field("device-text-sync").checked || field("device-text-messages").textContent) throw new Error();
          break;
        }
        submit("request_inbox");
        await wait("request", () => visible("device-text-output"));
        reply.code = field("device-text-code").value;
        break;
      case "preview_pair":
      case "interrupt_pair":
      case "retry_pair":
      case "retry_renewals":
      case "recover_pair": {
        const preview = data.step === "preview_pair";
        const first = data.step === "interrupt_pair" || preview;
        const renew = data.step === "recover_pair";
        const resend = data.step === "retry_renewals";
        const ids = [data.peer, data.other];
        if (!first) {
          await reopen();
          if (resend) {
            if (data.across) {
              if (field("link-inbox-groups").children.length) throw new Error();
              reviewGroup("link-waiting-inboxes", "send_renewal_inbox", ids, "");
              chooseHistoryRouter();
            } else reviewGroup("device-text-pending", "send_renewal_inbox", ids);
            if (!contains("device-text-submit", "Retry selected renewals")) throw new Error();
          } else reviewGroup("link-waiting-inboxes", renew ? "send_renewal_inbox" : "send_request_inbox", ids);
        }
        stage = "pair_duration";
        if ((first && !preview) !== !!data.disconnected ||
            field("device-text-duration").disabled !== (!first && !renew)) throw new Error();
        const duration = preview ? "preview" : "one_day";
        if (first || renew) set("device-text-duration", duration);
        else if (!contains("device-text-help", "does not extend")) throw new Error();
        if (field("device-text-duration").value !== duration || field("device-text-router").value !== data.router ||
            field("device-text-pass").value || field("device-text-consent").checked ||
            field("device-text-choices").querySelectorAll("input:checked").length !== 1) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait(data.step, () => !field("device-text-submit").disabled);
        const rows = [...field("device-text-messages").querySelectorAll("article")];
        if (rows.length !== 2 || !ids.every(id => rows.some(row => row.querySelector("code")?.textContent === id &&
            row.textContent.includes(data.disconnected ? "Could not send" : "Delivery unconfirmed"))) ||
            field("device-text-code").value || field("device-text-pass").value ||
            field("device-text-consent").checked) throw new Error();
        if ((renew || resend) && field("device-text-pending").children.length !== 2) throw new Error();
        break;
      }
      case "confirm_only":
      case "fetch_pair": {
        await reopen();
        stage = "pending_pair";
        if (field("device-text-pending").children.length !== 2) throw new Error();
        reviewGroup("link-waiting-inboxes", "fetch_inbox", [data.peer, data.other], "");
        chooseHistoryRouter();
        const receive = data.step === "fetch_pair";
        if (receive) click("#device-text-after-renewal");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("confirm_pair", () => !field("device-text-submit").disabled, 25000);
        const rows = [...field("device-text-messages").querySelectorAll("article")];
        if (rows.length !== 2 || field("device-text-pending").children.length ||
            !contains("device-text-status", "Confirmed 2 of 2") ||
            ![data.peer, data.other].every(id => rows.some(row => row.querySelector("code")?.textContent === id &&
              row.textContent.includes("Renewal confirmed") && row.textContent.includes("Received 1 new text.") === receive))) throw new Error();
        if (!receive && field("link-saved-chats").children.length) throw new Error();
        break;
      }
      case "receive_renewed": {
        await reopen();
        stage = "renewed_setup";
        if (field("device-text-pending").children.length || field("link-saved-chats").children.length) throw new Error();
        const contacts = [data.peer, data.other];
        reviewGroup("link-waiting-inboxes", "receive_inbox", contacts, "");
        chooseHistoryRouter();
        if (!field("device-text-summary").checked) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("receive_renewed", () => contains("device-text-status", "Checked 2 of 2 inboxes"));
        const rows = [...field("device-text-messages").querySelectorAll("article")];
        if (rows.length !== 2 || !contacts.every(id => rows.some(row => row.querySelector("code")?.textContent === id &&
            row.textContent.includes("You can reply") && row.textContent.includes("New texts received"))) ||
            contains("device-text-messages", "after recovery") || visible("link-waiting")) throw new Error();
        const texts = ["First after recovery", "Second after recovery"];
        for (const [i, contact] of contacts.entries()) {
          submit("check_inbox", {contact});
          await wait("recheck_delivery", () => !field("device-text-submit").disabled &&
            contains("device-text-status", "No new texts"));
          expectOnce("Before linking", texts[i]);
          if (contains("device-text-messages", texts[1 - i])) throw new Error();
        }
        break;
      }
      case "retry_initial": {
        await reopen();
        chooseConversation("Review request retry", "send_request_inbox");
        stage = "retry_original_window";
        if (!field("device-text-duration").disabled || field("device-text-duration").value !== "preview" ||
            !contains("device-text-help", "does not extend") ||
            !contains("device-text-submit", "Retry inbox request")) throw new Error();
        set("device-text-router", data.router);
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("retry_initial", () => !field("device-text-submit").disabled &&
          contains("device-text-status", "Delivery unconfirmed"));
        if (!contains("device-text-status", "Inbox deadline") || field("device-text-pass").value ||
            field("device-text-consent").checked) throw new Error();
        break;
      }
      case "second":
        submit("request_inbox");
        await wait("other_request", () => visible("device-text-output"));
        if (!contains("device-text-status", "Inbox deadline")) throw new Error();
        reply.code = field("device-text-code").value;
        break;
      case "start":
        if (data.restarted) {
          await reopen();
          let ids = [data.peer, data.other];
          if (data.saved_setup) {
            stage = "resume_waiting_inboxes";
            const buttons = Array.from(field("link-waiting-inboxes").querySelectorAll("button"))
              .filter(button => button.textContent === "Review setup for 2 inboxes");
            if (!visible("link-waiting") || buttons.length !== 1) throw new Error();
            buttons[0].click();
            const extra = field("device-text-choices").querySelectorAll("input:checked");
            ids = [field("device-text-contact").value, ...Array.from(extra, box => box.value)];
            if (ids.length !== 2 || !ids.includes(data.peer) || !ids.includes(data.other) ||
                field("device-text-action").value !== "receive_inbox" || field("device-text-router").value ||
                field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
            stage = "matching_history_router";
            if (!visible("device-text-use-router") || !contains("device-text-use-router", "Use matching history router") ||
                field("device-text-router-saved").textContent !== data.router) throw new Error();
            pass("device-text-pass");
            click("#device-text-consent");
            click("#device-text-use-router");
            if (field("device-text-router").value !== data.router || field("device-text-pass").value ||
                field("device-text-consent").checked || field("device-text-sync").checked ||
                field("device-text-remember").checked || !field("device-text-summary").checked) throw new Error();
          } else {
            chooseConversation("Review setup for 2 inboxes", "receive_inbox", "", data.other);
            set("device-text-router", data.router);
          }
          stage = "setup_deadline";
          if (!contains("link-matches", "must approve by") || !contains("link-matches", "Retry inbox setup")) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("receive_setup", () => contains("device-text-status", "Checked 2 of 2"));
          const rows = field("device-text-messages").querySelectorAll("article");
          if (rows.length !== 2 || contains("device-text-messages", "While away") ||
              field("link-waiting-inboxes").children.length || visible("link-waiting")) throw new Error();
          for (const [index, id] of ids.entries()) {
            const row = rows[index];
            if (row.querySelector("code").textContent !== id || !row.textContent.includes("You can reply") ||
                !row.textContent.includes(id === data.other ? "New texts received" : "No new texts")) throw new Error();
          }
        }
        submit("check_inbox");
        await wait("first_setup", () => contains("device-text-status", "You can reply"));
        if (data.multiple) expectOnce("Before linking");
        if (!contains("device-text-status", "No new texts") || (!data.multiple && field("device-text-messages").children.length) ||
            field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        submit("reply_inbox", { input: "Started on the phone" });
        await wait("first_send", () => contains("device-text-status", "Reply delivered"));
        expectOnce("Started on the phone");
        break;
      case "codes":
        await reopen(true);
        stage = "offline_only";
        if (field("device-text-action").querySelector("option[value=check_inbox]")) throw new Error();
        submit("request");
        await wait("offline_request", () => visible("device-text-output"));
        reply.code = field("device-text-code").value;
        break;
      case "exchange": {
        submit("read", { input: data.copy });
        await wait("offline_read", () => contains("device-text-status", "Text imported"));
        expectOnce("Offline from shore");
        submit("read", { input: data.copy });
        await wait("offline_replay", () => contains("device-text-status", "Check the IDs"));
        if (field("device-text-messages").children.length) throw new Error();
        submit("send", { input: "Offline from phone" });
        await wait("offline_reply", () => visible("device-text-output"));
        reply.code = field("device-text-code").value;
        submit("retry");
        await wait("offline_retry", () => visible("device-text-output"));
        if (!reply.code || reply.code !== field("device-text-code").value) throw new Error();
        submit("show");
        await wait("offline_history", () => contains("device-text-status", "Recent texts"));
        expectOnce("Offline from shore", "Offline from phone");
        break;
      }
      case "offline":
      case "phone": {
        const leavingOffline = data.step === "phone";
        if (!leavingOffline) await reopen();
        const action = leavingOffline ? "set_phone_only" : "set_offline";
        stage = "mode_options";
        const options = Array.from(field("device-text-action").options, item => item.value);
        if (!options.includes(action) || options.includes("check_inbox") === leavingOffline) throw new Error();
        set("device-text-action", action);
        if (visible("device-text-contact") || visible("device-text-router") ||
            !visible("device-text-consent") || field("device-text-consent").checked) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        const label = leavingOffline ? "Phone only saved" : "Offline saved";
        await wait("mode_saved", () => visible("device-text-restart") && contains("device-text-status", label));
        if (field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        break;
      }
      case "batch": {
        await reopen();
        stage = "saved_contacts";
        set("device-text-action", "check_inbox");
        if (!visible("device-text-saved") || field("device-text-saved").options.length !== 3) throw new Error();
        set("device-text-saved", data.peer);
        if (field("device-text-contact").value !== data.peer) throw new Error();
        set("device-text-router", data.router);
        const others = field("device-text-choices").querySelectorAll("input");
        if (others.length !== 1 || others[0].value !== data.other || others[0].checked) throw new Error();
        stage = "batch_consent";
        pass("device-text-pass");
        click("#device-text-consent");
        others[0].click();
        if (field("device-text-consent").checked || field("device-text-pass").value ||
            field("device-text-sync").checked) throw new Error();
        click("#device-text-sync");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("batch_check", () => contains("device-text-status", "Checked 2 of 2"));
        const rows = field("device-text-messages").querySelectorAll("article");
        stage = "batch_summary";
        if (data.arrivals) {
          const shortcuts = [...field("link-saved-chats").querySelectorAll("button")];
          if (shortcuts.length !== 2 || ![data.peer, data.other].every(id =>
            shortcuts.some(button => button.value === id))) throw new Error();
        }
        if (rows.length !== 2 || contains("device-text-messages", "While away") ||
            contains("device-text-messages", "Started on the phone") ||
            contains("device-text-messages", "Second contact only")) throw new Error();
        for (const [i, id] of [data.peer, data.other].entries()) {
          if (rows[i].querySelector("code").textContent !== id ||
              !rows[i].textContent.includes(data.recovered && !i ? "No new texts" : "New texts received") ||
              !rows[i].textContent.includes(i && !data.multiple ? "No history shared" : "No history update")) throw new Error();
        }
        if (data.multiple) {
          stage = "history_followup";
          const review = field("device-text-reply-here").querySelector("button");
          if (review.textContent !== "Review sync for 2 chats") throw new Error();
          review.click();
          const extra = field("device-text-choices").querySelectorAll("input:checked");
          if (field("device-text-action").value !== "sync_history" ||
              field("device-text-contact").value !== data.peer || extra.length !== 1 ||
              extra[0].value !== data.other || field("device-text-router").value !== data.router ||
              field("device-text-pass").value || field("device-text-consent").checked ||
              field("device-text-submit").disabled) throw new Error();
          set("device-text-saved", data.other);
          break;
        }
        stage = "write_second";
        pass("device-text-pass");
        click("#device-text-consent");
        Array.from(rows[1].querySelectorAll("button")).find(b => b.textContent === "Write a message").click();
        if (field("device-text-action").value !== "reply_inbox" || field("device-text-contact").value !== data.other ||
            field("device-text-router").value !== data.router || field("device-text-pass").value ||
            field("device-text-consent").checked || field("device-text-sync").checked ||
            field("device-text-choices").children.length || field("device-text-input").value ||
            field("device-text-messages").textContent || visible("device-text-thread")) throw new Error();
        break;
      }
      case "selected":
        if (field("device-text-action").value === "reply_inbox") {
          stage = "checked_recipient";
          if (field("device-text-contact").value !== data.peer || field("device-text-router").value !== data.router) throw new Error();
          set("device-text-input", "For the second contact");
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
        } else {
          // The multi-history path reviewed a separate sync before writing.
          submit("reply_inbox", { input: "For the second contact", selected: true });
        }
        await wait("second_reply", () => contains("device-text-status", "Reply delivered"));
        expectOnce("Started on the phone", "Second contact only", "For the second contact");
        if (contains("device-text-messages", "While away")) throw new Error();
        break;
      case "last_chat": {
        await reopen(false, "last");
        await wait("last_chat", () => visible("history-view") && contains("history-view", "For the second contact"));
        const rows = [...field("history-view").querySelectorAll("article p")];
        const pending = field("link-saved-chats").querySelectorAll("button");
        if (field("history-saved").value !== data.peer || contains("history-view", "While away") ||
            rows.filter(row => row.textContent === "For the second contact").length !== 1 ||
            pending.length !== 1 || pending[0].value !== data.other ||
            field("history-target-pass").value) throw new Error();
        click("#link-new > summary");
        await wait("close_last", () => !field("history-view").textContent && !field("link-saved-chats").children.length);
        break;
      }
      case "new_texts": {
        await reopen(false, data.quick ? "read" : "");
        stage = "unopened_chat";
        const shortcuts = field("link-saved-chats");
        if (!data.quick) {
          const select = shortcuts.querySelector("button");
          if (shortcuts.children.length !== 1 || select.value !== data.peer ||
              !shortcuts.textContent.includes("1 new text") || shortcuts.textContent.includes("While away")) throw new Error();
          select.click();
          await wait("unopened_reader", () => visible("history-unopened") && field("history-saved").value === data.peer);
          if (field("history-target-pass").value || field("history-view").textContent ||
              !contains("history-unopened", "(1)")) throw new Error();
          pass("history-target-pass");
          click("#history-unopened");
        }
        await wait("new_text", () => contains("history-view", "While away"));
        const marked = field("history-view").querySelectorAll("article.new-text p");
        if (!visible("history-view") || field("history-saved").value !== data.peer ||
            marked.length !== 1 || marked[0].textContent !== "While away" ||
            contains("history-view", "Second contact only") || field("history-target-pass").value ||
            shortcuts.children.length || visible("history-unopened")) throw new Error();
        click("#history-target > summary");
        click("#device-text-title");
        await wait("return_to_inbox", () => field("device-text-action").value === "request_inbox");
        break;
      }
      case "check":
        submit("check_inbox", { sync: true, remember: data.remember });
        await wait("delivery", () => contains("device-text-status", "No history update"));
        if (data.remember) {
          stage = "router_saved";
          if (!contains("device-text-status", "Router saved on this device") ||
              field("device-text-remember").checked || !visible("device-text-use-router")) throw new Error();
        }
        expectOnce("While away");
        if (contains("device-text-messages", "Second contact only") ||
            contains("device-text-messages", "Started on the phone") ||
            contains("device-text-messages", "For the second contact")) throw new Error();
        break;
      case "reply":
        if (data.disconnected) {
          stage = "reply_in_chat";
          const compose = [...field("device-text-reply-here").querySelectorAll("button")]
            .find(button => button.textContent === "Reply in this chat");
          compose.click();
          set("device-text-input", "From the second device");
          if (!visible("device-text-thread") || !contains("device-text-thread", "While away") ||
              contains("device-text-thread", "Second contact only") ||
              field("device-text-contact").value !== data.peer || field("device-text-router").value !== data.router ||
              field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("offline_queue", () => contains("device-text-status", "Saved on this device"));
          if (!contains("device-text-title", "Reply pending") || field("device-text-input").value ||
              contains("device-text-status", "Reply delivered")) throw new Error();
          await appendOffline("Remove before retry", 2);
          await appendOffline("Original follow-up draft", 3);
          click("#device-text-reply-here button");
          if (field("device-text-action").value !== "check_inbox" || field("device-text-pass").value ||
              field("device-text-consent").checked || field("device-text-submit").disabled ||
              field("device-text-contact").value !== data.peer || field("device-text-router").value !== data.router) throw new Error();
          break;
        }
        await openChatAction("Reply from this device", "reply_inbox");
        stage = "saved_page_reply";
        set("device-text-router", data.router);
        set("device-text-input", "From the second device");
        if (!visible("device-text-thread") || !contains("device-text-thread", "Saved page 1") ||
            !contains("device-text-thread", "While away") || contains("device-text-thread", "Second contact only") ||
            field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        chooseConversation("Write a message", "reply_inbox", field("device-text-router-saved").textContent ? data.router : "");
        if (visible("device-text-thread")) throw new Error();
        set("device-text-router", data.router);
        set("device-text-input", data.staged ? "Original first draft" : "From the second device");
        if (data.staged) {
          stage = "queue_first_reply";
          click("#device-text-later");
          if (!field("device-text-later").checked || !contains("device-text-submit", "Queue reply")) throw new Error();
        }
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("pending", () => contains("device-text-status", "Reply pending"));
        if (data.staged && !contains("device-text-status", "Saved on this device")) throw new Error();
        if (!contains("device-text-title", "Reply pending")) throw new Error();
        await appendOffline("Remove before retry", 2);
        await appendOffline("Original follow-up draft", 3);
        break;
      case "pending": {
        await reopen();
        stage = "pending_reply";
        const list = field("device-text-unconfirmed");
        if (!contains("device-text-title", "Reply pending") || !visible("device-text-retries") ||
            list.children.length !== 1 || list.querySelector("code").textContent !== data.peer ||
            list.scrollWidth > list.clientWidth || !list.textContent.includes("Access ends") ||
            !list.textContent.includes((data.staged ? "3" : "2") + " unsent drafts expire") ||
            list.textContent.includes("awaits a receipt") === data.staged ||
            ["From the second device", "Original first draft", "Remove before retry", "Original follow-up draft"]
              .some(text => list.textContent.includes(text)) || field("device-text-messages").textContent) {
          throw new Error();
        }
        stage = "retry_consent";
        if (data.remember) {
          reviewGroup("link-inbox-groups", "check_inbox", [data.peer]);
          if (!contains("link-inbox-groups", "Reply pending")) throw new Error();
        }
        selectReminder("#device-text-unconfirmed button", "review_queue_inbox", "View queued replies");
        chooseConversation("View queued replies", "review_queue_inbox", data.remember ? data.router : "");
        submit("review_queue_inbox", { selected: true });
        await wait("queue_review", () => contains("device-text-status", "3 replies pending"));
        let pending = [...field("device-text-messages").querySelectorAll("article")];
        if (pending.length !== 3 || !!pending[0].querySelector("button") !== data.staged ||
            pending[0].querySelector("p").textContent !== (data.staged ? "Original first draft" : "From the second device") ||
            pending[1].querySelector("p").textContent !== "Remove before retry" ||
            pending[2].querySelector("p").textContent !== "Original follow-up draft") throw new Error();
        if (data.staged) {
          stage = "edit_first_reply";
          [...pending[0].querySelectorAll("button")].find(button => button.textContent === "Edit reply").click();
          if (field("device-text-input").value !== "Original first draft" ||
              field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
          set("device-text-input", "From the second device");
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("first_reply_updated", () => contains("device-text-status", "Unsent reply updated"));
          expectOnce("From the second device", "Remove before retry", "Original follow-up draft");
          pending = [...field("device-text-messages").querySelectorAll("article")];
        }
        stage = "review_edit";
        [...pending[2].querySelectorAll("button")].find(button => button.textContent === "Edit reply").click();
        if (!visible("device-text-input") || field("device-text-input").value !== "Original follow-up draft" ||
            !contains("device-text-thread", "Original follow-up draft") || field("device-text-pass").value ||
            field("device-text-consent").checked) throw new Error();
        set("device-text-input", "After offline restart");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("edited_followup", () => contains("device-text-status", "Unsent reply updated"));
        expectOnce("From the second device", "Remove before retry", "After offline restart");
        const edited = field("device-text-messages").querySelectorAll("article");
        if (edited.length !== 3 || !!edited[0].querySelector("button") !== data.staged ||
            edited[2].querySelector("p").textContent !== "After offline restart" ||
            contains("device-text-messages", "Original follow-up draft") || visible("device-text-input")) throw new Error();
        [...edited[1].querySelectorAll("button")].find(button => button.textContent === "Review removal").click();
        stage = "review_removal";
        if (!contains("device-text-thread", "Remove before retry") || field("device-text-pass").value ||
            field("device-text-consent").checked || !contains("device-text-submit", "Remove unsent reply")) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("removed_followup", () => contains("device-text-status", "Unsent reply removed"));
        expectOnce("From the second device", "After offline restart");
        if (contains("device-text-messages", "Remove before retry")) throw new Error();
        selectReminder("#device-text-unconfirmed button", "check_inbox", data.staged ? "Select to send" : "Select for retry");
        await openChatAction("Receive only", "receive_inbox");
        break;
      }
      case "receive_only": {
        stage = "hold_queue";
        if (field("device-text-action").value !== "receive_inbox" ||
            field("device-text-contact").value !== data.peer || field("device-text-consent").checked) throw new Error();
        chooseConversation("Receive only", "receive_inbox", data.remember ? data.router : "");
        if (data.remember) reviewGroup("link-inbox-groups", "receive_inbox", [data.peer]);
        else set("device-text-router", data.router);
        if (data.remember) {
          stage = "group_read_consent";
          const other = [...field("device-text-choices").querySelectorAll("input")]
            .find(box => box.value === data.other);
          if (!other || other.checked || visible("device-text-read-single")) throw new Error();
          other.click();
          set("device-text-router", data.router);
          if (!visible("device-text-read-single") || field("device-text-read-single").checked) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-read-single");
          if (field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        }
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        const summary = data.remember ? "device-text-messages" : "device-text-status";
        await wait("hold_incoming", () => contains(summary, "No replies sent during this check"));
        stage = "held_reply_count";
        if (!contains(summary, "2 replies pending") || !visible("device-text-retries") ||
            contains("device-text-messages", "After offline restart")) throw new Error();
        if (data.remember) {
          stage = "group_read_page";
          const rows = field("device-text-messages").querySelectorAll("article");
          const fresh = field("device-text-messages").querySelectorAll("article.new-text p");
          if (!contains("device-text-status", "Checked 2 of 2") || !contains("device-text-status", "Opened one saved page") ||
              rows[2].querySelector("code").textContent !== data.peer || fresh.length !== 1 ||
              fresh[0].textContent !== "While replies are queued" || contains(summary, "Second contact only") ||
              field("device-text-read-single").checked || field("link-saved-chats").children.length) throw new Error();
          const jump = [...field("device-text-reply-here").querySelectorAll("button")]
            .find(button => button.textContent === "Go to first new text");
          jump.click();
        }
        expectOnce("While replies are queued");
        await openChatAction("Review pending reply", "check_inbox");
        break;
      }
      case "retry":
        stage = "retry_contact";
        if (field("device-text-contact").value !== data.peer || field("device-text-action").value !== "check_inbox" ||
            field("device-text-consent").checked || field("device-text-pass").value) throw new Error();
        if (data.remember) {
          stage = "router_isolation";
          set("device-text-saved", data.other);
          if (visible("device-text-use-router") || field("device-text-router-saved").textContent) throw new Error();
          set("device-text-saved", data.peer);
          stage = "router_reopen";
          const hint = field("device-text-router-saved");
          if (!visible("device-text-use-router") || field("device-text-router").value ||
              hint.textContent !== data.router || hint.scrollWidth > hint.clientWidth) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-use-router");
          if (field("device-text-router").value !== data.router || field("device-text-consent").checked ||
              field("device-text-pass").value || field("device-text-submit").disabled) throw new Error();
        } else set("device-text-router", data.router);
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("retry", () => !field("device-text-submit").disabled);
        if (!contains("device-text-status", "2 replies delivered")) {
          stage = contains("device-text-status", "Reply pending") ? "pending_after_retry"
            : contains("device-text-status", "Check the IDs") ? "connection_error"
            : contains("device-text-status", "You can reply") ? "already_confirmed"
            : "unexpected_status";
          throw new Error();
        }
        expectOnce("While away", "While replies are queued", "From the second device", "After offline restart");
        if (contains("device-text-messages", "Remove before retry")) throw new Error();
        expectNoPendingReply();
        break;
      case "confirmed": {
        await reopen();
        expectNoPendingReply();
        if (data.remember) {
          stage = "router_forget";
          set("device-text-action", "check_inbox");
          set("device-text-saved", data.peer);
          if (!visible("device-text-use-router")) throw new Error();
          submit("forget_router_inbox");
          await wait("router_removed", () => contains("device-text-status", "Saved router removed"));
          set("device-text-action", "check_inbox");
          if (visible("device-text-use-router") || field("device-text-router-saved").textContent) throw new Error();
        }
        click("#history-target > summary");
        await wait("confirmed_picker", () => visible("history-saved"));
        set("history-saved", data.peer);
        pass("history-target-pass");
        click('button[value="history_show"]');
        await wait("confirmed_history", () => contains("history-view", "From the second device"));
        const rows = Array.from(field("history-view").querySelectorAll("article p"));
        if (rows.filter(row => row.textContent === "From the second device").length !== 1 ||
            rows.filter(row => row.textContent === "After offline restart").length !== 1 ||
            contains("history-view", "Remove before retry") ||
            contains("history-view", "For the second contact")) throw new Error();
        click("#history-target > summary");
        break;
      }
      case "partial_history":
      case "sync_both": {
        stage = "shared_selection";
        if (data.scanned) {
          await wait("router_scan", () => field("device-text-router").value === data.router);
          if (!contains("device-text-status", "Router scanned") || field("device-text-pass").value ||
              field("device-text-consent").checked || field("device-text-action").value !== "sync_history" ||
              field("device-text-contact").value !== data.peer) throw new Error();
        } else {
          set("device-text-action", "sync_history");
          set("device-text-saved", data.peer);
        }
        const choices = field("device-text-choices").querySelectorAll("input");
        if (choices.length !== 1 || choices[0].value !== data.other || choices[0].checked ||
            visible("device-text-sync") || !visible("device-text-remember") ||
            field("device-text-remember").checked || visible("device-text-use-router") !== !!data.saved_setup) throw new Error();
        choices[0].click();
        if (data.scanned) {
          if (field("device-text-router").value !== data.router) throw new Error();
        } else set("device-text-router", data.router);
        if (!choices[0].isConnected || !choices[0].checked || field("device-text-consent").checked) throw new Error();
        click("#device-text-remember");
        if (data.step === "partial_history" && (!visible("device-text-extended") ||
            field("device-text-extended").checked)) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        if (data.step === "partial_history") {
          await wait("partial_summary", () => contains("device-text-status", "0 of 2 chats up to date"));
          const results = [...field("device-text-messages").querySelectorAll("article")];
          if (results.length !== 2 || !results.every(row => row.textContent.includes("Saved part of the history") &&
              row.textContent.includes("Router saved on this device")) || !visible("link-unfinished")) throw new Error();
          // Leave one private continuation pending while the shared route
          // advances that chat. Reopening must retire just this stale code.
          stage = "partial_select";
          const first = results.find(row => row.querySelector("code")?.textContent === data.peer);
          [...first.querySelectorAll("button")].find(b => b.textContent === "Read saved copy").click();
          await wait("partial_picker", () => visible("history-continue") && field("history-saved").value === data.peer);
          pass("history-target-pass");
          click("#history-continue");
          await wait("partial_request", () => visible("history-request-result"));
          if (!field("history-request-code").value.startsWith("WBG-CATCHUP-1:") ||
              field("history-request-contact").textContent !== data.peer || field("history-view").textContent) throw new Error();
          break;
        }
        await wait("shared_summary", () => contains("device-text-status", "2 of 2 chats up to date"));
        const rows = field("device-text-messages").querySelectorAll("article");
        if (rows.length !== 2 || rows[0].querySelector("code").textContent !== data.peer ||
            rows[1].querySelector("code").textContent !== data.other ||
            !Array.from(rows).every(row => row.textContent.includes("Router saved on this device")) ||
            contains("device-text-messages", "From the original desktop") ||
            contains("device-text-messages", "Second chat from desktop")) throw new Error();
        [...rows[1].querySelectorAll("button")].find(b => b.textContent === "Read saved copy").click();
        await wait("shared_read", () => visible("history-saved") && field("history-saved").value === data.other);
        for (const [id, texts, excluded] of [
          [data.other, ["Before linking", "Started on the phone", "Second contact only",
            "For the second contact", "Second chat from desktop"], ["From the original desktop", "From the second device", "While away"]],
          [data.peer, ["Before linking", "While away", "From the second device", "From the original desktop"],
            ["Second chat from desktop", "Started on the phone", "For the second contact"]],
        ]) {
          if (field("history-saved").value !== id) set("history-saved", id);
          if (field("history-target-pass").value) throw new Error();
          pass("history-target-pass");
          click('button[value="history_show"]');
          await wait("shared_contents", () => contains("history-view", id) && contains("history-view", texts.at(-1)));
          const messages = [...field("history-view").querySelectorAll("article p")].map(p => p.textContent);
          if (texts.some(text => messages.filter(m => m === text).length !== 1) ||
              excluded.some(text => messages.includes(text))) throw new Error();
        }
        click("#history-target > summary");
        click("#device-text-title");
        await wait("shared_return", () => visible("device-text-action") && field("device-text-action").options.length);
        break;
      }
      case "resume_history":
      case "continue_history": {
        if (data.step === "resume_history") {
          await reopen();
          stage = "resume_pending";
          if (!visible("link-first-share") || !contains("link-first-share", "Continue pending update")) throw new Error();
        }
        stage = "unfinished_chats";
        const list = field("link-unfinished-chats");
        const singles = [...list.querySelectorAll("button")].filter(b => b.textContent === "Review sync");
        if (!visible("link-unfinished") || !singles.length || singles.length > 2 ||
            (data.step === "resume_history" && singles.length !== 2)) throw new Error();
        if (singles.length === 2) {
          reviewGroup("link-unfinished-chats", "sync_history", [data.peer, data.other]);
        } else {
          singles[0].click();
          if (field("device-text-action").value !== "sync_history" ||
              ![data.peer, data.other].includes(field("device-text-contact").value) ||
              field("device-text-router").value !== data.router || field("device-text-pass").value ||
              field("device-text-consent").checked || field("device-text-choices").querySelector("input:checked")) {
            throw new Error();
          }
        }
        stage = "extended_history";
        if (!visible("device-text-extended") || field("device-text-extended").checked) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-extended");
        if (!field("device-text-extended").checked || field("device-text-pass").value ||
            field("device-text-consent").checked) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("recovery_progress", () => !field("device-text-submit").disabled, 35000);
        if (field("device-text-extended").checked) throw new Error();
        if (data.step === "resume_history") {
          stage = "retired_request";
          if (!contains("device-text-status", "previous transfer request is no longer usable") ||
              visible("link-first-share") || field("history-request-code").value || field("history-qr").width) throw new Error();
        }
        const done = singles.length === 2 ? "2 of 2 chats up to date" : "History is up to date";
        reply.complete = contains("device-text-status", done);
        if (reply.complete !== (list.children.length === 0) ||
            reply.complete === visible("link-unfinished")) throw new Error();
        break;
      }
      case "combined_wait":
      case "wait_changes": {
        const combined = data.step === "combined_wait";
        if (!field("device-text").open) click("#device-text-title");
        await wait("wait_panel", () => visible("device-text-action"));
        set("device-text-action", combined ? "receive_inbox" : "sync_history");
        set("device-text-contact", data.peer);
        set("device-text-router", data.router);
        stage = "wait_consent";
        if (combined) {
          if (visible("device-text-extended") || field("device-text-sync").checked) throw new Error();
          click("#device-text-sync");
          if (!visible("device-text-extended") || field("device-text-wait-for-text").checked) throw new Error();
        }
        if (visible("device-text-wait") || field("device-text-choices").querySelector("input:checked")) throw new Error();
        click("#device-text-extended");
        if (!visible("device-text-wait") || field("device-text-wait").checked) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-wait");
        if (field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("wait_started", () => contains("device-text-status",
          combined ? "Receiving without sending replies. Syncing shared history" : "Waiting up to 30 seconds"));
        break;
      }
      case "late_synced":
        await expectSynced("late_synced");
        expectOnce("After catch-up");
        stage = "wait_cleared";
        if (field("device-text-wait").checked || visible("device-text-wait") ||
            field("device-text-extended").checked || field("device-text-pass").value ||
            field("device-text-consent").checked) throw new Error();
        break;
      case "recovery_review": {
        await reopen();
        stage = "recovered_reminders";
        if (visible("link-unfinished") || field("link-unfinished-chats").children.length ||
            field("link-saved-chats").children.length) throw new Error();
        click("#history-target > summary");
        await wait("recovered_names", () => visible("history-saved") && field("history-saved").options.length === 2);
        set("history-sealed", data.copy);
        pass("history-target-pass");
        click('button[value="history_import"]');
        await wait("keep_synced_name", () => contains("history-target-status", "Kept names from shared history (1)"));
        const names = [...field("history-saved").options];
        if (names.length !== 2 || !names.some(o => o.value === data.peer && o.textContent.startsWith("Dive partner · ")) ||
            !names.some(o => o.value === data.other && o.textContent.startsWith("sailor · "))) throw new Error();
        for (const [id, label] of [[data.peer, "diver"], [data.other, "sailor"]]) {
          set("history-saved", id);
          pass("history-target-pass");
          click('button[value="history_show"]');
          await wait("recovered_page", () => contains("history-view", id) &&
            contains("history-page-label", "Caught up through the last export"));
          const texts = [...field("history-view").querySelectorAll("article p")].map(p => p.textContent);
          const expected = ["Before linking", ...Array.from({length:14}, (_, i) =>
            "Recovery " + label + " " + i + " " + "x".repeat(6500))];
          if (id === data.peer) expected.push("After catch-up");
          stage = "recovered_texts";
          if (texts.length !== expected.length || expected.some((text, i) => text !== texts[i])) throw new Error();
        }
        stage = "recovered_setup";
        const setup = [...field("history-inbox").querySelectorAll("button")]
          .find(button => button.textContent === "Set up 2 inboxes");
        if (!setup || !visible("history-inbox")) throw new Error();
        setup.click();
        await wait("setup_selection", () => visible("device-text-action") &&
          field("device-text-action").value === "send_request_inbox");
        const selected = [...field("device-text-choices").querySelectorAll("input:checked")];
        if (field("device-text-contact").value !== data.other || selected.length !== 1 ||
            selected[0].value !== data.peer || field("device-text-pass").value ||
            field("device-text-consent").checked || visible("device-text-extended") ||
            field("history-view").textContent) throw new Error();
        break;
      }
      case "recovery_group": {
        set("device-text-action", "sync_history");
        set("device-text-saved", data.peer);
        stage = "page_selection";
        const other = [...field("device-text-choices").querySelectorAll("input")].find(box => box.value === data.other);
        if (!other || other.checked) throw new Error();
        other.click();
        // Changing the group clears a previously selected saved router.
        set("device-text-router", data.router);
        if (!other.isConnected || !other.checked || field("device-text-contact").value !== data.peer ||
            field("device-text-router").value !== data.router || !visible("device-text-read-activity") ||
            !field("device-text-summary").checked) throw new Error();
        click("#device-text-read-activity");
        click("#device-text-extended");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("page_group_sync", () => contains("device-text-status", "of 2 chats up to date"), 35000);
        stage = "page_group_partial";
        if (!contains("device-text-status", "2 of 2 chats up to date")) throw new Error();
        stage = "page_group_open";
        const view = field("device-text-messages");
        const fresh = view.querySelectorAll("article.new-text p");
        if (!view.textContent.includes("Saved page 3") || fresh.length !== 1 ||
            fresh[0].textContent !== "Page boundary 00" || view.textContent.includes("After catch-up") ||
            !field("device-text-summary").checked || field("device-text-read-activity").checked ||
            !contains("device-text-reply-here", "Go to first new text")) throw new Error();
        const actions = [...view.querySelectorAll(".opened-chat-actions button")];
        if (actions.length !== 1 || actions[0].textContent !== "Browse saved pages") throw new Error();
        break;
      }
      case "recovery_done": {
        stage = "browse_group_page";
        click("#device-text-messages .opened-chat-actions button");
        await wait("page_group_reader", () => visible("history-newer") && contains("history-page-label", "Saved page 3"));
        const rows = () => [...field("history-view").querySelectorAll("article p")].map(p => p.textContent);
        const fullPage = start => {
          const texts = rows();
          return texts.length === 50 && texts.every((text, i) => text === "Page boundary " + String(start + i).padStart(2, "0"));
        };
        if (field("history-saved").value !== data.other || !contains("history-unopened", "(100)") ||
            field("history-target-pass").value || field("device-text").open || visible("history-older") ||
            rows().length !== 16 || rows().at(-1) !== "Page boundary 00" || rows().includes("After catch-up")) throw new Error();
        stage = "page_continue";
        const input = field("history-target-pass");
        const more = field("history-next-unread").querySelector("button");
        if (!more?.textContent.includes("Continue in this chat")) throw new Error();
        pass("history-target-pass");
        more.click();
        if (input.value || document.activeElement !== input || !contains("history-enter-hint", "Press Enter")) throw new Error();
        pass("history-target-pass");
        if (input.dispatchEvent(new KeyboardEvent("keydown", {key:"Enter", bubbles:true, cancelable:true}))) throw new Error();
        await wait("page_middle", () => contains("history-page-label", "Saved page 2"));
        if (!fullPage(1) || input.value || field("history-enter-hint").textContent || !contains("history-unopened", "(50)") ||
            field("history-view").querySelectorAll("article.new-text").length !== 50) throw new Error();
        pass("history-target-pass");
        click("#history-newer");
        await wait("page_group_latest", () => contains("history-page-label", "Saved page 1"));
        if (!fullPage(51) || visible("history-unopened") || input.value || visible("history-newer") ||
            field("history-view").querySelectorAll("article.new-text").length !== 50) throw new Error();
        pass("history-target-pass");
        click("#history-older");
        await wait("page_group_return", () => contains("history-page-label", "Saved page 2"));
        if (!fullPage(1) ||
            field("history-view").querySelector(".new-text") || field("link-saved-chats").children.length) throw new Error();
        break;
      }
      case "review_history":
        await reopen();
        reviewGroup("link-history-groups", "sync_history", [data.peer, data.other]);
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("shared_reopened", () => contains("device-text-status", "2 of 2 chats up to date"));
        submit("forget_router_history");
        await wait("forget_history", () => contains("device-text-status", "History router removed"));
        reviewGroup("link-history-groups", "sync_history", [data.other]);
        break;
      case "sync":
        submit("sync_history");
        await expectSynced("sync");
        expectOnce("Before linking", "While away", "From the second device", "From the original desktop");
        if (contains("device-text-messages", "Second chat from desktop")) throw new Error();
        break;
      case "renamed":
      case "reopen_name": {
        if (data.step === "renamed") {
          submit("sync_history");
          await expectSynced("renamed");
          expectOnce("Before linking", "While away", "From the second device", "After offline restart", "From the original desktop");
        } else await reopen();
        stage = "linked_contact_name";
        const entries = [...field("device-text-saved").options];
        const names = entries.filter(option => option.textContent.startsWith("Dive partner · "));
        if (names.length !== 1 || names[0].value !== data.peer ||
            !entries.some(option => option.value === data.other)) throw new Error();
        break;
      }
      case "combined":
        if (!data.waiting) submit("check_inbox", { sync: true });
        await expectSynced("combined");
        if (data.waiting && (field("device-text-sync").checked || field("device-text-extended").checked ||
            field("device-text-wait").checked || visible("device-text-extended") ||
            field("device-text-action").value !== "receive_inbox")) throw new Error();
        expectOnce("While away", "From the second device", "From the original desktop", "Catch up during check");
        if (data.reset_name && ![...field("device-text-saved").options].some(
          option => option.value === data.peer && option.textContent.startsWith("diver · "))) throw new Error();
        break;
      case "renew":
        submit("renew_inbox", { day: true });
        await wait("renew", () => visible("device-text-output"));
        if (field("device-text-pending").children.length !== 1 ||
            field("device-text-pending").querySelector("code").textContent !== data.peer) throw new Error();
        reply.code = field("device-text-code").value;
        break;
      case "history_reply":
        await reopen();
        if (field("link-inbox-groups").children.length) throw new Error();
        chooseConversation("Write a message", "reply_inbox");
        chooseHistoryRouter();
        set("device-text-input", "Direct from linked phone");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("history_reply", () => contains("device-text-status", "Reply delivered"));
        expectOnce("Direct from linked phone");
        break;
      case "hold_draft":
        await reopen();
        if (!data.disconnected || field("link-inbox-groups").children.length) throw new Error();
        await openChatAction("Reply from this device", "reply_inbox");
        set("device-text-input", "Before offline edit");
        chooseHistoryRouter();
        stage = "local_reply_page";
        if (field("device-text-input").value !== "Before offline edit" ||
            !contains("device-text-thread", "Started on the phone")) throw new Error();
        click("#device-text-later");
        if (!field("device-text-later").checked) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("hold_draft", () => contains("device-text-status", "Saved on this device") &&
          contains("device-text-title", "Reply pending"));
        break;
      case "history_receive": {
        await reopen();
        if (field("link-inbox-groups").children.length) throw new Error();
        const ids = [data.peer, data.other];
        reviewGroup("link-history-groups", "receive_inbox", ids, "");
        chooseHistoryRouter();
        if (!field("device-text-summary").checked) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("history_receive", () => contains("device-text-status", "Checked 2 of 2 inboxes"));
        const rows = [...field("device-text-messages").querySelectorAll("article")];
        stage = "history_summary";
        if (rows.length !== 2 || !ids.every(id => rows.some(row => row.querySelector("code")?.textContent === id &&
            row.textContent.includes("New texts received") &&
            row.textContent.includes(id === data.peer ? "No replies sent" : "You can reply"))) ||
            contains("device-text-messages", "with desktop off") || !contains("device-text-title", "Reply pending") ||
            field("link-inbox-groups").children.length) throw new Error();
        break;
      }
      case "save_pair":
      case "sync_pair":
      case "receive_again": {
        // Stay inside the original sign-in. Every review must discard
        // the prior passphrase and require a new, explicit router choice.
        const sync = data.step === "sync_pair";
        const remember = data.step !== "receive_again";
        const ids = [data.peer, data.other];
        reviewGroup(sync ? "link-inbox-groups" : "link-history-groups",
          sync ? "sync_history" : "receive_inbox", ids, "");
        chooseHistoryRouter(sync);
        if (!field("device-text-summary").checked) throw new Error();
        if (remember) click("#device-text-remember");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait(data.step, () => !field("device-text-submit").disabled &&
          contains("device-text-status", sync ? "2 of 2 chats up to date" : "Checked 2 of 2 inboxes"));
        stage = "pair_result";
        const rows = [...field("device-text-messages").querySelectorAll("article")];
        if (!contains("device-text-title", "Reply pending") || rows.length !== 2 ||
            !ids.every(id => rows.some(row => row.querySelector("code")?.textContent === id &&
              row.textContent.includes("Router saved on this device") === remember &&
              (sync || row.textContent.includes("No new texts")))) ||
            field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        if (sync) {
          // Keep only the newly saved history addresses for the next check.
          for (const contact of ids) {
            submit("forget_router_inbox", {contact});
            await wait("forget_inbox", () => !field("device-text-submit").disabled &&
              contains("device-text-status", "Saved router removed"));
          }
        } else if (remember) {
          // Leave one history address in place to exercise a mixed group.
          submit("forget_router_history");
          await wait("forget_history", () => contains("device-text-status", "History router removed"));
        }
        stage = "pair_shortcuts";
        if (!!field("link-inbox-groups").children.length !== (data.step === "save_pair")) throw new Error();
        break;
      }
      case "review_history_queue": {
        await reopen();
        if (!data.disconnected || field("link-inbox-groups").children.length) throw new Error();
        const reviewQueue = async () => {
          chooseConversation("View queued replies", "review_queue_inbox");
          chooseHistoryRouter();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("offline_queue", () => !field("device-text-submit").disabled &&
            contains("device-text-status", "No messages sent during review"));
        };
        const reviewSend = (...texts) => {
          stage = "review_held_send";
          const review = [...field("device-text-reply-here").querySelectorAll("button")]
            .find(button => button.textContent === "Review send");
          review.click();
          expectSingleCheck("check_inbox");
          const rows = [...field("device-text-thread-messages").querySelectorAll("article p")];
          if (!visible("device-text-thread") || rows.length !== texts.length ||
              rows.some((row, index) => row.textContent !== texts[index]) ||
              !contains("device-text-submit", "Send reviewed replies") || visible("device-text-sync-row") ||
              visible("device-text-others") || visible("device-text-remember-row")) throw new Error();
        };
        await reviewQueue();
        expectOnce("Before offline edit");
        stage = "edit_held_draft";
        const edit = [...field("device-text-messages").querySelectorAll("button")]
          .find(button => button.textContent === "Edit reply");
        edit.click();
        if (field("device-text-input").value !== "Before offline edit" || field("device-text-pass").value ||
            field("device-text-consent").checked) throw new Error();
        set("device-text-input", "Held until retry");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("offline_edit", () => contains("device-text-status", "Unsent reply updated"));
        expectOnce("Held until retry");
        reviewSend("Held until retry");
        stage = "keep_queued";
        pass("device-text-pass");
        click("#device-text-consent");
        [...field("device-text-reply-here").querySelectorAll("button")]
          .find(button => button.textContent === "Keep queued").click();
        if (visible("device-text-thread") || field("device-text-thread-messages").textContent ||
            field("device-text-pass").value || field("device-text-consent").checked ||
            field("device-text-action").value !== "review_queue_inbox") throw new Error();
        await reviewQueue();
        expectOnce("Held until retry");
        await appendOffline("Second queued reply", 2);
        stage = "open_appended_queue";
        [...field("device-text-reply-here").querySelectorAll("button")]
          .find(button => button.textContent === "View queued replies").click();
        expectSingleCheck("review_queue_inbox");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("appended_queue", () => !field("device-text-submit").disabled &&
          contains("device-text-status", "No messages sent during review"));
        reviewSend("Held until retry", "Second queued reply");
        break;
      }
      case "begin_reviewed_send":
        expectSingleCheck("check_inbox");
        if (!contains("device-text-submit", "Send reviewed replies")) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("send_started", () => field("device-text-submit").disabled &&
          contains("device-text-status", "Checking the inbox"));
        break;
      case "collect_late_receipt": {
        expectSingleCheck("receive_inbox");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("recheck_complete", () => !field("device-text-submit").disabled);
        const statusHas = text => contains("device-text-status", text);
        stage = "recheck_summary";
        if (!statusHas("Chat left closed.") || field("device-text-messages").children.length) throw new Error();
        stage = "recheck_connected";
        if (statusHas("Connection lost") || contains("device-text-reply-here", "Recheck")) throw new Error();
        stage = "late_receipt";
        if (!statusHas("One reply confirmed") || !statusHas("Reply pending") ||
            !statusHas("One unsent draft") || statusHas("awaits a receipt")) throw new Error();
        stage = "recheck_held";
        if (!statusHas("No replies sent during this check")) throw new Error();
        const choose = label => [...field("device-text-reply-here").querySelectorAll("button")]
          .find(button => button.textContent === label).click();
        stage = "review_after_recheck";
        choose("View queued replies");
        expectSingleCheck("review_queue_inbox");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("pending_review", () => !field("device-text-submit").disabled &&
          contains("device-text-status", "No messages sent during review"));
        stage = "remaining_preview";
        expectOnce("Second queued reply");
        if (contains("device-text-messages", "Held until retry") ||
            contains("device-text-reply-here", "Review retry")) throw new Error();
        choose("Review send");
        expectSingleCheck("check_inbox");
        const rows = [...field("device-text-thread-messages").querySelectorAll("article")];
        if (!contains("device-text-submit", "Send reviewed replies") || rows.length !== 1 ||
            !rows[0].textContent.includes("Unsent") || rows[0].querySelector("p").textContent !== "Second queued reply") throw new Error();
        break;
      }
      case "release_draft": {
        const texts = ["First with desktop off", "Second with desktop off"];
        for (const [i, contact] of [data.peer, data.other].entries()) {
          if (i) submit("check_inbox", {contact});
          else {
            expectSingleCheck("check_inbox");
            pass("device-text-pass");
            click("#device-text-consent");
            click("#device-text-submit");
          }
          await wait("release_draft", () => !field("device-text-submit").disabled &&
            contains("device-text-status", i ? "No new texts" : data.interrupted ? "Reply delivered" : "2 replies delivered"));
          expectOnce(texts[i], i ? "While away" : "Held until retry");
          if (i) {
            if (contains("device-text-messages", "Second queued reply")) throw new Error();
          } else {
            expectOnce("Second queued reply");
            const rows = [...field("device-text-messages").querySelectorAll("article p")].map(row => row.textContent);
            if (rows.indexOf("Held until retry") >= rows.indexOf("Second queued reply")) throw new Error();
          }
          if (data.switched) {
            if (i && contains("device-text-messages", "Back on desktop")) throw new Error();
            if (!i) expectOnce("Back on desktop");
          }
          if (contains("device-text-messages", texts[1 - i]) ||
              contains("device-text-messages", "Before offline edit")) throw new Error();
        }
        break;
      }
      case "history_renew":
      case "renew_group":
      case "fetch_group": {
        const collect = data.step === "fetch_group";
        const historyOnly = data.step === "history_renew";
        const ids = [data.peer, data.other];
        if (!collect && !historyOnly) {
          // Save both active inboxes, then reload the vault's comparison
          // of the inbox and history keys before selecting a renewal.
          if (data.cold) await reopen();
          stage = "save_inbox_pair";
          set("device-text-action", "receive_inbox");
          set("device-text-saved", data.peer);
          const other = field("device-text-choices").querySelector("input");
          if (other?.value !== data.other || other.checked) throw new Error();
          other.click();
          set("device-text-router", data.router);
          click("#device-text-remember");
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("save_both_inboxes", () => contains("device-text-status", "Checked 2 of 2 inboxes"));
          const hints = [...field("device-text-messages").querySelectorAll("article")];
          if (hints.length !== 2 || hints.some(row => !row.textContent.includes("Router saved on this device"))) throw new Error();
          click("#link-new > summary");
          await wait("close_inbox_pair", () => !field("link-inbox-groups").children.length && !field("device-text").open);
        }
        await reopen();
        stage = collect ? "reopen_renewals" : "choose_renewals";
        const pending = field("device-text-pending");
        const bothPending = () => pending.children.length === 2 && ids.every(id =>
          [...pending.querySelectorAll("code")].some(node => node.textContent === id));
        if (collect && !bothPending()) throw new Error();
        if (collect) {
          reviewGroup("link-inbox-groups", "fetch_inbox", ids);
          if (field("device-text-contact").value === data.other) ids.reverse();
          const choices = field("device-text-choices").querySelectorAll("input");
          if (choices.length !== 1 || choices[0].value !== ids[1] || !choices[0].checked) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          choices[0].click();
          if (field("device-text-router").value || field("device-text-pass").value ||
              field("device-text-consent").checked) throw new Error();
          choices[0].click();
          stage = "receive_renewals";
          if (field("device-text-pass").value || field("device-text-consent").checked ||
              !visible("device-text-after-renewal") || field("device-text-after-renewal").checked ||
              visible("device-text-remember") || visible("device-text-sync")) throw new Error();
          if (field("device-text-router").value || !visible("device-text-use-router") ||
              field("device-text-router-saved").textContent !== data.router) throw new Error();
          click("#device-text-use-router");
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-after-renewal");
          if (field("device-text-pass").value || field("device-text-consent").checked ||
              !visible("device-text-read-single") || field("device-text-read-single").checked ||
              !visible("device-text-remember") || field("device-text-remember").checked) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-read-single");
          if (field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
          click("#device-text-remember");
        } else {
          if (historyOnly) {
            if (field("link-inbox-groups").children.length) throw new Error();
            reviewGroup("link-history-groups", "send_renewal_inbox", ids, "");
            chooseHistoryRouter();
          } else reviewGroup("link-inbox-groups", "send_renewal_inbox", ids);
          if (field("device-text-contact").value === data.other) ids.reverse();
          set("device-text-duration", data.duration);
        }
        if (field("device-text-pass").value || field("device-text-consent").checked ||
            field("device-text-choices").querySelector("input:checked")?.value !== ids[1] ||
            field("device-text-router").value !== data.router) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait(data.step, () => !field("device-text-submit").disabled, collect ? 25000 : 18000);
        const rows = field("device-text-messages").querySelectorAll("article");
        if (rows.length !== 2 || visible("device-text-output") || field("device-text-code").value ||
            !ids.every((id, i) => rows[i].querySelector("code")?.textContent === id &&
              rows[i].textContent.includes(collect ? "Renewal confirmed" : "Delivery unconfirmed"))) throw new Error();
        if (collect ? pending.children.length || !contains("device-text-status", "Confirmed 2 of 2")
                    : !bothPending()) throw new Error();
        if (collect) {
          stage = "renewed_delivery";
          if (field("device-text-after-renewal").checked || field("device-text-remember").checked ||
              field("device-text-read-single").checked || visible("device-text-read-single") ||
              !contains("device-text-status", "Several chats have new texts") ||
              field("link-saved-chats").children.length !== 2 || !Array.from(rows).every(row =>
                row.textContent.includes("Received 1 new text.") && row.textContent.includes("Router saved on this device.") &&
                row.textContent.includes("Write a message"))) throw new Error();
          if (contains("device-text-messages", "After renewal") || contains("device-text-messages", "Second inbox renewed")) {
            throw new Error();
          }
        }
        stage = "renewal_group_review";
        const next = field("device-text-reply-here").querySelector("button");
        if (next?.textContent !== (collect ? "Review renewed inboxes" : "Review pending confirmations")) throw new Error();
        next.click();
        if (field("device-text-action").value !== (collect ? "check_inbox" : "fetch_inbox") ||
            field("device-text-contact").value !== ids[0] || field("device-text-router").value !== data.router ||
            field("device-text-choices").querySelector("input:checked")?.value !== ids[1] ||
            field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        break;
      }
      case "renewed_group": {
        // Do not poll again. The opt-in receive must already have saved
        // each text once before the reader is reopened.
        const texts = ["After renewal", "Second inbox renewed"];
        // The same opt-in must not choose between two unread chats.
        click("#link-new > summary");
        await wait("close_pair", () => !field("link-saved-chats").children.length && !field("device-text").open);
        await reopen(false, "read");
        stage = "choose_unread_chat";
        if (!contains("link-inbox-groups", "Review 2 inboxes")) throw new Error();
        const shortcuts = [...field("link-saved-chats").querySelectorAll("button")];
        if (shortcuts.length !== 2 || ![data.peer, data.other].every(id => shortcuts.some(button => button.value === id)) ||
            field("history-target").open || field("history-view").textContent ||
            !contains("link-new-status", "Several chats")) throw new Error();
        click("#history-target > summary");
        await wait("renewed_picker", () => visible("history-saved"));
        for (const [i, id] of [data.peer, data.other].entries()) {
          if (!i) set("history-saved", id);
          else {
            stage = "next_unread_chat";
            if (!visible("history-next-unread") || !contains("history-next-unread", "1 new text")) throw new Error();
            click("#history-next-unread button");
            if (field("history-saved").value !== id || field("history-view").textContent ||
                field("history-target-pass").value || !visible("history-unopened") ||
                field("link-saved-chats").children.length !== 1) throw new Error();
          }
          pass("history-target-pass");
          click(i ? "#history-unopened" : 'button[value="history_show"]');
          await wait("renewed_copy", () => contains("history-view", texts[i]));
          const messages = [...field("history-view").querySelectorAll("article p")].map(node => node.textContent);
          if (messages.filter(text => text === texts[i]).length !== 1 || messages.includes(texts[1 - i])) throw new Error();
        }
        if (visible("history-next-unread") || field("link-saved-chats").children.length) throw new Error();
        click("#history-target > summary");
        if (!field("device-text").open) click("#device-text-title");
        await wait("renewed_inbox", () => visible("device-text-action"));
        break;
      }
      case "send_renewal":
      case "resend_renewal": {
        const retry = data.step === "resend_renewal";
        const deadline = () => {
          const pending = field("device-text-pending");
          if (!visible("device-text-renewals") || pending.children.length !== 1 ||
              pending.querySelector("code").textContent !== data.peer ||
              !pending.querySelector("p").textContent.startsWith("Finish by ")) throw new Error();
          return pending.querySelector("p").textContent;
        };
        if (retry) {
          await reopen();
          stage = "reopen_request";
          if (deadline() !== data.deadline || field("device-text-pass").value ||
              field("device-text-consent").checked || field("device-text-code").value) throw new Error();
        }
        if (data.keep && !retry) {
          stage = "stage_for_renewal";
          set("device-text-action", "reply_inbox");
          set("device-text-contact", data.peer);
          set("device-text-router", data.router);
          set("device-text-input", "Kept across renewal");
          click("#device-text-later");
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("saved_before_renewal", () => contains("device-text-status", "Saved on this device"));
          submit("review_queue_inbox");
          await wait("review_before_renewal", () => contains("device-text-messages", "Renew and keep unsent replies"));
          expectOnce("Kept across renewal");
          const keep = [...field("device-text-messages").querySelectorAll("button")]
            .find(button => button.textContent === "Renew and keep unsent replies");
          keep.click();
          set("device-text-duration", data.duration);
          if (field("device-text-action").value !== "send_renewal_inbox" ||
              !contains("device-text-consent-label", "Keep the reviewed unsent replies") ||
              field("device-text-pass").value || field("device-text-consent").checked ||
              field("device-text-input").value || field("device-text-messages").textContent) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
        } else if (retry) {
          stage = "review_renewal_retry";
          const button = [...field("device-text-pending").querySelectorAll("button")]
            .find(item => item.textContent === "Review renewal retry");
          button.click();
          if (field("device-text-action").value !== "send_renewal_inbox" ||
              field("device-text-contact").value !== data.peer || field("device-text-router").value ||
              field("device-text-pass").value || field("device-text-consent").checked ||
              field("device-text-choices").children.length) throw new Error();
          set("device-text-router", data.router);
          if (!field("device-text-duration").disabled || field("device-text-duration").value !== data.duration ||
              !contains("device-text-help", "Pending renewal") ||
              !contains("device-text-consent-label", "from the original request")) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
        } else submit("send_renewal_inbox", { day: true });
        await wait(data.step, () => !field("device-text-submit").disabled);
        if (data.keep && (!contains("device-text-pending", "Unsent replies expire") ||
            field("device-text-unconfirmed").children.length)) throw new Error();
        if (!visible("device-text-output") || visible("device-text-input") ||
            field("device-text-pass").value || field("device-text-consent").checked ||
            field("device-text-messages").textContent || field("device-text-sync").checked) throw new Error();
        // A local write never proves delivery. The offline attempt may
        // also fail immediately. Never export the private fallback code.
        if (!contains("device-text-status", "Delivery unconfirmed") &&
            (retry || !contains("device-text-status", "Could not send"))) throw new Error();
        reply.deadline = deadline();
        if (retry && reply.deadline !== data.deadline) throw new Error();
        break;
      }
      case "await_approval": {
        submit("fetch_inbox");
        await wait("await_approval", () => !field("device-text-submit").disabled);
        const pending = field("device-text-pending");
        if (!contains("device-text-status", "No confirmation received") ||
            !visible("device-text-renewals") || pending.children.length !== 1 ||
            pending.querySelector("code").textContent !== data.peer ||
            field("device-text-consent").checked || field("device-text-pass").value ||
            field("device-text-code").value || field("device-text-messages").textContent) throw new Error();
        break;
      }
      case "finish":
      case "fetch_renewal": {
        const routed = data.step === "fetch_renewal";
        await reopen();
        stage = "pending_renewal";
        const pending = field("device-text-pending");
        if (!contains("link-new-status", "pending renewal") || !visible("device-text-renewals") ||
            pending.children.length !== 1 || pending.querySelector("code").textContent !== data.peer ||
            pending.scrollWidth > pending.clientWidth) throw new Error();
        const renewedUntil = pending.querySelector("p").textContent.replace(/^Finish by /, "");
        stage = "renewal_consent";
        selectReminder("#device-text-pending button", routed ? "fetch_inbox" : "finish_inbox",
          routed ? "Check for confirmation" : "Finish renewal");
        set("device-text-router", data.router);
        if (routed) {
          if ("copy" in data || visible("device-text-input") || field("device-text-input").required ||
              visible("device-text-duration")) throw new Error();
        } else {
          set("device-text-input", data.copy);
        }
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait(data.step, () => !field("device-text-submit").disabled);
        if (!contains("device-text-status", "Renewal confirmed")) {
          stage = contains("device-text-status", "No confirmation received") ? "confirmation_timeout" : "confirmation_failed";
          throw new Error();
        }
        if (pending.children.length || visible("device-text-renewals")) throw new Error();
        stage = "review_renewed_inbox";
        const review = [...field("device-text-reply-here").querySelectorAll("button")];
        if (review.at(-1)?.textContent !== "Review renewed inbox" ||
            review.length !== (data.keep ? 3 : 1) ||
            (data.keep && (review[0].textContent !== "View queued replies" ||
              review[1].textContent !== "Receive only"))) throw new Error();
        if (data.keep) {
          stage = "kept_after_restart";
          const reminder = field("device-text-unconfirmed");
          if (!contains("device-text-status", "Unsent replies kept") ||
              !contains("device-text-status", "Waiting for setup") ||
              !contains("device-text-status", "Receive only") ||
              !renewedUntil || !contains("device-text-status", "Inbox deadline " + renewedUntil) ||
              reminder.children.length !== 1 || reminder.querySelector("code").textContent !== data.peer ||
              !reminder.textContent.includes("Access ends " + renewedUntil)) throw new Error();
        }
        review[0].click();
        if (field("device-text-action").value !== (data.keep ? "review_queue_inbox" : "check_inbox") ||
            field("device-text-contact").value !== data.peer || field("device-text-router").value !== data.router ||
            field("device-text-choices").querySelector("input:checked") ||
            field("device-text-pass").value || field("device-text-input").value ||
            ["consent", "sync", "background", "remember"].some(id => field("device-text-" + id).checked)) throw new Error();
        if (data.keep) {
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("review_after_renewal", () => contains("device-text-messages", "Unsent"));
          expectOnce("Kept across renewal");
          if (!contains("device-text-messages", "Edit reply")) throw new Error();
        }
        break;
      }
      case "hold_renewed":
        chooseConversation("Receive only", "receive_inbox");
        set("device-text-router", data.router);
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("hold_renewed", () => contains("device-text-status", "No replies sent"));
        if (!contains("device-text-status", "Reply pending") ||
            contains("device-text-status", "Waiting for setup") ||
            contains("device-text-messages", "Kept across renewal")) throw new Error();
        expectOnce("After renewal");
        break;
      case "renewed":
        submit("check_inbox");
        await wait("renewed", () => contains("device-text-status", data.keep ? "Reply delivered" : "You can reply"));
        expectOnce("While away", "From the second device", "After renewal");
        if (data.keep) {
          expectOnce("Kept across renewal");
          expectNoPendingReply();
        }
        break;
      case "respond":
        submit("reply_inbox", { input: "Renewed reply" });
        await wait("respond", () => contains("device-text-status", "Reply delivered"));
        expectOnce("After renewal", "Renewed reply");
        break;
      case "saved_pages": {
        submit("sync_history");
        await expectSynced("page_sync");
        const recent = Array.from({ length: 50 }, (_, i) => "Saved text " + String(i).padStart(2, "0"));
        const page = () => [...field("history-view").querySelectorAll("article p")].map(p => p.textContent);
        const checkRecent = () => {
          const rows = page();
          if (rows.length !== recent.length || rows.some((text, index) => text !== recent[index]) ||
              visible("history-newer") || !visible("history-older") || field("history-target-pass").value) throw new Error();
        };
        stage = "browse_saved_pages";
        [...field("device-text-reply-here").querySelectorAll("button")]
          .find(button => button.textContent === "Browse saved pages").click();
        await wait("recent_page", () => visible("history-older") && contains("history-page-label", "Saved page 1"));
        if (field("history-saved").value !== data.peer || field("device-text").open) throw new Error();
        checkRecent();
        pass("history-target-pass");
        click("#history-older");
        await wait("earlier_page", () => contains("history-page-label", "Saved page 2"));
        const earlier = page();
        if (visible("history-older") || !visible("history-newer") || field("history-target-pass").value ||
            earlier.some(text => recent.includes(text) || text === "Second contact only" || text === "Remove before retry") ||
            !["Before linking", "After offline restart", "Renewed reply"].every(text => earlier.includes(text))) throw new Error();
        pass("history-target-pass");
        click("#history-newer");
        await wait("return_to_latest", () => contains("history-page-label", "Saved page 1"));
        checkRecent();
        click("#history-target > summary");
        break;
      }
      case "prepare_reply_scan":
        set("device-text-action", "reply_inbox");
        set("device-text-contact", data.peer);
        set("device-text-router", "");
        await wait("reply_scanner", () => visible("link-scan-router"));
        click("#device-text-remember");
        pass("device-text-pass");
        click("#device-text-consent");
        if (!field("device-text-remember").checked || !field("device-text-consent").checked) throw new Error();
        break;
      case "schedule":
        if (data.afterReply) {
          if (data.other || data.sibling) throw new Error();
          if (data.scanned) await wait("reply_router_scan", () => field("device-text-router").value === data.router);
          submit("reply_inbox", { input: "Renewed reply" });
          await wait("schedule_after_reply", () => contains("device-text-status", "Reply delivered"));
          if (contains("device-text-status", "Background checks could not start") ||
              field("device-text-background-after-reply").checked || field("device-text-pass").value) throw new Error();
          expectOnce("After renewal", "Renewed reply");
          break;
        }
        if (data.sibling && data.detached) {
          stage = "post_send_wait";
          const action = [...field("device-text-reply-here").querySelectorAll("button")]
            .find(button => button.textContent === "Wait for texts");
          if (!action) throw new Error();
          action.click();
          expectSingleCheck("receive_inbox", true);
        }
        if (data.other) {
          stage = "queue_before_background";
          set("device-text-action", "reply_inbox");
          set("device-text-contact", data.peer);
          set("device-text-router", data.router);
          set("device-text-input", "Held during background checks");
          click("#device-text-later");
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("queued_before_background", () => contains("device-text-status", "Saved on this device"));
        }
        // The detached reply already saved its router. Don't mask a
        // failed save by requesting another one before the offline check.
        submit(data.other || data.sibling ? "receive_inbox" : "check_inbox",
          { background: true, remember: !!(data.other || (data.sibling && !data.detached)) });
        await wait("background_request", () => contains("device-text-status", data.other ? "Checked 2 of 2" : "You can reply"));
        if (data.other && !contains("device-text-messages", "No replies sent during this check")) throw new Error();
        if (data.other && [...field("device-text-messages").querySelectorAll("article")].filter(
          row => row.textContent.includes("Router saved on this device")).length !== 2) throw new Error();
        if (contains("device-text-status", "Background checks could not start")) throw new Error();
        if (field("device-text-background").checked || field("device-text-pass").value) throw new Error();
        break;
      case "saved": {
        const direct = data.sibling && data.detached;
        await reopen(false, direct ? "activity" : "", direct);
        stage = "sealed_copy";
        if (data.sibling) {
          const copies = field("link-saved-chats");
          if (!contains("link-new-status", "Saved one reply from another linked device") ||
              contains("link-new-status", "New texts were saved")) throw new Error();
          if (!direct) {
            const select = copies.querySelector("button");
            if (copies.children.length !== 1 || select?.value !== data.peer || copies.textContent.includes("Written on") ||
                !copies.textContent.includes("Saved one reply from another linked device") ||
                field("device-text-messages").textContent || field("history-view").textContent) throw new Error();
            click("#link-new > summary");
            await wait("close_reply", () => !copies.children.length && !field("device-text").open);
            await reopen(false, "read");
            stage = "saved_reply_reminder";
            const reminder = copies.querySelector("button");
            if (copies.children.length !== 1 || reminder?.value !== data.peer || field("history-target").open ||
                !contains("link-new-status", "No unread incoming texts") || field("history-view").textContent) throw new Error();
            reminder.click();
            await wait("saved_reply_picker", () => visible("history-saved") && field("history-saved").value === data.peer);
            if (visible("history-unopened") || !visible("history-linked-replies") || !contains("history-linked-replies", "(1)") ||
                field("history-target-pass").value || field("history-view").textContent) throw new Error();
            pass("history-target-pass");
            click("#history-linked-replies");
          }
          await wait("saved_reply_offline", () => contains("history-view", "Written on Linux"));
          if (copies.children.length || visible("history-linked-replies") || field("history-saved").value !== data.peer ||
              field("history-target-pass").value || field("link-password").value) throw new Error();
          const rows = [...field("history-view").querySelectorAll("article.outgoing")];
          if (rows.length !== 2 || rows[0].querySelector("p").textContent !== "Written on Android" ||
              rows[1].querySelector("p").textContent !== "Written on Linux" ||
              !rows[1].querySelector("small").textContent.startsWith("You · Another linked device · ") ||
              field("history-view").querySelector(".new-text")) throw new Error();
          stage = "offline_wait_selection";
          const longer = [...field("history-inbox").querySelectorAll("button")]
            .find(button => button.textContent === "Wait for texts");
          if (!longer) throw new Error();
          longer.click();
          await wait("offline_wait_form", () => visible("device-text-submit") &&
            field("device-text-action").value === "receive_inbox");
          expectSingleCheck("receive_inbox", true);
          if (field("history-view").textContent || field("history-inbox").children.length) throw new Error();
          break;
        }
        if (!contains("link-new-status", "New texts were saved from a sealed copy") ||
            field("device-text-messages").textContent || field("history-view").textContent) throw new Error();
        const first = "While the phone was closed", second = "Second sealed copy";
        const later = "After the first alert";
        const shortcuts = field("link-saved-chats");
        if (shortcuts.children.length !== (data.other && !data.secondOnly ? 2 : 1) ||
            shortcuts.textContent.includes(first) || shortcuts.textContent.includes(second) ||
            shortcuts.textContent.includes(later)) throw new Error();
        for (const [id, expected, excluded] of [[data.peer, first, second], [data.other, second, first]]) {
          if (!id || (data.secondOnly && id === data.peer)) continue;
          const select = [...shortcuts.querySelectorAll("button")].find(button => button.value === id);
          if (!select) throw new Error();
          select.click();
          await wait("saved_picker", () => visible("history-saved") && field("history-saved").value === id);
          if (field("history-target-pass").value || field("history-view").textContent) throw new Error();
          pass("history-target-pass");
          click('button[value="history_show"]');
          await wait("saved_offline", () => contains("history-view", id) && contains("history-view", expected));
          const rows = Array.from(field("history-view").querySelectorAll("article p"));
          if (rows.filter(row => row.textContent === expected).length !== 1 ||
              rows.some(row => row.textContent === excluded)) throw new Error();
          if (data.repeated && id === data.peer) {
            const bodies = rows.map(row => row.textContent);
            stage = "repeat_missing";
            if (!bodies.includes(later)) throw new Error();
            stage = "repeat_duplicate";
            if (bodies.lastIndexOf(later) !== bodies.indexOf(later)) throw new Error();
            stage = "repeat_order";
            if (bodies.indexOf(later) <= bodies.indexOf(first)) throw new Error();
            stage = "repeat_reminders";
          }
        }
        if (shortcuts.children.length) throw new Error();
        if (data.secondOnly) {
          // A missing alert alone cannot show that the excluded chat stayed offline.
          set("history-saved", data.peer);
          pass("history-target-pass");
          click('button[value="history_show"]');
          await wait("excluded_chat_offline", () => contains("history-view", data.peer) &&
            contains("history-view", "Renewed reply"));
          if (contains("history-view", first) || contains("history-view", second)) throw new Error();
        }
        stage = "reopen_inbox";
        click("#history-target > summary");
        click("#device-text-title");
        await wait("reopen_inbox", () => field("device-text-action").value === "request_inbox");
        if (data.other) {
          stage = "batch_router_recall";
          set("device-text-action", "check_inbox");
          set("device-text-saved", data.peer);
          const choices = field("device-text-choices").querySelectorAll("input");
          if (choices.length !== 1 || choices[0].value !== data.other || choices[0].checked) throw new Error();
          choices[0].click();
          if (!visible("device-text-use-router") || field("device-text-router").value ||
              field("device-text-router-saved").textContent !== data.router) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-use-router");
          if (field("device-text-router").value !== data.router || field("device-text-consent").checked ||
              field("device-text-pass").value || field("device-text-remember").checked) throw new Error();
          choices[0].click();
          if (field("device-text-router").value) throw new Error();
          submit("review_queue_inbox");
          const held = "Held during background checks";
          await wait("held_after_background", () => contains("device-text-messages", held));
          expectOnce(held);
          const row = [...field("device-text-messages").querySelectorAll("article")]
            .find(item => item.querySelector("p")?.textContent === held);
          [...row.querySelectorAll("button")].find(button => button.textContent === "Review removal").click();
          stage = "review_held_removal";
          if (!contains("device-text-thread", held) || field("device-text-pass").value ||
              field("device-text-consent").checked || !contains("device-text-submit", "Remove unsent reply")) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("removed_held", () => contains("device-text-status", "Unsent reply removed"));
          expectNoPendingReply();
        }
        break;
      }
      case "reconnect":
        if (data.sibling) {
          stage = "wait_saved_route";
          expectSingleCheck("receive_inbox", true);
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("wait_started", () => contains("device-text-status", "Waiting up to 30 seconds for texts"));
          break;
        }
        submit("check_inbox");
        await wait("receipt_retry", () => contains("device-text-status", "You can reply"));
        expectOnce("While the phone was closed", "After renewal", "Renewed reply");
        if (data.repeated) expectOnce("After the first alert");
        if (contains("device-text-messages", "Second sealed copy")) throw new Error();
        break;
      case "late_contact_text":
        await wait("late_text", () => !field("device-text-submit").disabled, 27000);
        if (!contains("device-text-status", "New texts received") ||
            contains("device-text-status", "Saved one reply") || field("device-text-wait-for-text").checked ||
            field("device-text-messages").querySelectorAll("article.new-text").length !== 1) throw new Error();
        expectOnce("Written on Android", "Written on Linux", "After the short check");
        break;
      case "reconnect_second":
        submit("check_inbox");
        await wait("second_receipt_retry", () => contains("device-text-status", "You can reply"));
        expectOnce("Second sealed copy", "Second contact only", "For the second contact");
        if (contains("device-text-messages", "While the phone was closed")) throw new Error();
        break;
      case "miss_day":
        submit("request_inbox", { day: true });
        // Leave the private code on the phone. Neither desktop approves it.
        await wait("missed_day", () => visible("device-text-output") && contains("device-text-status", "Inbox deadline"));
        break;
      case "ready_for_expiry":
        submit("check_inbox");
        await wait("ready_for_expiry", () => contains("device-text-status", "You can reply"));
        expectOnce("Before linking");
        break;
      case "review_expired": {
        await reopen();
        stage = "two_expired_replies";
        expectNoPendingReply();
        const list = field("link-expired-replies");
        if (!visible("link-delivery-unknown") || list.children.length !== 3 ||
            list.textContent.includes(data.peer) || list.textContent.includes("Never retry after expiry")) throw new Error();
        for (const id of [data.other, data.second]) {
          const matches = [...list.children].filter(row => row.textContent.includes(id) &&
            row.textContent.includes("1 unconfirmed reply"));
          if (matches.length !== 1) throw new Error();
        }
        reviewGroup("link-expired-replies", "sync_history", [data.other, data.second]);
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("check_expired_history", () => contains("device-text-status", "2 of 2 chats up to date"));
        if (list.children.length !== 3 || contains("device-text-messages", "Never retry after expiry")) throw new Error();
        break;
      }
      case "recover_setup":
        chooseConversation("Renew missed setup", "send_renewal_inbox");
        set("device-text-router", data.router);
        set("device-text-duration", data.duration);
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("recover_setup", () => contains("device-text-status", "Delivery unconfirmed"));
        break;
      case "expiry_done":
        submit("check_inbox");
        await wait("recovered_delivery", () => contains("device-text-status", "You can reply"));
        expectOnce("After renewal");
        submit("reply_inbox", { input: "Renewed reply" });
        await wait("recovered_reply", () => contains("device-text-status", "Reply delivered"));
        expectOnce("After renewal", "Renewed reply");
        if (field("link-expired-replies").children.length !== 3) throw new Error();
        break;
      case "queue_expiry":
        submit("reply_inbox", { input: "Never retry after expiry" });
        await wait("queued_expiry", () => contains("device-text-status", "Reply pending"));
        if (data.review) {
          await appendOffline("Edit before expiry", 2);
          submit("review_queue_inbox");
          await wait("review_expiry", () => contains("device-text-status", "2 replies pending"));
          const rows = field("device-text-messages").querySelectorAll("article");
          if (rows.length !== 2 || rows[0].querySelector("button")) throw new Error();
          [...rows[1].querySelectorAll("button")].find(button => button.textContent === "Edit reply").click();
          set("device-text-input", "Unsaved edit");
          pass("device-text-pass");
          click("#device-text-consent");
        }
        break;
      case "review_open":
        stage = "review_open";
        if (!visible("device-text-input") || field("device-text-input").value !== "Unsaved edit" ||
            !contains("device-text-thread", "Edit before expiry") || !field("device-text-consent").checked) throw new Error();
        break;
      case "review_cleared":
        await wait("review_cleared", () => contains("device-text-status", "may already have arrived"));
        if (field("device-text-input").value || field("device-text-pass").value ||
            field("device-text-consent").checked || field("device-text-thread-messages").children.length ||
            field("device-text-messages").children.length || field("device-text-reply-here").children.length) throw new Error();
        expectNoPendingReply();
        break;
      case "expired_reply": {
        await reopen();
        stage = "expired_reply";
        expectNoPendingReply();
        const warnings = field("link-expired-replies");
        if (!visible("link-delivery-unknown") || warnings.children.length !== 1 ||
            !warnings.textContent.includes(data.peer) || warnings.textContent.includes(data.other) ||
            warnings.textContent.includes("Never retry after expiry")) throw new Error();
        selectReminder("#link-expired-replies button", "sync_history", "Review shared history");
        if (!visible("device-text-use-router")) throw new Error();
        click("#device-text-use-router");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await expectSynced("expiry_sync");
        if (warnings.children.length !== 1 || contains("device-text-messages", "Never retry after expiry")) throw new Error();
        expectOnce("For the second contact", "Second chat from desktop");
        break;
      }
      case "stop_inbox":
        // The notice belongs to the second contact. A valid code for
        // someone else must leave this contact's access unchanged.
        submit("apply_stop_inbox", {input:data.notice});
        await wait("wrong_stop", () => contains("device-text-status", "Could not apply the notice"));
        if (visible("device-text-router") || field("device-text-pass").value ||
            field("device-text-consent").checked) throw new Error();
        set("device-text-contact", data.other);
        if (field("device-text-input").value || field("device-text-consent").checked) throw new Error();
        set("device-text-input", data.notice);
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("apply_stop", () => contains("device-text-status", "Notice verified"));
        if (field("device-text-input").value || field("device-text-pass").value ||
            field("device-text-consent").checked || visible("device-text-router")) throw new Error();
        break;
      case "stopped_inbox": {
        await reopen();
        click("#history-target > summary");
        await wait("stopped_picker", () => visible("history-saved"));
        for (const [id, text, active] of [[data.other, "Second inbox renewed", false], [data.peer, "Renewed reply", true]]) {
          set("history-saved", id);
          pass("history-target-pass");
          click('button[value="history_show"]');
          await wait("stop_saved_chat", () => contains("history-view", text));
          if (contains("history-inbox", "Reply from this device") !== active ||
              contains("history-inbox", "Inbox closed") === active || !visible("history-sync") ||
              field("history-target-pass").value) throw new Error();
        }
        click("#history-target > summary");
        if (!field("device-text").open) click("#device-text-title");
        await wait("after_stop", () => visible("device-text-action"));
        break;
      }
      case "restored_inbox":
        // A full rollback also removes the phone's local withdrawal. Prove
        // the old copy opens before attempting any sync with the owner.
        await reopen();
        submit("check_inbox");
        await wait("restored_receive", () => !field("device-text-submit").disabled &&
          contains("device-text-status", "No new texts"));
        expectOnce("Before linking", "Started on the phone");
        if (contains("device-text-messages", "Only after revocation")) throw new Error();
        submit("reply_inbox", { input: "From restored phone" });
        await wait("restored_reply", () => !field("device-text-submit").disabled &&
          contains("device-text-status", "Reply pending"));
        if (contains("device-text-status", "Reply delivered") ||
            contains("device-text-messages", "Only after revocation")) throw new Error();
        break;
      case "sync_lock":
        if (data.cold) {
          await reopen();
          stage = "before_restore";
          const saved = [...field("device-text-saved").options].filter(item => item.value);
          if (saved.length !== 2 || ![data.peer, data.other].every(id => saved.some(item =>
              item.value === id && item.textContent.includes("shared history")))) throw new Error();
        }
        submit("sync_history");
        await wait("signed_lock", () => contains("link-new-status", "Account link revoked by the original device"));
        if (field("link-history-groups").children.length || field("link-inbox-groups").children.length ||
            field("link-expired-replies").children.length) throw new Error();
        if (visible("device-text") || visible("history-target") || field("history-view").textContent ||
            field("device-text-router").value || field("device-text-messages").textContent ||
            field("device-text-saved").options.length || field("history-saved").options.length) throw new Error();
        pass("link-password");
        click("#link-resume");
        await wait("locked_copies", () => visible("link-apply") && field("link-device-id").textContent === data.key &&
          contains("link-new-status", "clear the locked local copies"));
        if (visible("device-text") || visible("history-target")) throw new Error();
        break;
      case "revoke":
        if (data.scanned) {
          await wait("revocation_scan", () => field("link-notice").value === data.notice);
          if (field("link-apply-password").value) throw new Error();
        } else set("link-notice", data.notice);
        pass("link-apply-password");
        click("#link-apply button");
        await wait("revocation", () => contains("link-new-status", "Account link revoked") && !visible("link-apply"));
        if (visible("device-text") || visible("history-target") || visible("link-apply") ||
            field("device-text-saved").options.length || field("history-saved").options.length) throw new Error();
        break;
      case "revoked":
        if (!field("link-new").open) click("#link-new > summary");
        pass("link-password");
        click("#link-resume");
        await wait("revoked_on_reopen", () => contains("link-new-status", "Account link revoked") &&
          field("link-device-id").textContent === data.key);
        if (visible("device-text") || visible("history-target") || visible("link-apply")) throw new Error();
        break;
      default:
        throw new Error();
    }
    window.inboxTestResult = reply;
  } catch {
    window.inboxTestResult = { ok: false, stage };
  }
}
