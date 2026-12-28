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
  const pass = id => set(id, data.secondary ? "separate Android link fixture" : "disposable linked phone fixture");
  const contains = (id, text) => field(id).textContent.includes(text);
  const ownerReceipt = text => [...field("message-timeline").querySelectorAll(".msg-body")]
    .find(row => row.textContent === text)?.closest(".msg-card")
    ?.querySelector(".receipt-DeliveredToRecipient, .receipt-ReadByRecipient");
  let stage = "start";
  async function wait(label, ready, timeout = 18000) {
    stage = label;
    const deadline = performance.now() + timeout;
    while (!ready()) {
      if (performance.now() >= deadline) throw new Error();
      await new Promise(resolve => setTimeout(resolve, 100));
    }
  }
  async function reviewDeliveryDevice() {
    if (field("btn-toggle-inspector").getAttribute("aria-expanded") !== "true") click("#btn-toggle-inspector");
    click("#tab-btn-security");
    const theirs = () => [...field("dm-device-review").querySelectorAll("button")]
      .find(button => button.textContent === "Their delivery devices");
    await wait("peer_devices", () => visible("dm-device-review") && theirs());
    theirs().click();
    await wait("peer_selected", () => field("device-text-action").value === "review_destinations_inbox" &&
      field("device-text-select").value === data.peer);
    if (field("device-text-key").value || field("device-text-pass").value ||
        field("device-text-consent").checked || field("device-text-router").value) throw new Error();
    pass("device-text-pass");
    click("#device-text-consent");
    click("#device-text-submit");
    await wait("peer_destination", () => field("device-text-messages").querySelector("article code")?.textContent === data.key);
    const rows = field("device-text-messages").querySelectorAll("article");
    if (rows.length !== 1 || field("device-text-pass").value || field("device-text-consent").checked ||
        field("device-text-router").value) throw new Error();
    return rows[0];
  }
  async function reviewOwnerAccess(byChat) {
    const action = byChat ? "review_chat_approvals_inbox" : "review_approvals_inbox";
    await wait(byChat ? "owner_by_chat" : "owner_by_device", () =>
      field("device-text-action").value === action &&
      field("device-text-select").value === (byChat ? data.peer : "") &&
      field("device-text-key").value === (byChat ? "" : data.key));
    if (["router", "input", "code", "pass"].some(id => field("device-text-" + id).value) ||
        field("device-text-consent").checked) throw new Error();
    pass("device-text-pass");
    click("#device-text-consent");
    click("#device-text-submit");
    const list = field("device-text-messages");
    const expected = byChat ? [data.key] : data.other ? [data.peer, data.other] : [data.peer];
    await wait("owner_approval_row", () => !field("device-text-submit").disabled &&
      list.querySelectorAll("article").length === expected.length &&
      expected.every(id => [...list.querySelectorAll("article code")].some(code => code.textContent === id)) &&
      contains("device-text-messages", byChat ? "Inbox approved until " : "Approved until "));
    // The result list itself sits inside an open <details>. Match only
    // open pickers within the list, not that ancestor of a closed picker.
    stage = "owner_review_controls";
    if (list.querySelector(":scope > button, :scope article button, :scope details[open] button") ||
        field("device-text-pass").value ||
        field("device-text-consent").checked ||
        (byChat && !contains("device-text-messages", data.shared ? "History shared" : "History not shared"))) throw new Error();
  }
  function submit(action, { sync = false, day = false, background = false, remember = false, input = "", selected = false,
      router = data.router, contact = data.peer, display } = {}) {
    // Verify the picker result before submitting. Never replace it with
    // the test driver's own copy of the invitation.
    const scannedReply = action === "reply_inbox" && data.scanned && data.afterReply;
    const scannedSetup = action === "receive_inbox" && data.step === "pairreceive";
    const privatePin = action === "request_inbox" && data.step === "privatepin";
    const picked = scannedReply || scannedSetup || privatePin;
    if (picked) {
      stage = privatePin ? "private_pin" : scannedSetup ? "scanned_setup" : "scanned_reply";
      if (field("device-text-action").value !== action || field("device-text-contact").value !== data.peer ||
          field("device-text-router").value !== router ||
          !contains("device-text-status", privatePin || data.labPair ? "Lab router selected" : "Router scanned") ||
          field("device-text-input").value || field("device-text-consent").checked ||
          field("device-text-remember").checked || field("device-text-pass").value) throw new Error();
    } else set("device-text-action", action);
    if (selected || picked) {
      stage = "selected_contact";
      if (field("device-text-contact").value !== data.peer) throw new Error();
      const choices = field("device-text-choices");
      if (scannedSetup && data.second) {
        // The previous inbox can still be offered for a combined check.
        // Only the newly approved contact was selected for this delivery.
        const boxes = choices.querySelectorAll("input");
        if (boxes.length !== 1 || boxes[0].value !== data.first || boxes[0].checked) throw new Error();
      } else if (choices.children.length) throw new Error();
    } else {
      set("device-text-contact", contact);
    }
    if (!picked && visible("device-text-router")) set("device-text-router", router);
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
        // Selecting a second inbox clears a matching single-chat address.
        // After group renewal both saved routes must match the test pin.
        if (!field("device-text-router").value) {
          stage = "background_saved_route";
          if (!visible("device-text-use-router") || field("device-text-router-saved").textContent !== router ||
              field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
          click("#device-text-use-router");
        }
        if (field("device-text-router").value !== router || !choices[0].checked) throw new Error();
      }
      if (!visible("device-text-background") || field("device-text-background").checked) throw new Error();
      click("#device-text-background");
      if (!field("device-text-background").checked || field("device-text-sync").checked) throw new Error();
    }
    if (remember) {
      stage = "remember_consent";
      if (!visible("device-text-remember") || field("device-text-remember").checked) throw new Error();
      click("#device-text-remember");
    }
    if (input) set("device-text-input", input);
    if (data.afterReply && action === "reply_inbox") {
      stage = "send_mail_consent";
      if (data.reviewedReply) {
        click("#device-text-later");
        if (!field("device-text-later").checked || visible("device-text-background-after-reply")) throw new Error();
      } else chooseMailAfterDelivery();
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
  function chooseMailAfterDelivery() {
    const id = "device-text-background-after-reply";
    if (!visible(id) || field(id).checked || field("device-text-contact").value !== data.peer) throw new Error();
    click("#" + id);
    if (!field(id).checked || field("device-text-consent").checked || field("device-text-later").checked ||
        field("device-text-wait-after-reply").checked || field("device-text-pass").value) throw new Error();
  }
  async function fillCopy() {
    if (!data.scanned) return set("history-sealed", data.copy);
    await wait("copy_scan", () => field("history-sealed").value);
    stage = "copy_match";
    if (field("history-sealed").value !== data.copy) throw new Error();
    stage = "copy_consent";
    if (field("history-target-pass").value || !contains("history-target-status", "Encrypted copy scanned")) throw new Error();
    stage = "copy_request";
    if (!visible("history-request-result")) throw new Error();
  }
  function expectOnce(...texts) {
    stage = "duplicate_or_missing";
    const rows = Array.from(field("device-text-messages").querySelectorAll("article p"));
    for (const text of texts) {
      if (rows.filter(row => row.textContent === text).length !== 1) throw new Error();
    }
  }
  function expectLockedTexts(rows, later, first = "While the phone was closed", excluded = []) {
    const expected = [first, ...later];
    if (Array.from(rows).some(row => excluded.includes(row.textContent))) throw new Error();
    const copies = Array.from(rows, row => row.textContent).filter(text => expected.includes(text));
    stage = "repeat_count";
    if (copies.length !== expected.length) throw new Error();
    stage = "repeat_order";
    if (copies.some((text, i) => text !== expected[i])) throw new Error();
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
  async function reopen(offline = false, page = "", {fromAlert = false, openInbox = true, retryQueue = false} = {}) {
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
        field("link-receive-choices")?.children.length || field("device-text-outbox")?.children.length ||
        field("link-expired-replies").children.length || field("link-draft-warnings").children.length ||
        field("device-text-messages").textContent || field("device-text-activity-chats").children.length ||
        field("device-text-choices").children.length ||
        field("device-text-pending").children.length || field("device-text-unconfirmed").children.length ||
        contains("device-text-title", "Reply pending")) throw new Error();
    if (!fromAlert && !startup) click("#link-new > summary");
    const button = page ? "link-resume-" + page : "link-resume";
    if (page === "read" || page === "replies") {
      const kinds = document.getElementById("link-read-kind");
      if (kinds && !kinds.open) click("#link-read-kind > summary");
    }
    if (page) await wait("read_available", () => visible(button));
    if (retryQueue) {
      // One draft exists. An unsuccessful request to display it must
      // not turn a subsequent default unlock into another queue review.
      set("link-password", "invalid test entry");
      click("#link-resume-queue");
      await wait("retry_sign_in", () => contains("link-new-status", "Incorrect passphrase") &&
        document.activeElement === field("link-password"));
      if (field("link-password").value || field("device-text").open || field("link-device-id").textContent ||
          field("device-text-messages").children.length || field("history-view").textContent) throw new Error();
    }
    pass("link-password");
    if (retryQueue) field("link-start").requestSubmit();
    else click("#" + button);
    await wait("reopen", () => (page ? !visible("link-start") : contains("link-new-status", "Account link confirmed")) &&
      field("link-device-id").textContent === data.key && contains("link-account-id", data.account));
    if (retryQueue && (field("device-text").open || field("history-target").open ||
        field("device-text-messages").children.length || field("history-view").textContent)) throw new Error();
    if (page || !openInbox) {
      if (field("link-password").value || field("history-target-pass").value ||
          field("device-text").open !== (openInbox && ["queue", "receive", "sync", "background", "write"].includes(page))) throw new Error();
      return;
    }
    click("#device-text-title");
    await wait("inbox", () => field("device-text-action").value === (offline ? "request" : "request_inbox"));
  }
  function discardBeforeSwitch(draft = "Unsent draft") {
    stage = "draft_switch";
    if (!visible("reply-exit") || field("device-text-action").value !== "reply_inbox" ||
        field("device-text-input").value !== draft || field("device-text-pass").value ||
        field("device-text-consent").checked || contains("reply-exit", draft)) throw new Error();
    click("#reply-exit-discard");
    if (field("reply-exit").open) throw new Error();
  }
  const heldDraft = "Held during background checks";
  const editedDraft = heldDraft + " · Edited offline";
  function startHeldDraft(router) {
    set("device-text-action", "reply_inbox");
    set("device-text-contact", data.peer);
    set("device-text-router", router);
    set("device-text-input", heldDraft);
  }
  async function holdBeforeBackground() {
    stage = "queue_before_background";
    if (data.draftPin) {
      await wait("draft_pin_selected", () => contains("device-text-status", "Lab router selected"));
      if (field("device-text-contact").value !== data.peer || field("device-text-router").value !== data.router ||
          field("device-text-input").value !== heldDraft || field("device-text-pass").value ||
          field("device-text-consent").checked || field("device-text-remember").checked ||
          visible("device-text-use-lab-router")) throw new Error();
    } else startHeldDraft(data.router);
    click("#device-text-later");
    if (data.draftPin && (field("device-text-router").value || !field("device-text-later").checked ||
        field("device-text-input").value !== heldDraft)) throw new Error();
    pass("device-text-pass");
    click("#device-text-consent");
    click("#device-text-submit");
    await wait("queued_before_background", () => contains("device-text-status", "Saved on this device"));
  }
  function chooseShortWait(count) {
    stage = "short_wait_offer";
    click("#device-text-background");
    const button = document.querySelector("#device-text-background-short button");
    if (!button?.getClientRects().length || !button.textContent.includes("30 seconds") ||
        !contains("device-text-background-summary", "Android may run the first check") ||
        field("device-text-background-choices").children.length !== (count === 1 ? 0 : count)) throw new Error();
    pass("device-text-pass");
    click("#device-text-consent");
    button.click();
    stage = "short_wait_consent";
    if (!field("device-text-wait-for-text").checked || visible("device-text-background-group") ||
        field("device-text-background").checked || field("device-text-pass").value ||
        field("device-text-consent").checked || field("device-text-sync").checked ||
        field("device-text-action").value !== "receive_inbox" || field("device-text-router").value !== data.router ||
        field("device-text-submit").disabled) throw new Error();
  }
  async function reviewSecondInbox() {
    const shortcut = !!field("link-resume-background");
    await reopen(false, shortcut ? "background" : "");
    stage = "lab_background_review";
    const groups = field("link-inbox-groups");
    const reviews = [...groups.querySelectorAll("button")].filter(b => b.textContent === "Review lab background checks");
    if (reviews.length !== 1 || !reviews[0].getClientRects().length) throw new Error();
    const ids = [...reviews[0].closest("article").querySelectorAll("code")].map(code => code.textContent);
    if (ids.length !== 2 || !ids.includes(data.peer) || !ids.includes(data.other)) throw new Error();
    if (!shortcut) reviews[0].click();
    await wait("lab_receive_only", () => field("device-text-action").value === "receive_inbox");
    if (field("device-text-contact").value !== ids[0] ||
        field("device-text-choices").querySelector("input:checked")?.value !== ids[1] ||
        field("device-text-router").value !== data.router || !field("device-text-background").checked ||
        field("device-text-sync").checked || field("device-text-remember").checked ||
        field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
    stage = "background_subset";
    const boxes = [...field("device-text-background-choices").querySelectorAll("input")];
    if (boxes.length !== 2 || !boxes.every((box, i) => box.checked && box.value === ids[i]) ||
        !visible("device-text-background-group")) throw new Error();
    pass("device-text-pass");
    click("#device-text-consent");
    boxes.find(box => box.value === data.peer).click();
    if (boxes.some(box => box.checked !== (box.value === data.other)) || field("device-text-pass").value ||
        field("device-text-consent").checked || !contains("device-text-background-summary", "1 inbox for background") ||
        field("device-text-choices").querySelector("input:checked")?.value !== ids[1]) throw new Error();
    // Save only after the address-free review, for the offline recall check.
    click("#device-text-remember");
    pass("device-text-pass");
    click("#device-text-consent");
    click("#device-text-submit");
  }
  function reviewReceivePair(id, label, separateLists = false) {
    const review = field(id);
    // The optional recovery picker repeats the same IDs below the summaries.
    const ids = [...review.querySelectorAll(id === "link-copy-review" ? "article code" : "code")]
      .map(code => code.textContent);
    if (ids.length !== 2 || !ids.includes(data.peer) || !ids.includes(data.other)) throw new Error();
    tap(review, label);
    const selected = [field("device-text-contact").value,
      ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), box => box.value)];
    // A combined review uses picker order. Separate lists put copies first.
    const matches = separateLists ? selected.length === 2 && ids.every(value => selected.includes(value))
      : selected.join() === ids.join();
    if (!matches || field("device-text-action").value !== "receive_inbox" ||
        field("device-text-router").value !== data.router || field("device-text-pass").value ||
        field("device-text-consent").checked || !field("device-text-summary").checked ||
        field("device-text-background").checked || field("device-text-sync").checked) throw new Error();
  }
  async function removeHeldReply() {
    submit("review_queue_inbox");
    const held = data.edited ? editedDraft : heldDraft;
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
    discardBeforeSwitch();
    if (field("device-text-action").value !== action || field("device-text-contact").value !== data.peer ||
        field("device-text-router").value || field("device-text-pass").value || field("device-text-input").value ||
        field("device-text-consent").checked || field("device-text-sync").checked ||
        field("device-text-background").checked || document.querySelector("#device-text-choices input:checked")) {
      throw new Error();
    }
  }
  function chooseConversation(label, action, router = "", other = null, draft = "") {
    selectConversation(label, action, draft);
    checkConversation(action, router, other);
  }
  function selectConversation(label, action, draft) {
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
    if (draft) discardBeforeSwitch(draft);
  }
  function checkConversation(action, router, other) {
    stage = "conversation_selection";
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
      id === "link-unfinished-chats" || (id === "link-history-groups" && action === "sync_history" && !expectedRouter)
        ? button.textContent === "Review sync for 2 chats"
      : id === "device-text-pending" || (id === "link-waiting-inboxes" && data.across)
        ? button.textContent === "Review retry for 2 renewals"
      : id === "link-waiting-inboxes" && action === "receive_inbox" ? button.textContent === "Review setup for 2 inboxes"
      : id === "link-waiting-inboxes" && action === "renew_inbox" ? button.textContent === "Renew missed setup privately · 2 inboxes"
      : id === "link-waiting-inboxes" && action !== "fetch_inbox" ? button.textContent === (action === "send_request_inbox"
        ? "Review retry for 2 requests" : "Renew missed setup for 2 inboxes")
      : id === "link-expired-replies" ? button.textContent === "Review shared history for 2 chats"
      : id === "link-inbox-groups" && action === "receive_inbox" && !expectedRouter
        ? button.textContent === "Receive only in " + contacts.length + " chats"
      : id === "link-inbox-groups" && action === "sync_history" ? button.textContent === "Review sync for 2 chats"
      : action === "fetch_inbox" ? button.textContent === "Review 2 confirmations"
      : action === "send_renewal_inbox" ? button.textContent === (id === "link-inbox-groups" && !expectedRouter
        ? "Review renewal for 2 chats" : "Renew 2 inboxes")
      : action === "receive_inbox" ? button.textContent === "Receive only"
      : action === "check_inbox" ? button.textContent === (contacts.length === 1 ? "Review inbox" : "Review " + contacts.length + " inboxes")
      : action === "sync_history" && button.textContent === (contacts.length === 1 ? "Review chat" : "Review " + contacts.length + " chats"));
    stage = "review_group_button";
    if (buttons.length !== 1 || !visible(id)) throw new Error();
    buttons[0].click();
    discardBeforeSwitch();
    stage = "review_group_fields";
    const selected = [field("device-text-contact").value,
      ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), box => box.value)];
    if (selected.length !== contacts.length || !contacts.every(contact => selected.includes(contact)) ||
        field("device-text-action").value !== action || field("device-text-router").value !== expectedRouter ||
        field("device-text-pass").value || field("device-text-input").value || field("device-text-consent").checked ||
        field("device-text-sync").checked || field("device-text-background").checked ||
        field("device-text-remember").checked || field("device-text-submit").disabled) throw new Error();
  }
  function expectPrivateRenewalOnly() {
    stage = "private_renewal_only";
    // Two current inboxes can share a router key without a saved inbox
    // address. Only the private code handoff should appear here.
    const list = field("link-inbox-groups");
    const buttons = list.querySelectorAll("button");
    if (list.children.length !== 1 || buttons.length !== 1 ||
        buttons[0].textContent !== "Review private renewal for 2 chats" ||
        list.textContent.includes(data.router) || field("device-text-router").value ||
        field("device-text-router-saved").textContent) throw new Error();
  }
  async function pickSearchPair(ids, panelId, {scanned = false, review} = {}) {
    const query = ids.join(",");
    if (!scanned) {
      if (!field("link-directory").open) click("#link-directory > summary");
      set("link-search", query);
    }
    const found = panelId === "link-search-private" ? "Found 1 of 2" : "Found 2 of 2";
    await wait("search_pair", () => field("link-search").value === query &&
      contains("link-search-hint", found) && visible(panelId));
    if ((panelId === "link-search-sync" || panelId === "link-search-receive") &&
        (!visible("link-search-receive") || !visible("link-search-sync"))) throw new Error();
    stage = "search_choices";
    const panel = field(panelId);
    if (!panel.open) panel.querySelector("summary").click();
    const chats = panelId === "link-search-setup" || panelId === "link-search-sync";
    pickListedPair(panel, ids, review || (chats ? "Review 2 chats" : "Review 2 inboxes"));
  }
  function pickListedPair(panel, ids, review) {
    const boxes = [...panel.querySelectorAll("input[type=checkbox]")];
    if (boxes.length !== 2 || !ids.every(id => boxes.some(box => box.value === id &&
        !box.checked && box.closest("label").querySelector("code").textContent === id))) throw new Error();
    for (const box of boxes) box.click();
    tap(panel, review);
  }
  async function reviewSetupPair(ids, panelId, action, router) {
    await pickSearchPair(ids, panelId);
    stage = "search_setup_review";
    const selected = [field("device-text-contact").value,
      ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), box => box.value)];
    if (selected.length !== 2 || !ids.every(id => selected.includes(id)) ||
        field("device-text-action").value !== action || field("device-text-router").value !== router ||
        field("device-text-input").value || field("device-text-pass").value || field("device-text-consent").checked ||
        field("device-text-sync").checked || field("device-text-remember").checked ||
        field("device-text-background").checked || field("device-text-messages").textContent ||
        field("device-text-wait-for-setup").checked !== (panelId === "link-search-wait")) throw new Error();
    return selected;
  }
  async function reviewSearchPair(sync, ids) {
    if (!sync && !data.scanned) throw new Error();
    await pickSearchPair(ids, sync ? "link-search-sync" : "link-search-receive", {scanned:!sync});
    await wait("search_review", () => visible("device-text-use-router") &&
      field("device-text-action").value === (sync ? "sync_history" : "receive_inbox"));
    const selected = [field("device-text-contact").value,
      ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), box => box.value)];
    if (selected.length !== 2 || !ids.every(id => selected.includes(id)) ||
        field("device-text-router").value || field("device-text-pass").value || field("device-text-consent").checked ||
        field("device-text-sync").checked || field("device-text-remember").checked ||
        !field("device-text-summary").checked || field("device-text-messages").textContent) throw new Error();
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
  const tap = (row, label) => [...row.querySelectorAll("button")]
    .find(button => button.textContent === label).click();
  function chooseCopiedPair(picker, groupPeer = null) {
    const boxes = [...picker.querySelectorAll('input[type="checkbox"]')];
    const search = picker.querySelector('input[type="search"]');
    const review = picker.querySelector("button");
    const expected = data.copied || [data.peer, groupPeer || data.other];
    if (!review.disabled || boxes.length !== expected.length || boxes.some(box => box.checked || box.disabled) ||
        !expected.every(id => boxes.some(box => box.value === id))) throw new Error();
    const filter = value => {
      if (!data.copied) return;
      search.value = value;
      search.dispatchEvent(new Event("input", {bubbles:true}));
    };
    for (const id of [groupPeer || data.other, data.peer]) {
      filter(id);
      const box = boxes.find(item => item.value === id);
      if (!box.getClientRects().length || box.closest("label").querySelector("code").textContent !== id) throw new Error();
      box.click();
    }
    filter("no matching contact");
    if (boxes.some(box => !!box.getClientRects().length !== box.checked) ||
        review.disabled || review.textContent !== (groupPeer ? "Review 2 chats" : "Review 2 inboxes")) throw new Error();
    review.click();
  }
  async function confirmLocal(name, result) {
    stage = name;
    if (field("device-text-contact").value !== data.peer || field("device-text-router").value ||
        field("device-text-router").required || field("device-text-pass").value ||
        field("device-text-consent").checked || field("device-text-remember").checked) throw new Error();
    pass("device-text-pass");
    click("#device-text-consent");
    click("#device-text-submit");
    await wait(name, () => !field("device-text-submit").disabled && contains("device-text-status", result));
  }
  function enterQueueAddress() {
    stage = "review_unsaved_router";
    const details = field("device-text-reply-here").querySelector(".queue-address");
    if (!details || details.open || field("device-text-router").value) throw new Error();
    details.querySelector("summary").click();
    const address = details.querySelector("textarea");
    const camera = details.querySelector("a");
    if (address.value || !camera?.getClientRects().length ||
        camera.getAttribute("href") !== "/android/scan-router") throw new Error();
    // Exercise the manual path. A camera callback requires a trusted tap.
    address.value = data.router;
    address.dispatchEvent(new Event("input", {bubbles:true}));
    return details;
  }
  function reviewWithoutSavedRouter(text) {
    if (!data.disconnected) throw new Error();
    tap(enterQueueAddress(), "Review send");
    expectSingleCheck("check_inbox");
    const rows = field("device-text-thread-messages").querySelectorAll("article p");
    if (rows.length !== 1 || rows[0].textContent !== text ||
        !contains("device-text-submit", "Send reviewed replies")) throw new Error();
  }
  async function appendOffline(text, count, router = data.router) {
    stage = "append_offline";
    const actions = field("device-text-reply-here").querySelectorAll("button");
    [...actions].find(button => button.textContent === "Queue another reply").click();
    if (field("device-text-pass").value || field("device-text-consent").checked ||
        field("device-text-contact").value !== data.peer || field("device-text-router").value !== router ||
        (!router && field("device-text-router").required) ||
        !contains("device-text-consent-label", "Do not connect")) throw new Error();
    set("device-text-input", text);
    await saveFollowup(text, count);
  }
  async function saveFollowup(text, count) {
    pass("device-text-pass");
    click("#device-text-consent");
    click("#device-text-submit");
    await wait("saved_followup", () => contains("device-text-status", count + " replies pending"));
    if (contains("device-text-messages", text) || field("device-text-input").value ||
        field("device-text-thread-messages").children.length) throw new Error();
  }
  function selectPendingCheck() {
    click("#device-text-reply-here button");
    if (field("device-text-action").value !== "check_inbox" || field("device-text-pass").value ||
        field("device-text-consent").checked || field("device-text-submit").disabled ||
        field("device-text-contact").value !== data.peer || field("device-text-router").value !== data.router) throw new Error();
  }
  try {
    const reply = { ok: true };
    if ((data.step === "ownernew" && !data.initial) ||
        ["ownerpair", "ownershare", "ownerinbox", "owneraccept", "ownerrenew", "ownerclock"].includes(data.step)) {
      // A freshly generated Linux request can arrive before the emulator
      // reaches its issue second. Never change either clock or replay a POST.
      await wait("owner_clock", () => Date.now() >= data.issued_by * 1000, 5000);
    }
    switch (data.step) {
      case "ownerclock":
        break;
      case "ownersetup":
      case "ownercreate":
        click('[data-gate-tab="create"]');
        await wait("owner_form", () => visible("gate-create-button") && !field("gate-create-button").disabled);
        set("gate-create-alias", "pilot");
        if (field("gate-create-domain").value) throw new Error();
        pass("gate-create-passphrase");
        click("#gate-create-button");
        await wait("owner_unlock", () => !visible("gate-create-form") && visible("vault-status-pill"));
        if (data.step === "ownersetup") {
          // The rail can appear while account creation is still refreshing
          // the vault. Wait for the completed signup before opening Mesh.
          await wait("owner_chats", () => visible("btn-rail-mesh") && !field("gate-create-passphrase").value);
          click("#btn-rail-mesh");
          await wait("owner_mesh_open", () => visible("modal-mesh"));
          await wait("owner_network", () => visible("network-mode") && !field("network-mode").disabled);
          stage = "owner_default_mode";
          if (field("network-mode").value !== "automatic" || field("network-strict").checked) throw new Error();
          set("network-mode", "relay_only");
          click("#save-network");
          await wait("owner_mode_saved", () => visible("network-restart") && field("save-network").disabled);
          break;
        }
        click("#vault-status-pill");
        await wait("owner_vault", () => visible("link-owner"));
        click("#link-owner > summary");
        await wait("owner_empty", () => visible("link-scan-device-request") && contains("link-roster-label", "0 of 16"));
        pass("link-owner-password");
        break;
      case "ownercontact":
        await wait("owner_sign_in", () => visible("gate-unlock-passphrase"));
        pass("gate-unlock-passphrase");
        click("#gate-unlock-button");
        await wait("owner_chats", () => !visible("gate-unlock-passphrase") && visible("btn-rail-mesh"));
        click("#btn-rail-mesh");
        await wait("owner_router_form", () => visible("mesh-peer-addr") &&
          field("network-mode").value === "relay_only" && field("mesh-peer-relay").checked);
        if (data.router.startsWith("127.0.0.1:")) {
          if (visible("mesh-use-lab-router")) throw new Error();
          set("mesh-peer-addr", data.router);
          if (!contains("mesh-peer-pin-note", "Invitation key included")) throw new Error();
        } else {
          await wait("owner_lab_choice", () => visible("mesh-use-lab-router"));
          click("#mesh-use-lab-router");
          await wait("owner_lab_review", () =>
            field("mesh-peer-pin-note").querySelector("code")?.textContent === data.router);
          if (visible("mesh-use-lab-router") || Number(field("mesh-modal-peer-count").textContent) > 0) throw new Error();
        }
        if (field("mesh-peer-addr").value !== data.router.split("#")[0]) throw new Error();
        click("#mesh-peer-submit");
        await wait("owner_connected", () => {
          // Only report fixed categories. Never forward a router address or UI error.
          if (document.querySelector("dialog.relay-trust[open]")) {
            stage = "owner_router_trust";
            throw new Error();
          }
          const error = document.querySelector("#toast-container .toast-error")?.textContent || "";
          if (error.startsWith("Couldn’t connect.")) {
            stage = error.includes("timed out") ? "owner_router_timeout" :
              error.includes("verify its identity") ? "owner_router_identity" :
              error.includes("Router only") ? "owner_router_policy" :
              error.includes("reach the router") ? "owner_router_network" : "owner_router_error";
            throw new Error();
          }
          return !field("mesh-peer-addr").value && Number(field("mesh-modal-peer-count").textContent) > 0;
        });
        click("#modal-mesh [data-close-modal]");
        // Fall through to the same invitation flow for subsequent contacts.
      case "ownerinvite":
        if (!visible("btn-accept-invite-open") && visible("btn-phone-chats")) click("#btn-phone-chats");
        await wait("owner_invites", () => visible("btn-accept-invite-open"));
        click("#btn-accept-invite-open");
        await wait("owner_invite", () => visible("accept-invite-code"));
        set("accept-invite-code", data.invite);
        set("accept-invite-alias", data.alias);
        click("#btn-submit-invite");
        await wait("owner_contact", () => visible("verify-safety-input") &&
          field("verify-contact-form").dataset.contactId === data.peer);
        break;
      case "ownerverify":
        await wait("owner_compare", () => visible("verify-safety-input"));
        if (!data.safety || field("verify-local-code").value !== data.safety ||
            field("verify-contact-form").dataset.contactId !== data.peer) throw new Error();
        set("verify-safety-input", data.safety);
        click('#verify-contact-form button[type="submit"]');
        await wait("owner_verified", () => contains("btn-verify-contact", "Verified Shield") &&
          !visible("modal-verify"));
        break;
      case "ownerother":
        await wait("owner_other_message", () => contains("message-timeline", "Other chat before linking"));
        break;
      case "ownerfirst":
        await wait("owner_first_compose", () => visible("compose-input") && !field("compose-input").disabled);
        set("compose-input", "Started on Android");
        click("#btn-send-message");
        await wait("owner_first_receipt", () => ownerReceipt("Started on Android"));
        break;
      case "ownerpair":
        await wait("owner_first_message", () => contains("message-timeline", "Before linking"));
        click("#vault-status-pill");
        await wait("owner_devices", () => visible("link-owner"));
        click("#link-owner > summary");
        await wait("owner_enroll", () => contains("link-roster-label", "0 of 16"));
        set("link-owner-request", data.request);
        set("link-owner-device", data.key);
        if (field("link-owner-groups").textContent !== data.key.match(/.{8}/g).join(" ")) throw new Error();
        pass("link-owner-password");
        click("#link-approve button");
        await wait("owner_enrolled", () => contains("link-owner-status", "Approved.") &&
          contains("link-roster", data.key) && field("link-approval-code").value);
        reply.proof = field("link-approval-code").value;
        reply.account = field("link-owner-account").textContent;
        if (data.copied) {
          await wait("first_copy_shortcut", () => contains("link-first-copy", "Choose contacts without texts"));
          tap(field("link-first-copy"), "Choose contacts without texts");
          await wait("owner_names", () => visible("history-names-search") &&
            field("history-device").value === data.key && field("history-contact").value === "contacts-only");
          if (field("history-choices").querySelector("input:checked") || field("history-request").value ||
              field("history-owner-pass").value) throw new Error();
        }
        break;
      case "ownernew": {
        if (!data.nextContact) {
          let container = field("link-first-copy");
          if (!data.initial) {
            click("#link-roster button");
            await wait("manage_new_link", () => visible("link-device-setup") &&
              field("link-revoke-id").textContent === data.key);
            container = field("link-device-setup");
          }
          await wait("owner_new_messages", () => container.textContent.includes("Set up new messages only"));
          tap(container, "Set up new messages only");
          await wait("owner_local_review", () => visible("device-text-select") &&
            field("device-text-action").value === "review_chat_approvals_inbox");
          if (field("link-approval-code").value || field("device-text-select").value ||
              field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        }
        // After reopening, deliberately list the other chat first. The
        // owner must be able to follow the order of the phone's requests.
        let primary = data.groupPeer && !data.initial ? data.groupPeer : data.peer;
        if (data.groupPeer && data.initial) {
          stage = "owner_choose_chats";
          const picker = field("device-text-chat-picker");
          picker.querySelector("summary").click();
          chooseCopiedPair(picker, data.groupPeer);
          primary = field("device-text-select").value;
          reply.contactIds = [primary, ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), b => b.value)];
          if (picker.children.length || field("device-text-pass").value || field("device-text-consent").checked)
            throw new Error();
        } else set("device-text-select", primary);
        if (!contains("device-text-help", data.key)) throw new Error();
        if (data.groupPeer && !data.initial) {
          const choices = [...field("device-text-choices").querySelectorAll("input")];
          if (choices.some(box => box.checked)) throw new Error();
          choices.find(box => box.value === data.peer).click();
        }
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        const view = field("device-text-messages");
        if (data.mixed) {
          await wait("owner_mixed", () => contains("device-text-messages", "Review the remaining chat") &&
            !field("device-text-submit").disabled);
          const rows = [...view.querySelectorAll("article")];
          if (view.querySelector("canvas") || rows.length !== 2 || !contains("device-text-messages", data.key) ||
              rows[0].querySelector("code").textContent !== data.groupPeer || !rows[0].textContent.includes("Already approved") ||
              rows[1].querySelector("code").textContent !== data.peer) throw new Error();
          tap(view, "Review the remaining chat");
          primary = field("device-text-select").value;
          if (primary !== data.peer || field("device-text-choices").children.length ||
              field("device-text-pass").value || field("device-text-consent").checked || view.children.length) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
        }
        const grouped = data.groupPeer && !data.mixed;
        await wait("owner_codes", () => (grouped ? contains("device-text-messages", data.key)
          : view.querySelector("article code")?.textContent === data.key) &&
          view.querySelector(".contact-router") && !field("device-text-submit").disabled);
        const contact = view.querySelector("details:not(.contact-router)");
        const router = view.querySelector(".contact-router");
        if (view.querySelectorAll("article").length !== (grouped ? 0 : 1) || view.querySelector("code").textContent !== primary ||
            router.open || contact.open) throw new Error();
        if (grouped) {
          const picker = view.querySelector("label select");
          if (picker.options.length !== 2 || picker.value !== primary) throw new Error();
          if (!data.initial) {
            picker.value = data.peer;
            picker.dispatchEvent(new Event("change", {bubbles:true}));
            if (picker.value !== data.peer || view.querySelector("label + code").textContent !== data.peer) throw new Error();
          }
        }
        if (data.initial) {
          contact.querySelector("summary").click();
          await wait("owner_contact_qr", () => contact.querySelector("canvas").width > 0 &&
            contact.querySelector("canvas").height === contact.querySelector("canvas").width);
          reply.contactImage = contact.querySelector("canvas").toDataURL().split(",")[1];
        }
        const lab = "Use lab router for approval";
        stage = "owner_lab_approval";
        if (contains("device-text-messages", lab) !== data.labPair) throw new Error();
        if (data.labPair) {
          if (router.open || router.querySelector("code").textContent) throw new Error();
          if (data.initial) break;
          tap(view, lab);
        } else {
          router.querySelector("summary").click();
          await wait("owner_router_qr", () => !contact.open && router.querySelector("code").textContent === data.router);
          if (data.initial) {
            reply.routerImage = router.querySelector("canvas").toDataURL().split(",")[1];
            break;
          }
          tap(router, "Use this router for approval");
        }
        await wait("owner_new_approval", () => visible("link-scan-inbox-request"));
        if (field("device-text-action").value !== "send_approval_inbox" ||
            field("device-text-select").value !== data.peer || field("device-text-key").value !== data.key ||
            field("device-text-router").value !== data.router || field("device-text-input").value ||
            field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        set("device-text-duration", "preview");
        pass("device-text-pass");
        click("#device-text-consent");
        break;
      }
      case "ownercopy":
      case "ownermanager":
        click("#vault-status-pill");
        await wait("original_settings", () => visible("link-owner"));
        click("#link-owner > summary");
        await wait("original_roster", () => contains("link-roster", data.key));
        if (data.step === "ownermanager") break;
      case "ownershare":
      case "ownerinbox": {
        const share = data.step === "ownershare";
        await wait("owner_inbox", () => visible("device-text-title") &&
          contains("device-text-title", "Approve a linked inbox"));
        if (data.copied || data.privateRenewal) {
          click("#link-roster button");
          const setup = field("link-device-setup");
          await wait("manage_linked_phone", () => visible("link-device-setup") &&
            field("link-revoke-id").textContent === data.key);
          if (data.step === "ownercopy") {
            tap(setup, "Choose contacts without texts");
            await wait("manage_copy", () => visible("link-scan-update-request") &&
              field("history-device").value === data.key && field("history-contact").value === "contacts-only");
            if (field("history-choices").querySelector("input:checked") || field("history-request").value ||
                field("history-owner-pass").value) throw new Error();
            stage = "owner_filter_names";
            const boxes = [...field("history-choices").querySelectorAll("input")];
            if (boxes.length !== data.copied.length) throw new Error();
            for (const id of data.copied) {
              set("history-names-search", id);
              const box = boxes.find(item => item.value === id);
              if (!box?.getClientRects().length || box.closest("label").querySelector("code").textContent !== id)
                throw new Error();
              if (!box.checked) box.click();
            }
            set("history-names-search", "no matching contact");
            if (boxes.some(box => !box.checked || !box.getClientRects().length) ||
                !contains("history-names-count", "5 of 16 selected")) throw new Error();
            click("#history-names-review");
            if (field("history-names-review").getAttribute("aria-pressed") !== "true") throw new Error();
            pass("history-owner-pass");
            break;
          }
          click("#link-device-setup summary");
          stage = "owner_private_contact";
          const search = setup.querySelector('input[type="search"]');
          const picker = setup.querySelector("select");
          if (data.privateRenewal) {
            if (search || picker.options.length !== 3) throw new Error();
          } else {
            search.value = data.peer;
            search.dispatchEvent(new Event("input", {bubbles:true}));
            if (picker.options.length !== 2) throw new Error();
          }
          if (picker.value) throw new Error();
          picker.value = data.peer;
          picker.dispatchEvent(new Event("change", {bubbles:true}));
          if (setup.querySelector("code").textContent !== data.peer) throw new Error();
          tap(setup, "Review private request");
          if (data.privateRenewal) {
            await wait("owner_renewal_picker", () => field("device-text-action").value === "send_approval_inbox" &&
              field("device-text-select").value === data.peer && field("device-text-key").value === data.key);
            set("device-text-router", data.router);
            set("device-text-duration", "one_day");
            await wait("owner_renewal_scanner", () => visible("link-scan-inbox-request") && !field("device-text-input").value);
            break;
          }
        } else if (share) {
          const shortcut = [...field("link-first-copy").querySelectorAll("button")]
            .find(button => button.textContent === "Review sync for this device");
          if (!shortcut || field("link-first-copy").querySelector("code")?.textContent !== data.key) throw new Error();
          shortcut.click();
        } else click("#device-text-title");
        await wait("owner_picker", () => field("device-text-select").options.length === (data.copied?.length ?? (data.other ? 2 : 1)) + 1 &&
          field("device-text-action").value === (share ? "review_device_history" : data.copied ? "send_approval_inbox" : "approve_inbox") &&
          Array.from(field("device-text-action").options).filter(item => !item.hidden).map(item => item.value).join(",") ===
            "approve_inbox,review_approvals_inbox,review_chat_approvals_inbox,review_destinations_inbox,review_history,review_device_history,stop_history,share_history,send_approval_inbox,accept_inbox,deliver_inbox,replace_inbox,review_device_inbox,review_inbox");
        if (share) {
          stage = "owner_review_device";
          if (field("device-text-key").value !== data.key || field("device-text-select").value ||
              visible("device-text-router") || field("device-text-pass").value ||
              field("device-text-consent").checked || visible("link-owner-result")) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          const view = field("device-text-messages");
          await wait("owner_no_history", () => contains("device-text-status", "No ongoing history sharing") &&
            view.querySelector("select") && !field("device-text-submit").disabled);
          const options = view.querySelector("select");
          options.value = data.peer;
          options.dispatchEvent(new Event("change", {bubbles:true}));
          if (view.querySelector("code")?.textContent !== data.peer) throw new Error();
          view.querySelector("button").click();
          if (field("device-text-action").value !== "share_history" || field("device-text-pass").value) throw new Error();
        } else if (data.copied) {
          if (field("device-text-pass").value || field("device-text-input").value || field("device-text-router").value ||
              field("link-device-setup").children.length) throw new Error();
        } else if (data.step === "ownercopy" || (data.scan && data.routed)) {
          set("device-text-action", "review_chat_approvals_inbox");
          set("device-text-select", data.peer);
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          const row = () => field("device-text-messages").querySelector("article");
          await wait("owner_private_review", () => !field("device-text-submit").disabled &&
            row()?.querySelector("code")?.textContent === data.key &&
            row().querySelector("button")?.textContent === "Use private inbox request");
          if (data.step === "ownercopy") {
            [...row().querySelectorAll("button")].find(b => b.textContent === "Copy contact without texts").click();
            await wait("owner_copy_contact", () => visible("link-scan-update-request") &&
              field("history-device").value === data.key && field("history-contact").value === "contacts-only");
            const selected = field("history-choices").querySelectorAll("input:checked");
            if (selected.length !== 1 || selected[0].value !== data.peer ||
                field("history-request").value || field("history-owner-pass").value) throw new Error();
            if (data.other) {
              const extra = field("history-choices").querySelector("input:not(:checked)");
              if (extra?.value !== data.other) throw new Error();
              if (!data.copyOne) extra.click();
            }
            pass("history-owner-pass");
            break;
          }
          row().querySelector("button").click();
          if (field("device-text-action").value !== "send_approval_inbox" ||
              field("device-text-pass").value || field("device-text-input").value ||
              field("device-text-router").value) throw new Error();
        } else {
          if (data.routed) set("device-text-action", "send_approval_inbox");
          set("device-text-select", data.peer);
          click("#device-text-approved > summary");
          click("#device-text-approved-list button");
        }
        if (field("device-text-key").value !== data.key || field("device-text-select").value !== data.peer ||
            field("device-text-consent").checked) throw new Error();
        await wait("owner_saved_pin", () => visible("device-text-connected") &&
          field("device-text-router-options").querySelector("code")?.textContent === data.router);
        click("#device-text-connected > summary");
        click("#device-text-router-options button");
        if (field("device-text-router").value !== data.router || field("device-text-consent").checked) throw new Error();
        if (share) {
          if (visible("device-text-duration") || visible("device-text-others") !== !!data.other ||
              !contains("device-text-help", "one verified chat")) throw new Error();
          if (data.other) {
            stage = "owner_other_choice";
            const boxes = field("device-text-choices").querySelectorAll("input");
            if (boxes.length !== 1 || boxes[0].value !== data.other || boxes[0].checked) throw new Error();
            pass("device-text-pass");
            click("#device-text-consent");
            boxes[0].click();
            if (field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
          }
        } else set("device-text-duration", "preview");
        if (data.scan) {
          stage = "owner_scan_ready";
          if (visible("link-scan-share-request") !== share || visible("link-scan-inbox-request") === share ||
              field("device-text-input").value) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          break;
        }
        set("device-text-input", data.request);
        // A paste and a native scan must both require fresh confirmation.
      }
      case "ownerinboxqr":
      case "ownerhistoryqr": {
        const share = data.step === "ownershare" || data.step === "ownerhistoryqr";
        if (data.step === "ownerhistoryqr" || data.step === "ownerinboxqr") {
          await wait(share ? "owner_history_scan" : "owner_inbox_scan", () => data.scanned && field("device-text-input").value === data.expected &&
            contains("device-text-status", "Request scanned."));
        }
        stage = "owner_fresh_consent";
        if (field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        const selected = field("device-text-choices").querySelectorAll("input:checked");
        if (data.other ? selected.length !== 1 || selected[0].value !== data.other : selected.length) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        stage = "owner_confirm";
        if (!field("device-text-submit").form.checkValidity() ||
            field("device-text-submit").disabled || !field("device-text-consent").checked ||
            field("device-text-input").value !== (data.scanned ? data.expected : data.request) ||
            field("device-text-router").value !== data.router ||
            field("device-text-key").value !== data.key || field("device-text-select").value !== data.peer) throw new Error();
        click("#device-text-submit");
        await wait("owner_submit", () => !field("device-text-pass").value);
        await wait("owner_response", () => !field("device-text-submit").disabled);
        if (share) {
          stage = "owner_history_copy";
          if (!contains("device-text-status", data.other ? "Sharing enabled for 2 conversations" : "Sharing enabled.") ||
              !visible("device-text-code")) throw new Error();
          reply.copy = field("device-text-code").value;
          if (!reply.copy.startsWith("WBG-HISTORY-COPY-2:")) throw new Error();
        } else if (data.routed) {
          stage = contains("device-text-status", "Could not send to the contact") ? "owner_approval_unsent" :
            contains("device-text-status", "changed or disconnected") ? "owner_pin_changed" :
            contains("device-text-status", "Check the IDs") ? "owner_rejected" : "owner_approval_delivery";
          if (!contains("device-text-status", "Delivery unconfirmed")) throw new Error();
          stage = "owner_approval_code";
          if (!visible("device-text-code")) throw new Error();
          if (data.pairedProfiles && !data.labPair) {
            const invitation = field("device-text-router-qr").querySelector("details");
            if (!invitation || invitation.open) throw new Error();
            invitation.querySelector("summary").click();
            await wait("approved_router", () => invitation.querySelector("code").textContent === data.router);
            reply.routerImage = invitation.querySelector("canvas").toDataURL().split(",")[1];
          }
        } else {
          stage = contains("device-text-status", "changed or disconnected") ? "owner_pin_changed" :
            contains("device-text-status", "Check the IDs") ? "owner_rejected" :
            field("device-text-code").value ? "owner_code_hidden" : "owner_no_code";
          if (!visible("device-text-code") || !field("device-text-code").value) throw new Error();
          reply.approval = field("device-text-code").value;
        }
        stage = "owner_cleared";
        if (field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        break;
      }
      case "ownernext": {
        stage = "next_approval";
        const row = field("device-text-messages").querySelector("article");
        const select = row.querySelector("select");
        const review = row.querySelector("button");
        if (data.groupQr) {
          if (select || field("device-text-messages").querySelectorAll("article").length !== 1 ||
              !review.textContent.startsWith("Review request for ")) throw new Error();
        } else {
          if (select.value || !review.disabled || review.textContent !== "Review another request") throw new Error();
          select.value = data.peer;
          select.dispatchEvent(new Event("change", {bubbles:true}));
        }
        if (review.disabled || row.querySelector("code").textContent !== data.peer || !field("device-text-code").value) throw new Error();
        review.click();
        if (field("device-text-select").value !== data.peer || field("device-text-key").value !== data.key ||
            field("device-text-router").value !== data.router || field("device-text-action").value !== "send_approval_inbox" ||
            field("device-text-code").value || field("device-text-input").value || field("device-text-pass").value ||
            field("device-text-consent").checked || !visible("link-scan-inbox-request")) throw new Error();
        break;
      }
      case "ownerreview":
        stage = "owner_manage";
        click("#link-roster button");
        if (!visible("link-inbox-approvals") || !visible("link-inbox-requests") ||
            !visible("link-shared-chats") || !visible("link-update-list")) throw new Error();
        click("#link-inbox-approvals");
        await reviewOwnerAccess(false);
        if (data.retryRequest) {
          stage = "owner_missed_approval";
          const view = field("device-text-messages");
          const summary = [...view.querySelectorAll("summary")]
            .find(node => node.textContent === "Contact missed an approval");
          summary.click();
          const form = summary.parentNode;
          const picker = form.querySelector("select");
          if (picker.value || !form.querySelector("button").disabled) throw new Error();
          picker.value = data.peer;
          picker.dispatchEvent(new Event("change", {bubbles:true}));
          if (form.querySelector("code").textContent !== data.peer) throw new Error();
          tap(form, "Reopen approval form");
          stage = "owner_retry_selection";
          if (field("device-text-action").value !== "send_approval_inbox" ||
              field("device-text-select").value !== data.peer || field("device-text-key").value !== data.key ||
              !contains("device-text-status", "15 minutes") || field("device-text-consent").checked ||
              ["router", "input", "code", "pass"].some(id => field("device-text-" + id).value)) throw new Error();
          await wait("owner_retry_router", () => visible("device-text-connected") &&
            field("device-text-router-options").querySelector("code")?.textContent === data.router);
          click("#device-text-connected > summary");
          click("#device-text-router-options button");
          set("device-text-duration", "preview");
          set("device-text-input", data.retryRequest);
          if (field("device-text-router").value !== data.router || field("device-text-consent").checked) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("owner_retry_response", () => !field("device-text-submit").disabled &&
            !field("device-text-pass").value && !field("device-text-consent").checked);
          if (!contains("device-text-status", "Delivery unconfirmed") || !visible("device-text-code")) throw new Error();
        }
        if (data.searchQr) {
          stage = "approved_search_selection";
          const view = field("device-text-messages");
          const picker = [...view.querySelectorAll("summary")]
            .find(node => node.textContent === "Find approved chats on the linked phone");
          picker.click();
          const boxes = [...picker.parentNode.querySelectorAll('input[type="checkbox"]')];
          const ids = boxes.map(box => box.value);
          if (ids.length !== 2 || !ids.includes(data.peer) || !ids.includes(data.other) ||
              boxes.some(box => box.checked) || view.querySelector("canvas")) throw new Error();
          for (const box of boxes) box.click();
          tap(picker.parentNode, "Review 2 chats");
          if (field("device-text-submit").textContent !== "Prepare search QR" ||
              field("device-text-pass").value || field("device-text-consent").checked ||
              view.querySelector("code")?.textContent !== data.key || view.querySelector("canvas")) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("approved_search_review", () => contains("device-text-messages", "Show search QR"));
          const code = view.querySelector("details");
          if (code.open || field("device-text-pass").value || field("device-text-consent").checked ||
              field("device-text-code").value || field("device-text-router").value) throw new Error();
          code.querySelector("summary").click();
          const canvas = code.querySelector("canvas");
          await wait("approved_search_image", () => canvas.width > 0 && canvas.width === canvas.height);
          reply.contactImage = canvas.toDataURL().split(",")[1];
          reply.contactIds = ids;
        }
        break;
      case "ownerreopen": {
        await wait("owner_reopen", () => visible("gate-unlock-passphrase"));
        pass("gate-unlock-passphrase");
        click("#gate-unlock-button");
        await wait("owner_restored", () => field("contacts-list").querySelector("button .trust-verified"));
        [...field("contacts-list").querySelectorAll("button.nav-item")].find(row => row.textContent.includes("diver")).click();
        await wait("owner_saved_chat", () => contains("message-timeline", "Before linking"));
        stage = "owner_reconnect";
        const deadline = performance.now() + 15000;
        for (;;) {
          const status = await fetch("/api/v1/status", {headers:{"X-Wbg-Ui-Request":"1"}});
          if (!status.ok) throw new Error();
          if ((await status.json()).relay_connections?.restore_targets?.includes(data.router)) break;
          if (performance.now() >= deadline) throw new Error();
          await new Promise(resolve => setTimeout(resolve, 400));
        }
        break;
      }
      case "ownermesh": {
        click("#btn-rail-mesh");
        await wait("owner_router_codes", () => visible("mesh-router-codes") && visible("mesh-scan-router"));
        const codes = field("mesh-router-codes").querySelectorAll("details");
        if (codes.length !== 1 || codes[0].open || codes[0].querySelector("code").textContent ||
            field("mesh-peer-addr").value) throw new Error();
        const panel = codes[0];
        panel.querySelector("summary").click();
        await wait("owner_router_qr", () => panel.querySelector("code").textContent === data.router);
        reply.routerImage = panel.querySelector("canvas").toDataURL().split(",")[1];
        panel.querySelector("summary").click();
        await wait("owner_qr_clear", () => !panel.querySelector("canvas").width &&
          !panel.querySelector("code").textContent);
        break;
      }
      case "ownerrouter": {
        await wait("owner_scan_review", () => data.scanned &&
          field("mesh-peer-pin-note").querySelector("code")?.textContent === data.router);
        if (visible("mesh-scan-router") || field("mesh-peer-submit").disabled ||
            field("mesh-peer-addr").value !== data.router.split("#")[0]) throw new Error();
        // Already connected. Close review without submitting a second connection.
        click("#modal-mesh [data-close-modal]");
        await wait("owner_scan_clear", () => !visible("modal-mesh") && !field("mesh-peer-addr").value &&
          !field("mesh-peer-pin-note").textContent && !field("mesh-router-codes").children.length);
        break;
      }
      case "ownercatchup": {
        const chooseChat = alias => {
          if (visible("btn-phone-chats")) click("#btn-phone-chats");
          const rows = [...field("contacts-list").querySelectorAll("button.nav-item")];
          rows.find(row => row.querySelector(".nav-item-title")?.textContent === alias).click();
        };
        if (data.second) chooseChat("sailor");
        // The ordinary outbox can back off for up to 30 seconds. Start
        // this window only after reconnecting to the original pinned router.
        const rows = () => Array.from(field("message-timeline").querySelectorAll(".msg-body"));
        const incoming = data.second ? "Second chat while offline" : "While Android was stopped";
        const renewed = data.second ? "Second inbox renewed" : "After renewal";
        const outgoing = data.second ? "Second Android reply" : data.pairedProfiles ? "Reply from linked Android" : "Reply from Linux";
        const earlier = data.second ? "Other chat before linking" : "Before linking";
        const deadline = performance.now() + 35000;
        for (;;) {
          const texts = rows().map(e => e.textContent);
          const received = texts.includes(incoming), replied = texts.includes(outgoing);
          if (received && replied && (!data.privateRenewal || texts.includes(renewed))) break;
          stage = received ? "owner_missing_reply" : replied ? "owner_missing_dm" : "owner_missing_both";
          if (performance.now() >= deadline) throw new Error();
          await new Promise(resolve => setTimeout(resolve, 150));
        }
        stage = "owner_duplicates";
        const texts = rows().map(e => e.textContent);
        if (texts.length !== (data.privateRenewal ? 5 : 4) || new Set(texts).size !== texts.length ||
            !texts.includes(earlier) || !texts.includes("Started on Android")) throw new Error();
        stage = "owner_attribution";
        for (const row of rows()) {
          if (row.closest(".msg-card").textContent.includes("Sent from a linked device") !==
              (row.textContent === outgoing)) throw new Error();
        }
        if (data.second) {
          chooseChat("diver");
          await wait("owner_first_chat", () => contains("message-timeline", "Before linking"));
          break;
        }
        stage = "owner_compose";
        if (!visible("compose-input") || field("compose-input").disabled) throw new Error();
        set("compose-input", "Back on Android");
        click("#btn-send-message");
        break;
      }
      case "ownerdone": {
        await wait("owner_receipt", () => ownerReceipt("Back on Android"));
        stage = "owner_continued";
        const rows = Array.from(field("message-timeline").querySelectorAll(".msg-body"));
        if (rows.length !== (data.privateRenewal ? 6 : 5) || new Set(rows.map(row => row.textContent)).size !== rows.length ||
            !rows.some(row => row.textContent === "Back on Android" &&
              !row.closest(".msg-card").textContent.includes("Sent from a linked device"))) throw new Error();
        if (field("btn-toggle-inspector").getAttribute("aria-expanded") !== "true") click("#btn-toggle-inspector");
        click("#tab-btn-security");
        const mine = () => [...field("dm-device-review").querySelectorAll("button")]
          .find(button => button.textContent === "My devices");
        await wait("owner_chat_review", () => visible("dm-device-review") && mine());
        mine().click();
        await reviewOwnerAccess(true);
        break;
      }
      case "ownersync": {
        set("device-text-action", "review_history");
        set("device-text-select", data.peer);
        if (field("device-text-key").value || field("device-text-router").value ||
            field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        const list = field("device-text-messages");
        await wait("owner_shared_chat", () => contains("device-text-messages", "History shared") &&
          list.querySelector("article button") && !field("device-text-submit").disabled);
        if (list.querySelectorAll("article").length !== 1 || list.querySelector("code").textContent !== data.key ||
            list.querySelector("button").textContent !== "Review withdrawal") throw new Error();
        stage = "owner_no_signed_pull";
        if (!contains("device-text-messages", "Sync requested")) throw new Error();
        break;
      }
      case "ownerunshare": {
        const list = field("device-text-messages");
        if (field("device-text-action").value !== "review_history" ||
            list.querySelector("code")?.textContent !== data.key || field("device-text-select").value !== data.peer)
          throw new Error();
        list.querySelector("button").click();
        stage = "owner_unshare_selection";
        if (field("device-text-action").value !== "stop_history" || field("device-text-key").value !== data.key ||
            field("device-text-select").value !== data.peer || field("device-text-pass").value ||
            field("device-text-consent").checked || visible("device-text-router")) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("owner_unshared", () => contains("device-text-status", "Stopped sharing history") &&
          !field("device-text-submit").disabled);
        set("device-text-action", "review_chat_approvals_inbox");
        await reviewOwnerAccess(true);
        break;
      }
      case "ownerwithdraw": {
        await wait("owner_linked", () => contains("link-roster", data.key));
        click("#link-roster button");
        if (field("link-revoke-id").textContent !== data.key || field("link-revoke-password").value) throw new Error();
        pass("link-revoke-password");
        click("#link-revoke-submit");
        await wait("owner_withdrawn", () => contains("link-revoked", data.key) &&
          !field("link-roster").children.length && contains("link-owner-status", "Revoked on this account"));
        // Refresh only the local status. Never repeat the withdrawal.
        let nextRefresh = 0;
        await wait("owner_notice_receipt", () => {
          if (contains("link-revoked", "No contact notices pending here.")) return true;
          if (performance.now() >= nextRefresh && !field("link-notice-refresh").disabled) {
            click("#link-notice-refresh");
            nextRefresh = performance.now() + 1000;
          }
          return false;
        }, 26000);
        break;
      }
      case "ownerforward":
      case "owneraccept":
      case "owneracceptid":
      case "ownerrenew":
      case "ownerretry": {
        const renew = data.step === "ownerrenew", retry = data.step === "ownerretry";
        const forward = data.step === "ownerforward";
        const byDevice = forward && !!data.other;
        const byDelivery = retry && data.byDelivery;
        const fromResult = retry && data.fromResult;
        const review = !byDelivery && (forward || retry || data.routed);
        const scannedApproval = data.scanned && data.step !== "owneracceptid";
        if (fromResult) {
          stage = "peer_window_expiry";
          const result = field("device-text-reply-here");
          if (data.confirmation) {
            if (!result.textContent.includes("delivery window ended") ||
                !visible("device-text-output") || !field("device-text-code").value) throw new Error();
            tap(result, "Check for missed confirmation");
          } else if (!contains("device-text-status", "delivery window ended")) throw new Error();
          stage = "peer_result_target";
          if (field("device-text-action").value !== "review_inbox" || field("device-text-select").value !== data.peer ||
              field("device-text-help").querySelector("code")?.textContent !== data.key ||
              field("device-text-router").value !== data.router || field("device-text-code").value ||
              field("device-text-input").value || field("device-text-messages").children.length) throw new Error();
        } else if (data.step === "owneracceptid") {
          await wait("peer_device_id_scan", () => data.scanned && field("device-text-key").value === data.key &&
            contains("device-text-status", "Compare all eight groups"));
          if (field("device-text-action").value !== "accept_inbox" || field("device-text-select").value !== data.peer ||
              field("device-text-input").value || field("device-text-router").value) throw new Error();
        } else if (scannedApproval) {
          await wait("peer_approval_scan", () => contains("device-text-status", "Approval scanned.") &&
            field("device-text-input").value === data.expected);
          stage = "peer_approval_selection";
          if (review || retry || field("device-text-action").value !== (renew ? "deliver_inbox" : "accept_inbox") ||
              field("device-text-duration").value !== (renew ? "one_day" : "preview")) throw new Error();
          stage = "peer_approval_fresh_consent";
        } else if (byDelivery) {
          const row = await reviewDeliveryDevice();
          const label = data.confirmation ? "Review confirmation retry" : "Review setup retry";
          const buttons = [...row.querySelectorAll("button")].filter(item => item.textContent.endsWith(" retry"));
          stage = row.textContent.includes("has no receipt") ? "peer_retry_unavailable" : "peer_no_retry";
          if (!buttons.length) throw new Error();
          stage = "peer_retry_label";
          if (buttons.length !== 1 || buttons[0].textContent !== label) throw new Error();
          buttons[0].click();
          const action = data.confirmation ? "retry_confirmation_inbox" : "retry_setup_inbox";
          stage = "peer_retry_action";
          if (field("device-text-action").value !== action) throw new Error();
          stage = "peer_retry_fields";
          if (field("device-text-router").value ||
              field("device-text-input").value || visible("device-text-duration")) throw new Error();
        } else if (byDevice) {
          stage = "owner_inbox_shortcut";
          const shortcut = field("device-text-messages").querySelector("button");
          if (shortcut?.textContent !== "Review inbox requests for this device") throw new Error();
          shortcut.click();
          if (field("device-text-action").value !== "review_device_inbox" ||
              field("device-text-key").value !== data.key || field("device-text-router").value !== data.router ||
              field("device-text-select").value || field("device-text-code").value) throw new Error();
        } else if (renew && !review) {
          stage = "peer_review_renewal";
          const button = [...field("device-text-messages").querySelectorAll("article button")]
            .find(item => item.textContent === "Review renewal");
          button.click();
          if (field("device-text-action").value !== "deliver_inbox" ||
              field("device-text-select").value !== data.peer || field("device-text-key").value !== data.key ||
              field("device-text-router").value || field("device-text-input").value) throw new Error();
        } else {
          if (retry) {
            click("#vault-status-pill");
            await wait("peer_vault", () => visible("link-owner"));
            if (!field("link-owner").open) click("#link-owner > summary");
          }
          await wait("peer_accept_form", () => visible("device-text-title"));
          if (!field("device-text").open) click("#device-text-title");
          const action = review ? "review_inbox" : "accept_inbox";
          await wait("peer_accept_option", () => Array.from(field("device-text-action").options)
            .some(item => item.value === action));
          set("device-text-action", action);
          set("device-text-select", data.peer);
          if (field("device-text-key").value) throw new Error();
          if (data.prepareDevice) {
            stage = "peer_device_id_ready";
            if (review || !visible("link-scan-inbox-device") || field("device-text-input").value ||
                field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
            pass("device-text-pass");
            click("#device-text-consent");
            break;
          }
          if (!review) set("device-text-key", data.key);
        }
        if (visible("device-text-approved") !== byDevice || field("device-text-pass").value ||
            field("device-text-consent").checked) throw new Error();
        if (!byDevice && !scannedApproval && !fromResult) {
          await wait("peer_saved_pin", () => visible("device-text-connected") &&
            field("device-text-router-options").querySelector("code")?.textContent === data.router);
          click("#device-text-connected > summary");
          click("#device-text-router-options button");
        }
        if (review) {
          if (visible("device-text-input") || visible("device-text-key") !== byDevice ||
              visible("device-text-duration")) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait(retry ? "peer_missed_attempt" : "peer_received_approval", () => {
            if (field("device-text-submit").disabled) return false;
            const count = field("device-text-messages").querySelectorAll("article").length;
            if (count === (byDevice ? 2 : 1)) return true;
            stage = count ? "peer_multiple_rows"
              : contains("device-text-status", "No requests or retries") ? "peer_no_approval"
              : contains("device-text-status", "Could not review") ? "peer_review_rejected"
              : contains("device-text-status", "changed or disconnected") ? "peer_pin_changed"
              : "peer_empty_review";
            return false;
          });
          stage = "peer_review_ids";
          const rows = [...field("device-text-messages").querySelectorAll("article")];
          const row = rows.find(item => item.querySelector("code")?.textContent === data.peer);
          if (byDevice && !rows.some(item => item.querySelector("code")?.textContent === data.other &&
              item.querySelectorAll("code")[1]?.textContent === data.key)) throw new Error();
          const ids = [...row.querySelectorAll("code")].map(item => item.textContent);
          if (ids.length !== 2 || ids[0] !== data.peer || ids[1] !== data.key ||
              row.querySelector("button").textContent !== (retry ? "Review retry" : "Review this device")) throw new Error();
          row.querySelector("button").click();
          stage = retry ? "peer_retry_selection" : "peer_review_selection";
          const picked = retry ? (data.confirmation ? "retry_confirmation_inbox" : "retry_setup_inbox")
            : forward ? "forward_request_inbox" : (renew ? "accept_received_inbox" : "accept_request_inbox");
          if (field("device-text-action").value !== picked || field("device-text-pass").value ||
              field("device-text-input").value || visible("device-text-duration") === retry ||
              field("device-text-consent").checked) throw new Error();
          if (!retry) set("device-text-duration", renew ? "one_day" : "preview");
        } else if (!byDelivery && !scannedApproval) {
          set("device-text-duration", renew ? "one_day" : "preview");
          if (data.prepareApproval) {
            stage = "peer_approval_ready";
            if (!visible("link-scan-inbox-approval") || visible("link-scan-inbox-request") ||
                field("device-text-input").value || field("device-text-router").value !== data.router) throw new Error();
            // A scan must clear both fields before the approval is accepted.
            pass("device-text-pass");
            click("#device-text-consent");
            break;
          }
          set("device-text-input", data.approval);
        }
        if (field("device-text-select").value !== data.peer || field("device-text-key").value !== data.key ||
            field("device-text-router").value !== data.router || field("device-text-consent").checked) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        if (forward) {
          await wait("owner_forwarded", () => contains("device-text-status", "Delivery unconfirmed") &&
            !field("device-text-pass").value && !field("device-text-consent").checked);
          if (byDevice) {
            stage = "owner_remaining_request";
            const remaining = field("device-text-reply-here").querySelector("button");
            if (remaining?.textContent !== "Review remaining requests") throw new Error();
            remaining.click();
            const rows = field("device-text-messages").querySelectorAll("article");
            if (rows.length !== 1 || rows[0].querySelector("code")?.textContent !== data.other ||
                field("device-text-key").value !== data.key || field("device-text-consent").checked ||
                field("device-text-pass").value || field("device-text-code").value) throw new Error();
            // Leave the other request unapproved. The next by-device
            // approval review must still show just the first contact.
          }
          break;
        }
        const status = retry ? "retry queued until" : renew ? "Renewal accepted" : "Inbox accepted";
        await wait(retry ? "peer_retried" : renew ? "peer_renewed" : "peer_accepted", () => {
          if (retry && !field("device-text-submit").disabled) {
            stage = contains("device-text-status", "changed or disconnected") ? "peer_retry_router"
              : contains("device-text-status", "Could not confirm") ? "peer_retry_rejected"
              : field("device-text-pass").value ? "peer_retry_not_submitted" : "peer_retry_result";
          }
          return contains("device-text-status", status) && !field("device-text-pass").value &&
            !field("device-text-consent").checked;
        });
        if (data.fromResult && !retry) {
          stage = "peer_window";
          const result = field("device-text-reply-here");
          const notice = result.querySelector('[role="status"]')?.textContent;
          if (!notice?.includes(renew ? "Confirmation window ends at" : "Setup window ends at") ||
              !notice.includes(renew ? "Check for confirmation" : "Receive only")) throw new Error();
          // Check the active setup deadline before it expires. Leave the
          // private renewal fallback visible until the second window ends.
          if (!renew) {
            tap(result, "Check for missed setup");
            if (field("device-text-pass").value || field("device-text-consent").checked ||
                field("device-text-router").value !== data.router || field("device-text-select").value !== data.peer ||
                field("device-text-help").querySelector("code")?.textContent !== data.key) throw new Error();
            pass("device-text-pass");
            click("#device-text-consent");
            click("#device-text-submit");
            await wait("peer_window_check", () => contains("device-text-status", "Setup window ends at"));
            if (field("device-text-status").textContent !== notice ||
                field("device-text-messages").children.length) throw new Error();
          }
          break;
        }
        click("#modal-vault [data-close-modal]");
        if (field("btn-toggle-inspector").getAttribute("aria-expanded") === "true") click("#btn-close-inspector");
        break;
      }
      case "ownerpeersend": {
        await wait("peer_compose", () => visible("compose-input") && !field("compose-input").disabled);
        const message = data.renewed ? "After Android renewal" : "To the linked contact";
        set("compose-input", message);
        click("#btn-send-message");
        await wait("peer_sent", () => contains("message-timeline", message));
        break;
      }
      case "ownerpeerreply": {
        const replies = () => [...field("message-timeline").querySelectorAll(".msg-body")]
          .filter(row => row.textContent === (data.renewed ? "Reply after Android renewal" : "From the linked contact"));
        await wait("peer_reply", () => replies().length === 1);
        if (replies()[0].closest(".msg-card").textContent.includes("Sent from a linked device")) throw new Error();
        const row = await reviewDeliveryDevice();
        if ([...row.querySelectorAll("button")].some(item => item.textContent.endsWith(" retry"))) throw new Error();
        break;
      }
      case "ownerpeerstop": {
        stage = "peer_review_stop";
        click("#device-text-messages article button");
        if (field("device-text-pass").value || field("device-text-consent").checked ||
            !contains("device-text-messages", data.key) || field("device-text-select").value !== data.peer ||
            !contains("device-text-submit", "Stop delivery to this device")) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("peer_stopped", () => contains("device-text-status", "Delivery stopped"));
        set("device-text-action", "review_destinations_inbox");
        set("device-text-select", data.peer);
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("peer_stopped_list", () => contains("device-text-status", "No active linked devices") &&
          !field("device-text-messages").querySelector("article"));
        click("#modal-vault [data-close-modal]");
        click("#btn-close-inspector");
        await wait("peer_normal_chat", () => visible("compose-input") && !field("compose-input").disabled);
        set("compose-input", "After stopping delivery");
        click("#btn-send-message");
        await wait("peer_normal_receipt", () => ownerReceipt("After stopping delivery"));
        break;
      }
      case "ownerrequest":
        await wait("scan_request", () => data.scanned && field("link-owner-request").value === data.expected);
        if (field("link-owner-device").value || field("link-owner-password").value ||
            visible("link-device-review") || visible("link-owner-result")) throw new Error();
        break;
      case "ownerdevice": {
        await wait("scan_device", () => data.scanned && field("link-owner-device").value === data.expected);
        const check = field("link-device-checked");
        if (field("link-owner-groups").textContent !== data.key.match(/.{8}/g).join(" ") ||
            !visible("link-device-review") || !check.required || check.checked || check.checkValidity() ||
            field("link-owner-password").value || visible("link-owner-result")) throw new Error();
        click("#link-device-checked");
        pass("link-owner-password");
        click("#link-approve button");
        await wait("owner_approval", () => visible("link-owner-qr") && visible("link-first-copy") &&
          field("link-first-copy").querySelector("button") && contains("link-roster", data.key));
        if (check.checked || field("link-owner-password").value) throw new Error();
        // Discard the first code. Linux must finish using only the proof
        // recovered after the Android process has been stopped.
        break;
      }
      case "ownerfind": {
        await wait("owner_locked", () => visible("gate-unlock-passphrase"));
        if (field("gate-unlock-passphrase").value || visible("link-owner-qr")) throw new Error();
        pass("gate-unlock-passphrase");
        click("#gate-unlock-button");
        await wait("owner_unlocked", () => !visible("gate-unlock-passphrase") && visible("vault-status-pill"));
        click("#vault-status-pill");
        await wait("owner_settings", () => visible("link-owner"));
        click("#link-owner > summary");
        await wait("owner_saved_device", () => contains("link-roster", data.key) &&
          contains("link-roster-label", "1 of 16"));
        if (visible("link-owner-qr") || field("link-approval-code").value ||
            field("link-owner-request").value || field("link-owner-device").value) throw new Error();
        click("#link-find > summary");
        await wait("owner_find_scan", () => visible("link-scan-find") && !visible("link-approve"));
        break;
      }
      case "ownerrecover": {
        await wait("owner_find_match", () => data.scanned && field("link-find-input").value === data.key &&
          contains("link-find-status", "Showing 1 of 1 approvals"));
        const match = field("link-roster").querySelector("li:not(.hidden) code");
        if (match?.textContent !== data.key.match(/.{8}/g).join(" ") ||
            visible("link-management") || visible("link-approve") || visible("link-owner-qr") ||
            field("link-approval-code").value || field("link-owner-request").value ||
            field("link-owner-device").value || field("link-owner-password").value) throw new Error();
        click("#link-roster button");
        await wait("owner_recover_option", () => visible("link-reopen-review"));
        click("#link-reopen-review > summary");
        const check = field("link-reopen-checked");
        if (field("link-reopen-id").textContent !== data.key.match(/.{8}/g).join(" ") ||
            !visible("link-reopen-password") || field("link-reopen-password").value ||
            !check.required || check.checked || check.checkValidity()) throw new Error();
        click("#link-reopen-checked");
        pass("link-reopen-password");
        click("#link-reopen button");
        await wait("owner_recovered", () => visible("link-owner-qr") && visible("link-first-copy") &&
          field("link-first-copy").querySelector("button") && contains("link-roster", data.key) &&
          contains("link-roster-label", "1 of 16") && contains("link-owner-status", "Approval reopened."));
        if (check.checked || field("link-reopen-password").value) throw new Error();
        reply.proof = field("link-owner-qr").toDataURL().split(",")[1];
        click("#link-account-source > summary");
        await wait("owner_account_id", () => visible("link-account-source-qr") && !visible("link-owner-qr"));
        reply.account = field("link-account-source-qr").toDataURL().split(",")[1];
        click("#link-account-source > summary");
        // Opening the panel rebuilds the contact choices in its toggle handler.
        // A programmatic click returns before that handler runs.
        let opened = false;
        field("history-owner").addEventListener("toggle", () => { opened = true; }, {once:true});
        click("#link-first-copy button");
        await wait("owner_choice", () => opened && visible("link-scan-update-request") &&
          field("history-device").value === data.key);
        if (field("history-contact").value || field("history-request").value) throw new Error();
        click("#link-roster button");
        click("#link-update-list");
        await wait("owner_list_update", () => visible("link-scan-update-request") &&
          field("history-device").value === data.key && field("history-contact").value === "list-only");
        if (field("history-request").value || field("history-owner-pass").value ||
            field("history-full").checked || visible("history-output")) throw new Error();
        pass("history-owner-pass");
        break;
      }
      case "ownerupdate":
        await wait("scan_update", () => data.scanned && field("history-request").value === data.expected);
        stage = "copy_selection";
        if (field("history-device").value !== data.key || field("history-contact").value !== (data.peer ? "contacts-only" : "list-only") ||
            field("history-owner-pass").value || field("history-full").checked || visible("history-output")) throw new Error();
        if (data.peer) {
          const checked = [...field("history-choices").querySelectorAll("input:checked")].map(box => box.value);
          const expected = data.copied || [data.peer, data.other].filter(Boolean);
          if (checked.length !== expected.length || expected.some(id => !checked.includes(id))) throw new Error();
        }
        pass("history-owner-pass");
        click('button[value="history_export"]');
        await wait("owner_export", () => visible("history-output") &&
          contains("history-owner-status", data.peer ? "Contact names and IDs included without texts" : "Device list only"));
        reply.copy = field("history-copy").value;
        if (!reply.copy.startsWith("WBG-HISTORY-COPY-2:") || field("history-owner-pass").value) throw new Error();
        if (data.peer) {
          const codes = field("history-copy-qrs");
          const invitation = codes.querySelector(".contact-router");
          const copy = codes.querySelector("details");
          if (!invitation || invitation.open || copy === invitation) throw new Error();
          copy.querySelector("summary").click();
          // An empty canvas starts at 300 × 150. Let the first toggle
          // paint the code and close sibling panels before opening one.
          const canvas = copy.querySelector("canvas");
          await wait("show_contact_code", () => copy.open && copy.querySelector("p").textContent &&
            canvas.width > 0 && canvas.width === canvas.height);
          if (data.transfer) {
            const next = [...copy.querySelectorAll("button")].find(button => button.textContent === "Next part");
            reply.images = [canvas.toDataURL().split(",")[1]];
            while (next && !next.disabled) {
              if (reply.images.length >= 16) throw new Error();
              next.click();
              reply.images.push(canvas.toDataURL().split(",")[1]);
            }
            if (![1, 4, 16].includes(reply.images.length) || new Set(reply.images).size !== reply.images.length)
              throw new Error();
          }
          invitation.querySelector("summary").click();
          await wait("show_router_code", () => {
            if (invitation.querySelector("p").textContent.includes("unavailable")) {
              stage = "router_unavailable";
              throw new Error();
            }
            return !copy.open && invitation.querySelector("code").textContent === data.router;
          });
          reply.routerImage = invitation.querySelector("canvas").toDataURL().split(",")[1];
          if (field("history-copy").value !== reply.copy || field("history-owner-pass").value) throw new Error();
          if (data.other) {
            // Switching emulator users stops the app. Exercise the shortcut
            // before the switch, then reopen My devices for the actual scan.
            stage = "owner_batch_selection";
            const select = invitation.querySelector("select");
            const review = invitation.querySelector("button");
            if (select.value || select.options.length !== (data.copied?.length ?? 2) + 1 || !review.disabled) throw new Error();
            select.value = data.peer;
            select.dispatchEvent(new Event("change", {bubbles:true}));
            if (invitation.querySelector(":scope > div > code")?.textContent !== data.peer || review.disabled) throw new Error();
            review.click();
            await wait("owner_batch_review", () => visible("link-scan-inbox-request") &&
              field("device-text-action").value === "send_approval_inbox" && !field("history-copy").value);
            if (field("device-text-select").value !== data.peer || field("device-text-key").value !== data.key ||
                field("device-text-router").value !== data.router || field("device-text-consent").checked ||
                field("device-text-pass").value || field("device-text-input").value) throw new Error();
            break;
          }
        }
        click("#history-owner > summary");
        await wait("clear_owner_copy", () => !field("history-copy").value);
        break;
      case "ownerrevoke":
        click("#link-roster button");
        if (field("link-revoke-id").textContent !== data.key) throw new Error();
        pass("link-revoke-password");
        click("#link-revoke-submit");
        await wait("owner_revoked", () => visible("link-owner-qr") && contains("link-revoked", data.key) &&
          !field("link-roster").children.length && contains("link-owner-status", "Revoked on this account"));
        reply.notice = field("link-owner-qr").toDataURL().split(",")[1];
        break;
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
          const tab = document.querySelector('[data-gate-tab="unlock"]');
          if (tab.textContent !== "Link device") throw new Error();
          tab.click();
          await wait("existing_account", () => visible("link-password") && !visible("gate-create-form") &&
            !visible("gate-unlock-form") && !field("gate-create-passphrase").value);
          const password = field("link-password");
          if (!visible("link-first-time") || !visible("link-switch-mode") || !visible("link-confirm") ||
              visible("link-resume") || visible("link-read-option") || password.getAttribute("enterkeyhint") !== "next") {
            throw new Error();
          }
          stage = "enrollment_next";
          pass("link-password");
          const next = new KeyboardEvent("keydown", {key: "Enter", bubbles: true, cancelable: true});
          if (password.dispatchEvent(next) || document.activeElement !== field("link-confirm") ||
              !password.value || field("link-confirm").value) throw new Error();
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
      case "pendinglink":
      case "relink_pending":
        await wait("new_sign_in", () => visible("link-password") && !visible("link-first-time"));
        pass("link-password");
        click("#link-resume");
        await wait("pending_new_key", () => visible("link-request-code") &&
          field("link-device-id").textContent === data.key && field("link-request-code").value === data.code);
        if (visible("link-replace-review") || visible("link-apply") || visible("history-target")) throw new Error();
        if (data.step === "pendinglink") break;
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
        if (data.inboxes_only) {
          click("#link-finish-only");
          await wait("linked_only", () => contains("link-new-status", "Account link confirmed"));
          [...field("link-first-share").querySelectorAll("button")]
            .find(button => button.textContent === "Set up new messages only").click();
          await wait("inbox_form", () => visible("device-text-contact") &&
            field("device-text-action").value === "request_inbox" &&
            document.activeElement === field(visible("link-scan-contact") ? "link-scan-contact" : "device-text-contact"));
          if (field("device-text-contact").value || field("device-text-router").value ||
              field("device-text-duration").value !== "preview" || field("device-text-consent").checked ||
              field("device-text-pass").value || field("history-target").open || field("history-request-code").value) throw new Error();
          break;
        }
        const oneTime = !data.first_share;
        click(oneTime && !data.prepareCopy ? "#link-finish-copy" : "#link-finish-only");
        await wait("confirmation", () => contains("link-new-status", "Account link confirmed"));
        if (oneTime) {
          if (data.prepareCopy) {
            await wait("one_time_choice", () => visible("link-first-share"));
            [...field("link-first-share").querySelectorAll("button")]
              .find(button => button.textContent === "Prepare a one-time copy").click();
            await wait("one_time_review", () => visible("history-target-pass"));
            if (field("history-start-sharing").open || field("history-target-pass").value ||
                field("history-request-code").value || visible("history-request-result")) throw new Error();
            pass("history-target-pass");
            click('button[value="history_request"]');
          }
          await wait("first_copy", () => visible("history-request-result"));
          reply.code = field("history-request-code").value;
          if (data.secondary) reply.image = field("history-qr").toDataURL().split(",")[1];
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
      case "resume_sync_request": {
        await reopen(false, "update");
        await wait("quick_update", () => visible("history-request-result"));
        const original = field("history-request-code").value;
        if (!original.startsWith("WBG-SHARED-CHATS-1:") || !visible("history-qr") || !field("history-qr").width ||
            field("history-target-pass").value || field("history-view").textContent || field("history-sealed").value ||
            visible("link-first-share")) throw new Error();
        click("#history-target > summary");
        await wait("pending_reminder", () => visible("link-first-share") &&
          !field("history-request-code").value && !field("history-qr").width);
        stage = "pending_update";
        if (!visible("link-first-share") || !contains("link-first-share", "Continue pending update")) throw new Error();
        click("#link-first-share button");
        await wait("pending_form", () => visible("history-target-pass") && !field("history-start-sharing").open);
        if (field("history-request-code").value || field("history-target-pass").value) throw new Error();
        pass("history-target-pass");
        click('button[value="history_resume"]');
        await wait("resume_sync_request", () => visible("history-request-result"));
        reply.code = field("history-request-code").value;
        if (reply.code !== original || field("history-target-pass").value ||
            field("history-view").textContent || field("history-sealed").value) throw new Error();
        break;
      }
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
      case "pairupdate":
        await wait("saved_link", () => visible("link-resume-update"));
        await reopen(false, "update");
        await wait("pending_update", () => visible("history-request-result") &&
          field("history-request-code").value === data.request);
        break;
      case "pairselect": {
        await wait("picker_login", () => visible("link-resume"));
        await reopen(false, "", {openInbox:false});
        const picker = field("link-new-inboxes");
        await wait("saved_inboxes", () => visible("link-new-inboxes"));
        if (picker.open || visible("link-waiting") || field("history-sealed").value ||
            field("history-view").textContent || visible("history-imported-inboxes")) throw new Error();
        if (data.searchPrivate) {
          if (picker.querySelectorAll('input[type="checkbox"]').length !== 1 ||
              picker.querySelector("code")?.textContent !== data.peer) throw new Error();
          await pickSearchPair([data.other, data.peer], "link-search-private");
        } else {
          click("#link-new-inboxes > summary");
          chooseCopiedPair(picker);
        }
        break;
      }
      case "paircopy": {
        if (!data.scanned) throw new Error();
        await fillCopy();
        pass("history-target-pass");
        click('button[value="history_import"]');
        await wait("copied_contacts", () => data.other
          ? contains("history-target-status", "Contacts updated without texts (" + (data.copied?.length ?? 2) + ")") &&
            visible("history-imported-inboxes")
          : contains("history-target-status", "Contacts updated without texts (1)") &&
            field("history-saved-id").textContent === data.peer && contains("history-inbox", "Set up this inbox"));
        if (field("history-view").textContent || visible("history-sync") || field("history-target-pass").value ||
            field("history-saved").options.length !== (data.copied?.length ?? (data.other ? 2 : 1)) ||
            field("history-sealed").value) throw new Error();
        if (data.copied) {
          stage = "review_copied_group";
          chooseCopiedPair(field("history-imported-inboxes"));
        } else if (data.other) {
          const rows = [...field("history-imported-inboxes").querySelectorAll("article")];
          const row = id => rows.find(item => item.querySelector("code")?.textContent === id);
          if (rows.length !== 2 || !row(data.peer) || !row(data.other)) throw new Error();
          if (data.group) {
            stage = "review_copied_group";
            [...field("history-imported-inboxes").querySelectorAll("button")]
              .find(button => button.textContent === "Review all 2 inboxes").click();
          } else row(data.peer).querySelector("button").click();
        } else click("#history-inbox button");
        break;
      }
      case "pairadd": {
        await wait("add_chat_login", () => visible("link-resume"));
        await reopen(false, "", {openInbox:false});
        if (!field("link-directory").open) click("#link-directory > summary");
        set("link-search", "Harbour");
        await wait("first_saved_chat", () => field("link-matches").querySelector("code")?.textContent === data.first);
        if (data.first === data.peer || visible("link-add-chat")) throw new Error();
        set("link-search", data.peer);
        tap(field("link-add-chat"), "Set up this ID for new messages");
        await wait("add_chat_selection", () => visible("device-text-contact") &&
          field("device-text-contact").value === data.peer && field("device-text-review-contact").textContent === data.peer);
        if (field("device-text-duration").value !== "preview" || field("device-text-choices").querySelector("input:checked") ||
            field("device-text-sync").checked || field("history-request-code").value) throw new Error();
        break;
      }
      case "pairlist": {
        stage = "enter_contact_list";
        const panel = field("device-text-entered-ids");
        panel.querySelector("summary").click();
        const list = panel.querySelector("textarea");
        if (!list.getClientRects().length || list.value || data.ids !== data.peer + "," + data.other) throw new Error();
        list.value = data.ids;
        list.dispatchEvent(new Event("input", {bubbles:true}));
        tap(panel, "Review contact IDs");
        if (list.value || field("device-text-contact").value || field("device-text-router").value ||
            field("device-text-pass").value || field("device-text-consent").checked ||
            panel.scrollWidth > panel.clientWidth) throw new Error();
        stage = "choose_contact_list";
        pickListedPair(panel, [data.peer, data.other], "Review 2 inboxes");
        break;
      }
      case "paircontact":
        await wait("private_contact_scan", () => data.scanned && field("device-text-contact").value === data.peer &&
          field("device-text-review-contact").textContent === data.peer && visible("link-scan-router"));
        if (field("device-text-router").value || field("device-text-pass").value ||
            field("device-text-consent").checked || field("history-request-code").value) throw new Error();
        if (data.collect) {
          stage = "another_id";
          pass("device-text-pass");
          click("#device-text-consent");
          const list = field("device-text-entered-ids");
          tap(list, "Add another contact ID");
          if (!visible("link-scan-contact") || list.querySelector("code")?.textContent !== data.peer ||
              field("device-text-contact").value || field("device-text-pass").value ||
              field("device-text-consent").checked) throw new Error();
        }
        break;
      case "pairform": {
        await wait("private_form", () => visible("device-text-pass") && field("device-text-action").value === "request_inbox");
        const first = field("device-text-contact").value;
        if (first !== data.peer && !(data.group && first === data.other)) throw new Error();
        if (field("device-text-pass").value || field("device-text-consent").checked || field("device-text-router").value) throw new Error();
        if (data.searchPrivate && !data.reviewOnly) {
          stage = "mixed_private_ids";
          const listed = field("device-text-entered-ids").querySelectorAll("code");
          // The history picker is cleared when the inbox form opens.
          // Only the copied ID should be in the active saved-contact list.
          const saved = Array.from(field("device-text-saved").options, option => option.value).filter(Boolean);
          if (first !== data.peer || listed.length !== 2 || listed[0].textContent !== data.peer ||
              listed[1].textContent !== data.other || !contains("device-text-entered-ids", "Saved on this device") ||
              !contains("device-text-entered-ids", "New contact")) throw new Error();
          stage = "mixed_saved_contact";
          if (saved.length !== 1 || saved[0] !== data.peer ||
              field("device-text-choices").querySelector("input:checked")) throw new Error();
        } else if (data.byId) {
          const listed = field("device-text-entered-ids").querySelectorAll("code");
          if (first !== data.peer || listed.length !== 1 || listed[0].textContent !== data.other ||
              field("history-saved").options.length || field("history-request-code").value) throw new Error();
        } else if (data.other) {
          const remaining = first === data.peer ? data.other : data.peer;
          const extra = [...field("device-text-choices").querySelectorAll("input")];
          if (extra.length !== (data.copied?.length ?? 2) - 1 || !extra.some(box => box.value === remaining) ||
              extra.some(box => box.checked !== (!!data.group && box.value === remaining))) throw new Error();
        }
        if (data.reviewOnly) break;
        set("device-text-duration", data.missedSetup ? "one_day" : "preview");
        pass("device-text-pass");
        click("#device-text-consent");
        await wait("private_router_ready", () => visible(data.labPair ? "device-text-use-lab-router" : "link-scan-router"));
        break;
      }
      case "pairrescan":
        await wait("rescan_login", () => visible("link-resume"));
        await reopen();
        await wait("rescan_ready", () => visible("link-scan-contact") && visible("link-waiting"));
        break;
      case "pairrecover": {
        let source;
        if (data.scanned) {
          source = field("device-text-entered-ids");
          await wait("rescan_requests", () => source.textContent.includes("Resume inbox setup (2)"));
          source.querySelector("summary").click();
          if (field("device-text-contact").value || field("device-text-router").value ||
              field("device-text-consent").checked || field("device-text-pass").value) throw new Error();
        } else {
          await wait("recover_login", () => visible("link-resume"));
          await reopen(false, "", {openInbox:!data.choosePending});
          source = field("link-waiting-inboxes");
        }
        const review = () => [...source.querySelectorAll("button")]
          .find(button => button.textContent === "Review 2 private request codes");
        await wait("recover_codes", () => visible("link-waiting") && review());
        if (data.choosePending) {
          if (!visible("link-choose-waiting") || field("link-search").value) throw new Error();
          click("#link-choose-waiting");
          const panel = field("link-search-wait");
          await wait("pending_picker", () => panel.open && visible("link-search-wait"));
          if (field("link-search").value || field("device-text").open) throw new Error();
          pickListedPair(panel, [data.peer, data.other], "Review 2 private request codes");
        } else if (data.searchPrivate) {
          await pickSearchPair([data.peer, data.other], "link-search-wait", {review:"Review 2 private request codes"});
        } else review().click();
        await wait("recover_router", () => visible(data.labPair ? "device-text-use-lab-router" : "link-scan-router"));
        const extra = field("device-text-choices").querySelectorAll("input:checked");
        const ids = new Set([data.peer, data.other]);
        if (extra.length !== 1 || !ids.delete(field("device-text-contact").value) || !ids.delete(extra[0].value) ||
            field("device-text-action").value !== "request_inbox" || field("device-text-duration").value !== "preview" ||
            !field("device-text-duration").disabled || field("device-text-router").value ||
            field("device-text-pass").value || field("device-text-consent").checked ||
            visible("device-text-output")) throw new Error();
        break;
      }
      case "pairrenew":
      case "pairrequest": {
        const renewing = data.step === "pairrenew";
        const routed = renewing && data.pausedRenewals && data.routed;
        if (renewing) {
          if (routed) {
            await pickSearchPair([data.peer, data.other], "link-paused-renewals");
          } else if (data.pausedRenewals) {
            stage = "paused_selection";
            tap(field("link-paused-renewals"), "Review private renewal for 2 paused inboxes");
          } else {
            await wait("renew_signin", () => visible("link-resume"));
            await reopen(false, "", {openInbox:!!(data.recoverRenewals || data.missedSetup)});
            if (data.missedSetup) {
              reviewGroup("link-waiting-inboxes", "renew_inbox", [data.peer, data.other], "");
              if (field("device-text-duration").disabled || !contains("device-text-help", "private code") ||
                  visible("device-text-output") || field("device-text-code").value) throw new Error();
            } else if (data.recoverRenewals) {
              stage = "renew_recovery";
              if (field("device-text-code").value || field("device-text-qrs").children.length) throw new Error();
              tap(field("device-text-pending"), "Review 2 private renewal codes");
            } else tap(field("link-inbox-groups"), "Review private renewal for 2 chats");
          }
          await wait("renew_selected", () => visible("device-text-duration") &&
            field("device-text-action").value === (routed ? "send_renewal_inbox" : "renew_inbox"));
          if (data.pausedRenewals && (field("device-text-duration").value !== "preview" ||
              field("device-text-router").value || field("device-text-pass").value ||
              field("device-text-consent").checked || visible("device-text-output"))) throw new Error();
          if (data.recoverRenewals) {
            stage = "renew_original_window";
            if (!field("device-text-duration").disabled || field("device-text-duration").value !== "one_day" ||
                field("device-text-submit").textContent !== "Get selected private codes" ||
                field("device-text-router").value || field("device-text-pass").value ||
                field("device-text-consent").checked || visible("device-text-output")) throw new Error();
          } else set("device-text-duration", "one_day");
          if (routed) {
            stage = "paused_device_review";
            set("device-text-router", data.router);
            pass("device-text-pass");
            click("#device-text-consent");
            click("#device-text-review-devices");
            if (!visible("reply-devices-pass") || field("reply-devices-pass").value ||
                field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
            pass("reply-devices-pass");
            click("#reply-devices-show");
            await wait("paused_device_list", () => contains("reply-devices-list", "This device"));
            const ids = [...field("reply-devices-list").querySelectorAll("code")].map(node => node.textContent);
            if (ids.length !== 2 || ids[1] !== data.key || ids.includes(data.removed) ||
                field("reply-devices-pass").value) throw new Error();
            click("#reply-devices-close");
            if (field("reply-devices").open || field("reply-devices-list").children.length ||
                field("device-text-router").value !== data.router || field("device-text-duration").value !== "one_day" ||
                field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
          }
          if (data.pausedRenewals) {
            stage = "sharing_reconsent";
            pass("device-text-pass");
            click("#device-text-consent");
            tap(field("device-text-renewal-sharing"), "Request sharing again for 24 hours");
            if (field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
          }
          set("device-text-router", data.router);
          const selected = [field("device-text-contact").value,
            ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), box => box.value)];
          if (selected.length !== 2 || !selected.includes(data.peer) || !selected.includes(data.other)) throw new Error();
        } else {
          await wait("private_router_scan", () => (data.labPair || data.scanned) && field("device-text-router").value === data.router &&
            contains("device-text-status", data.labPair ? "Lab router selected." : "Router scanned."));
        }
        const primary = field("device-text-contact").value;
        const duration = data.pausedRenewals ? "one_day_with_replies" : renewing || data.missedSetup ? "one_day" : "preview";
        if (field("device-text-duration").value !== duration ||
            (primary !== data.peer && !(data.other && primary === data.other)) ||
            field("device-text-pass").value || field("device-text-consent").checked || visible("device-text-output")) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        const rows = () => [...field("device-text-messages").querySelectorAll("article")];
        if (routed) {
          await wait("paused_requests", () => !field("device-text-submit").disabled && rows().length === 2, 18000);
          const pending = field("device-text-pending");
          if (visible("device-text-output") || field("device-text-code").value || pending.children.length !== 2 ||
              ![data.peer, data.other].every(id => rows().some(row => row.querySelector("code")?.textContent === id &&
                row.textContent.includes("Delivery unconfirmed")) &&
                [...pending.querySelectorAll("code")].some(node => node.textContent === id))) throw new Error();
          break;
        }
        if (data.other) {
          await wait("private_group", () => rows().length === 2 && !visible("device-text-output"));
          if (![data.peer, data.other].every(id => rows().some(row => row.querySelector("code")?.textContent === id)))
            throw new Error();
          // Leave both codes on the phone until the restart check reopens
          // them. Only an explicit sharing step returns codes to the driver.
          if (data.holdCodes || (!renewing && !data.recovered && !data.shareNow)) break;
        }
        const requests = data.other ? rows().map(row => row.querySelector("code").textContent) : [data.peer];
        for (const [index, id] of requests.entries()) {
          const panel = field("device-text-qrs");
          if (data.other) {
            stage = "private_request_contact";
            if (index) tap(panel, "Next contact");
            else rows()[0].querySelector("button").click();
            if (panel.querySelector("code")?.textContent !== id || panel.querySelector("details")?.open) throw new Error();
          }
          await wait("private_request", () => visible("device-text-output") && panel.querySelector("summary"));
          if (renewing && !panel.querySelector("summary").textContent.includes("inbox renewal")) throw new Error();
          reply[id === data.peer ? "code" : "nextCode"] = field("device-text-code").value;
          if (data.pausedRenewals) continue;
          click("#device-text-qrs summary");
          const next = [...panel.querySelectorAll("button")].find(button => button.textContent === "Next part");
          const images = [];
          for (let part = 1; part <= 4; part++) {
            if (part > 1) next.click();
            await wait("private_image", () => panel.querySelector("p").textContent.includes("Part " + part + " of 4"));
            images.push(panel.querySelector("canvas").toDataURL().split(",")[1]);
          }
          reply[id === data.peer ? "images" : "nextImages"] = images;
        }
        break;
      }
      case "pairresume":
        await wait("linked_login", () => visible("link-resume"));
        await reopen();
        await wait("resume_setup", () => visible("link-waiting") &&
          contains("link-waiting", data.other ? "Review setup for 2 inboxes" : "Review inbox setup"));
        if (data.other) chooseConversation("Review setup for 2 inboxes", "receive_inbox", "", data.other);
        else if (data.newOnly) tap(field("link-waiting-inboxes"), "Wait for setup · 1 inbox");
        else click("#link-waiting-inboxes button");
        await wait("resume_scan", () => visible(data.labPair ? "device-text-use-lab-router" : "link-scan-router") &&
          field("device-text-action").value === "receive_inbox");
        if (field("device-text-contact").value !== data.peer || field("device-text-router").value ||
            field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        break;
      case "pairreceive": {
        await wait("resume_pin", () => (data.labPair || data.scanned) && field("device-text-router").value === data.router);
        if (data.newOnly && (!field("device-text-wait-for-setup").checked ||
            field("device-text-single-display").value !== "summary" || field("device-text-sync").checked ||
            field("device-text-wait-for-text").checked || field("device-text-background").checked)) throw new Error();
        if (data.other) {
          const extra = field("device-text-choices").querySelectorAll("input:checked");
          if (extra.length !== 1 || extra[0].value !== data.other || field("device-text-contact").value !== data.peer ||
              field("device-text-consent").checked || field("device-text-pass").value || field("device-text-remember").checked) throw new Error();
          click("#device-text-remember");
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("mixed_setup", () => contains("device-text-status", "Checked 2 of 2 inboxes") &&
            contains("device-text-status", "Setup complete for 1. Still waiting for 1."));
          const rows = [...field("device-text-messages").querySelectorAll("article")];
          const row = id => rows.find(row => row.querySelector("code")?.textContent === id);
          if (!row(data.peer)?.textContent.includes("Router saved on this device") ||
              !row(data.other)?.textContent.includes("Waiting for setup") ||
              row(data.other).textContent.includes("Router saved on this device")) throw new Error();
          stage = "review_pending";
          const pending = [...field("device-text-reply-here").querySelectorAll("button")]
            .find(button => button.textContent === "Wait for setup · 1 inbox");
          pending.click();
          if (field("device-text-contact").value !== data.other || field("device-text-action").value !== "receive_inbox" ||
              field("device-text-router").value !== data.router || field("device-text-choices").querySelector("input:checked") ||
              field("device-text-single-display").value !== "summary" || !visible("device-text-wait-for-setup") ||
              !field("device-text-wait-for-setup").checked || field("device-text-wait-for-text").checked ||
              field("device-text-background").checked || field("device-text-sync").checked ||
              field("device-text-consent").checked || field("device-text-pass").value || field("device-text-remember").checked)
            throw new Error();
          break;
        }
        set("device-text-single-display", data.keepUnread ? "summary" : "latest");
        submit("receive_inbox", {remember:true});
        const incoming = data.second ? "Second chat while offline" : "While Android was stopped";
        if (data.keepUnread) {
          await wait("linked_summary", () => contains("device-text-status", "New texts received"));
          if (contains("device-text-messages", incoming)) throw new Error();
        } else {
          await wait("linked_receive", () => contains("device-text-messages", incoming));
          expectOnce(incoming);
        }
        if (!contains("device-text-status", "Router saved on this device") ||
            ["Before linking", "Other chat before linking", "Started on Android",
             data.second ? "While Android was stopped" : "Second chat while offline"]
              .some(text => contains("device-text-messages", text)))
          throw new Error();
        if (data.newOnly && !data.second) {
          // The first live text creates a saved chat with no copied name.
          if (!field("link-directory").open) click("#link-directory > summary");
          set("link-search", data.peer);
          const action = data.keepUnread ? "Name this chat" : "Select saved copy";
          await wait("new_chat_saved", () => contains("link-matches", action));
          tap(field("link-matches"), action);
          await wait("new_chat_id", () => visible("history-name") &&
            field("history-saved-id").textContent === data.peer);
          if (!data.keepUnread) click("#history-name > summary");
          await wait("local_name_editor", () => document.activeElement === field("history-name-input"));
          if (field("history-name-input").value || visible("history-name-clear") ||
              field("history-name-pass").value || visible("history-receive")) throw new Error();
          set("history-name-input", "Harbour");
          pass("history-name-pass");
          click('button[value="history_name"]');
          await wait("local_name_saved", () => contains("history-target-status", "Private name saved on this device"));
          if (field("history-name-pass").value || field("history-saved-id").textContent !== data.peer)
            throw new Error();
        }
        break;
      }
      case "pairunread": {
        await wait("unread_login", () => visible("link-resume"));
        await reopen(false, "", {openInbox:false});
        await wait("two_unread", () => visible("link-find-unread") && contains("link-unread-count", "2 chats"));
        // Opening the directory repaints its rows on the toggle event.
        // Act on the visible list, never a button from the previous render.
        const directory = field("link-directory");
        let ready = directory.open;
        if (!ready) directory.addEventListener("toggle", () => { ready = true; }, {once:true});
        click("#link-find-unread");
        await wait("unread_directory", () => ready && directory.open && visible("link-search"));
        const matches = field("link-matches");
        const ids = () => [...matches.querySelectorAll("article code")].map(node => node.textContent);
        if (!field("link-unread-only").checked || ids().length !== 2 || !ids().includes(data.peer) ||
            !ids().includes(data.other) || !contains("link-matches", "Harbour") || visible("link-add-chat"))
          throw new Error();
        // Read the unnamed chat first. Naming the other chat must have left its text unread.
        for (const [id, message] of [[data.other, "Second chat while offline"], [data.peer, "While Android was stopped"]]) {
          stage = "pick_unread";
          set("link-search", id);
          if (ids().length !== 1 || ids()[0] !== id) throw new Error();
          tap(matches, "Read oldest update");
          await wait("review_unread_id", () => field("history-saved-id").textContent === id);
          await wait("review_unread", () => contains("history-enter-hint", "oldest unread text"));
          const input = field("history-target-pass");
          if (input.value || field("history-view").textContent) throw new Error();
          pass("history-target-pass");
          if (input.dispatchEvent(new KeyboardEvent("keydown", {key:"Enter", bubbles:true, cancelable:true})))
            throw new Error();
          await wait("opened_unread", () => contains("history-view", message));
          stage = "unread_contents";
          const texts = [...field("history-view").querySelectorAll("article p")];
          if (texts.length !== 1 || texts[0].textContent !== message || input.value) throw new Error();
          let closed = false;
          field("history-target").addEventListener("toggle", () => { closed = true; }, {once:true});
          click("#history-back");
          await wait("remaining_unread", () => closed && visible("link-search") && !ids().length);
          if (field("link-search").value !== id || !field("link-unread-only").checked || visible("link-find-unread"))
            throw new Error();
          set("link-search", "");
          if (id === data.other ? ids().length !== 1 || ids()[0] !== data.peer : ids().length !== 0)
            throw new Error();
        }
        break;
      }
      case "pairreuse": {
        await wait("pending_login", () => visible("link-resume"));
        await reopen();
        const review = () => [...field("link-waiting-inboxes").querySelectorAll("button")]
          .find(button => button.textContent === "Review inbox setup");
        await wait("pending_chat", () => visible("link-waiting") && review());
        review().click();
        await wait("matching_router", () => visible("device-text-setup-source") &&
          field("device-text-use-router").textContent === "Use matching inbox router");
        if (field("device-text-contact").value !== data.other || field("device-text-action").value !== "receive_inbox" ||
            field("device-text-router-saved").textContent !== data.router || field("device-text-router").value ||
            field("device-text-choices").querySelector("input:checked") || field("device-text-wait-for-setup").checked ||
            field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-use-router");
        stage = "matching_consent";
        if (field("device-text-router").value !== data.router || field("device-text-pass").value ||
            field("device-text-consent").checked || field("device-text-remember").checked ||
            field("device-text-sync").checked || field("device-text-background").checked ||
            field("device-text-single-display").value !== "summary" || !visible("device-text-wait-for-setup")) throw new Error();
        click("#device-text-wait-for-setup");
        click("#device-text-remember");
        if (data.schedule) {
          stage = "setup_schedule";
          if (!visible("device-text-background") || !data.labPair) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-background");
          if (!field("device-text-wait-for-setup").checked || !field("device-text-background").checked ||
              field("device-text-wait-for-text").checked || field("device-text-sync").checked ||
              field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        }
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("waiting_setup", () => contains("device-text-status", "Waiting up to 30 seconds for inbox setup"));
        break;
      }
      case "pairready":
        await wait("delayed_setup", () => contains("device-text-status", "Router saved on this device"), 35000);
        if (data.schedule && !contains("device-text-status", "Android prompt for background checks on 1 inbox"))
          throw new Error();
        if (field("device-text-contact").value !== data.other || visible("device-text-wait-for-setup") ||
            field("device-text-pass").value || field("device-text-consent").checked ||
            contains("device-text-messages", "Second chat while offline")) throw new Error();
        if (data.nameInbox) {
          if (!field("link-directory").open) click("#link-directory > summary");
          set("link-search", data.other);
          await wait("name_empty_inbox", () => contains("link-matches", "Name this inbox"));
          if (contains("link-matches", "Select saved copy") || field("link-matches").querySelector("code")?.textContent !== data.other)
            throw new Error();
          tap(field("link-matches"), "Name this inbox");
          if (field("link-inbox-name-id").textContent !== data.other || field("link-inbox-name-pass").value ||
              field("link-inbox-name-input").value) throw new Error();
          set("link-inbox-name-input", "Harbour");
          pass("link-inbox-name-pass");
          click("#link-inbox-name-save");
          await wait("empty_inbox_named", () => contains("link-search-hint", "Private name saved on this device"));
          if (visible("link-inbox-name") || field("link-inbox-name-pass").value ||
              !contains("link-matches", "Harbour") || !contains("link-matches", "Select saved copy")) throw new Error();
        }
        break;
      case "pairfind":
        await wait("find_login", () => visible("link-resume"));
        await reopen(false, "", {openInbox:false});
        if (!field("link-directory").open) click("#link-directory > summary");
        await wait("approved_search_ready", () => visible("link-scan-search") && !field("link-search").value);
        break;
      case "pairfound": {
        const matches = field("link-matches");
        await wait("approved_search_matches", () => field("link-search").value === data.contactIds.join(",") &&
          matches.querySelectorAll("article").length === 2);
        const rows = [...matches.querySelectorAll("article")];
        const named = rows.find(row => row.querySelector("code")?.textContent === data.other);
        const first = rows.find(row => row.querySelector("code")?.textContent === data.peer);
        if (!data.scanned || !named?.textContent.includes("Harbour") || !first || first.textContent.includes("Harbour") ||
            visible("link-add-chat") || field("history-target").open || field("device-text").open ||
            field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        set("link-search", "Harbour");
        if (matches.querySelectorAll("article").length !== 1 ||
            matches.querySelector("code")?.textContent !== data.other) throw new Error();
        break;
      }
      case "pairreply": {
        if (!data.fromSearch) {
          await wait("saved_login", () => visible("link-resume"));
          await reopen(false, "", {openInbox:!data.newOnly || data.second});
        }
        if (data.newOnly && !data.second) {
          if (!field("link-directory").open) click("#link-directory > summary");
          set("link-search", "Harbour");
          await wait("local_name_reopened", () => contains("link-matches", "Harbour") &&
            field("link-matches").querySelector("code")?.textContent === data.peer);
          set("link-search", "");
          tap(field("link-add-chat"), "Add another chat");
          await wait("another_chat", () => visible("link-scan-contact") &&
            field("device-text-action").value === "request_inbox");
          if (field("device-text-pass").value || field("device-text-contact").value ||
              field("device-text-router").value || field("device-text-consent").checked) throw new Error();
        }
        if (data.fromSearch) {
          // Search leaves the composer closed. The app rechecks the
          // selection in the panel's asynchronous toggle handler.
          selectConversation("Write a message", "reply_inbox");
          await wait("open_search_reply", () => field("device-text").open &&
            field("device-text-action").value === "reply_inbox" && field("device-text-contact").value === data.peer);
          checkConversation("reply_inbox", data.router);
        } else chooseConversation("Write a message", "reply_inbox", data.router);
        const text = data.second ? "Second Android reply" : "Reply from linked Android";
        set("device-text-input", text);
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("linked_reply", () => contains("device-text-status", "Reply delivered"));
        expectOnce(data.second ? "Second chat while offline" : "While Android was stopped", text);
        if (data.privateRenewal) {
          expectOnce(data.second ? "Second inbox renewed" : "After renewal");
          if (contains("device-text-messages", data.second ? "After renewal" : "Second inbox renewed")) throw new Error();
        }
        if (["Before linking", "Started on Android", "Other chat before linking",
             data.second ? "While Android was stopped" : "Second chat while offline"]
            .some(message => contains("device-text-messages", message))) throw new Error();
        break;
      }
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
        const groupSync = data.other && !data.save_setup && !data.partial;
        if (groupSync) tap(field("history-group-sync"), "Review sync for 2 chats");
        else click("#history-sync");
        await wait("sync_shortcut", () => visible("device-text-action") &&
          field("device-text-action").value === "sync_history" && field("device-text-contact").value === data.peer);
        if (groupSync && (field("device-text-choices").querySelector("input:checked")?.value !== data.other ||
            field("device-text-router").value || field("device-text-remember").checked)) throw new Error();
        if (field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        if (!data.save_setup) break;
        if (!data.lab_setup && !data.triple) {
          // With only one saved address, the group needs an explicit
          // choice. Confirm that it clears consent before saving both.
          submit("sync_history", {remember:true});
          await expectSynced("save_one_route");
          if (!visible("device-text-use-router") ||
              field("device-text-router-saved").textContent !== data.router) throw new Error();
          chooseConversation("Set up 2 inboxes", "send_request_inbox", "", data.other);
          chooseHistoryRouter();
          stage = "partial_setup_route";
          if (field("device-text-contact").value !== data.peer ||
              field("device-text-choices").querySelector("input:checked")?.value !== data.other ||
              field("device-text-duration").value !== "preview") throw new Error();
          set("device-text-action", "sync_history");
          set("device-text-contact", data.peer);
        }
        stage = "save_setup_route";
        const other = [...field("device-text-choices").querySelectorAll("input")].find(box => box.value === data.other);
        if (other?.value !== data.other || other.checked) throw new Error();
        other.click();
        if (data.lab_setup) {
          stage = "lab_router_ready";
          if (!visible("device-text-use-lab-router") || field("device-text-router").value ||
              field("device-text-remember").checked || field("device-text-consent").checked ||
              field("device-text-pass").value) throw new Error();
          // Return to instrumentation for a real tap. Do not inject the pin.
          break;
        }
        set("device-text-router", data.router);
      }
      // Fall through for manually configured fixtures.
      case "labrouter": {
        if (data.step === "labrouter") {
          await wait("lab_router_selected", () => contains("device-text-status", "Lab router selected"));
          const selected = field("device-text-choices").querySelectorAll("input:checked");
          if (field("device-text-router").value !== data.router || visible("device-text-use-lab-router") ||
              field("device-text-action").value !== "sync_history" || field("device-text-contact").value !== data.peer ||
              selected.length !== 1 || selected[0].value !== data.other || field("device-text-submit").disabled ||
              field("device-text-remember").checked || field("device-text-consent").checked ||
              field("device-text-pass").value) throw new Error();
        }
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
      case "second_sharing":
        submit("receive_inbox");
        await wait("second_sharing", () => contains("device-text-status", "Linked reply sharing allowed"));
        if (contains("device-text-messages", "Written on Android")) throw new Error();
        break;
      case "sibling_answer":
        await wait("send_wait_answer", () => !field("device-text-submit").disabled, 27000);
        if (!contains("device-text-status", "Reply delivered") ||
            !contains("device-text-status", "Router saved on this device") ||
            field("device-text-router-saved").textContent !== data.router || field("device-text-remember").checked ||
            !contains("device-text-status", "New texts received")) throw new Error();
        expectOnce("Written on Android", "Answer after delivery");
        break;
      case "groups_first": {
        if (!data.disconnected) throw new Error();
        await reopen(false, "write");
        await wait("first_inbox", () => visible("link-scan-contact") &&
          field("device-text-action").value === "request_inbox" && contains("link-new-status", "No request has been sent"));
        if (field("device-text-contact").value || field("device-text-router").value ||
            field("device-text-duration").value !== "preview" || field("device-text-consent").checked ||
            field("device-text-pass").value || field("history-target").open || field("history-request-code").value ||
            visible("device-text-output")) throw new Error();
        break;
      }
      case "groups_find":
        if (!data.disconnected) throw new Error();
        await reopen(false, "write", {openInbox:false});
        await wait("find_second", () => visible("link-scan-search") &&
          field("link-matches").querySelector("code")?.textContent === data.peer);
        if (field("link-search").value || !field("link-write-only").checked) throw new Error();
        break;
      case "groups_scan":
        if (!data.disconnected || !data.scanned) throw new Error();
        await wait("second_id", () => field("link-search").value === data.peer && visible("link-add-chat"));
        if (field("device-text").open || field("history-target").open ||
            field("link-matches").querySelector("article")) throw new Error();
        tap(field("link-add-chat"), "Set up this ID for new messages");
        await wait("second_setup", () => field("device-text-action").value === "request_inbox" &&
          field("device-text-contact").value === data.peer && field("device-text-review-contact").textContent === data.peer);
        if (field("device-text-pass").value || field("device-text-router").value ||
            field("device-text-consent").checked || field("device-text-choices").querySelector("input:checked") ||
            visible("device-text-output")) throw new Error();
        break;
      case "groups_reopen":
        if (!data.disconnected) throw new Error();
        await reopen(false, "", {openInbox:false});
        stage = "resume_pair";
        if (!contains("link-inbox-groups", "Receive only in 2 chats") ||
            contains("link-inbox-groups", "Receive only in 3 chats")) throw new Error();
        tap(field("link-waiting-inboxes"), "Review inbox setup");
        await wait("third_setup", () => visible("device-text-contact") &&
          field("device-text-contact").value === data.peer && field("device-text-action").value === "receive_inbox");
        if (field("device-text-router").value || field("device-text-consent").checked ||
            field("device-text-pass").value || field("device-text-choices").querySelector("input:checked"))
          throw new Error();
        break;
      case "groups_ready": {
        if (data.peers.length === 3) {
          // Check only the pending inbox. Neither earlier chat should
          // need a new check before the group of three becomes available.
          stage = "third_only";
          set("device-text-router", data.router);
          if (field("device-text-contact").value !== data.peer || field("device-text-remember").checked ||
              field("device-text-choices").querySelector("input:checked")) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
        } else submit("receive_inbox");
        await wait("inbox_established", () => contains("device-text-status", "You can reply"));
        stage = "live_group";
        const n = data.peers.length;
        if (data.recheck) {
          // The restart discarded the first chat's unsaved router. A
          // contact scan alone must never join it to a new router group.
          stage = "unverified_group";
          if (contains("link-inbox-groups", "Receive only in 2 chats")) throw new Error();
          submit("receive_inbox", {contact:data.peers[0]});
          await wait("recheck_first", () => contains("device-text-status", "You can reply") &&
            field("device-text-contact").value === data.peers[0] && !field("device-text-submit").disabled);
          stage = "verified_group";
        }
        // Private renewals share the list but use different grouping rules.
        const reviews = [...field("link-inbox-groups").querySelectorAll("button")]
          .filter(button => !button.textContent.startsWith("Review private renewal for "));
        if (n === 1) {
          if (reviews.length) throw new Error();
          break;
        }
        if (!visible("link-inbox-groups") || reviews.length !== Math.ceil(n / 4) ||
            reviews[0].textContent !== "Receive only in " + Math.min(n, 4) + " chats") throw new Error();
        if (n === 5) {
          if (reviews[1]?.textContent !== "Receive only in 1 chat") throw new Error();
          reviews[0].click();
          const ids = [field("device-text-contact").value,
            ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), box => box.value)];
          if (ids.length !== 4 || ids.some((id, i) => id !== data.peers[n - 1 - i]) ||
              field("device-text-action").value !== "receive_inbox" || field("device-text-router").value ||
              field("device-text-pass").value || field("device-text-consent").checked ||
              field("device-text-remember").checked) throw new Error();
        }
        break;
      }
      case "groups_compose":
        if (!data.disconnected) throw new Error();
        await reopen(false, "write", {openInbox:false});
        set("link-search", data.peer);
        tap(field("link-matches"), "Write a message");
        await wait("new_composer", () => field("device-text-contact").value === data.peer &&
          field("device-text-action").value === "reply_inbox");
        set("device-text-input", "After first check");
        if (field("device-text-router").value || !visible("link-scan-router") ||
            visible("device-text-draft-latest")) throw new Error();
        break;
      case "groups_quiet":
      case "groups_incoming": {
        const quiet = data.step === "groups_quiet";
        if (quiet && !data.scanned) throw new Error();
        await wait("draft_address", () => visible("device-text-check-draft") &&
          field("device-text-router").value === data.router);
        // Do the first check with the scanned route reserved for receive
        // only. Queueing the draft must remain a separate local action.
        if (quiet) {
          click("#device-text-later");
          if (field("device-text-router").value || !visible("device-text-check-draft")) throw new Error();
        }
        click("#device-text-check-draft");
        if (!visible("reply-activity-network") || field("reply-activity-contact").textContent !== data.peer ||
            field("reply-activity-router").textContent !== data.router || field("reply-activity-consent").checked)
          throw new Error();
        pass("reply-activity-pass");
        click("#reply-activity-consent");
        click("#reply-activity-read");
        await wait(quiet ? "quiet_check" : "first_received", () => quiet
          ? contains("device-text-status", "No unread updates in this chat")
          : contains("device-text-thread-messages", "First while writing"));
        if (quiet) {
          if (!field("device-text-later").checked || field("device-text-router").value ||
              field("device-text-consent").checked || field("device-text-pass").value ||
              !contains("device-text-submit", "Queue reply")) throw new Error();
          click("#device-text-later");
        }
        if (field("device-text-input").value !== "After first check" || field("device-text-pass").value ||
            field("device-text-router").value !== data.router || field("device-text-consent").checked ||
            field("reply-activity-pass").value || visible("reply-activity")) throw new Error();
        break;
      }
      case "groups_confirm":
        if (field("device-text-contact").value !== data.peer || field("device-text-input").value !== "After first check" ||
            field("device-text-router").value !== data.router || field("device-text-consent").checked) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("first_sent", () => contains("device-text-status", "Reply delivered"));
        break;
      case "groups_draft": {
        if (!data.disconnected) throw new Error();
        await reopen();
        stage = "last_group";
        [...field("link-inbox-groups").querySelectorAll("button")]
          .find(button => button.textContent === "Receive only in 1 chat").click();
        const last = field("device-text-contact").value;
        if (!data.peers.includes(last) || field("device-text-single-display").value !== "summary") throw new Error();
        // No address has been saved, supplied or forwarded for this draft.
        set("device-text-action", "reply_inbox");
        if (field("device-text-router").value || !field("device-text-router").required) throw new Error();
        set("device-text-input", "Before offline restart");
        click("#device-text-later");
        if (field("device-text-router").required) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("group_draft", () => contains("device-text-status", "Saved on this device"));
        if (!field("device-text-router").required || field("device-text-router").value) throw new Error();
        reply.last = last;
        break;
      }
      case "groups_select": {
        if (!data.disconnected) throw new Error();
        await reopen(false, "", {retryQueue:true});
        const last = data.peer;
        stage = "draft_after_restart";
        const list = field("device-text-messages");
        tap(field("device-text-unconfirmed"), "View queued replies");
        await confirmLocal("review_local_draft", "One reply pending.");
        expectOnce("Before offline restart");
        reviewWithoutSavedRouter("Before offline restart");
        pass("device-text-pass");
        click("#device-text-consent");
        tap(field("device-text-reply-here"), "Keep queued");
        stage = "cancel_local_preview";
        if (field("device-text-router").value || field("device-text-pass").value ||
            field("device-text-consent").checked || field("device-text-thread-messages").textContent) throw new Error();
        await confirmLocal("review_after_cancel", "One reply pending.");
        expectOnce("Before offline restart");
        tap(list, "Edit reply");
        set("device-text-input", "Held through group checks");
        await confirmLocal("edit_local_draft", "Unsent reply updated");
        expectOnce("Held through group checks");
        await appendOffline("Discard this follow-up", 2, "");
        tap(field("device-text-reply-here"), "View queued replies");
        await confirmLocal("review_local_pair", "2 replies pending");
        expectOnce("Held through group checks", "Discard this follow-up");
        tap(list.querySelectorAll("article")[1], "Review removal");
        await confirmLocal("remove_local_draft", "Unsent reply removed");
        expectOnce("Held through group checks");
        if (list.querySelectorAll("article").length !== 1) throw new Error();
        stage = "four_selected";
        tap(field("link-inbox-groups"), "Receive only in 4 chats");
        const ids = [field("device-text-contact").value,
          ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), box => box.value)];
        if (ids.length !== 4 || new Set([...ids, last]).size !== 5 || !ids.every(id => data.peers.includes(id)) ||
            field("device-text-action").value !== "receive_inbox" || field("device-text-router").value ||
            field("device-text-pass").value || field("device-text-consent").checked ||
            !field("device-text-summary").checked) throw new Error();
        reply.waiting = ids[0];
        reply.last = last;
        break;
      }
      case "groups_remember": {
        // Keep an address for alternating contacts, including the one
        // with a draft. The other two must not inherit a saved address.
        stage = "choose_three";
        const choices = field("device-text-choices");
        const boxes = [...choices.querySelectorAll("input")];
        const first = field("device-text-contact").value;
        if (boxes.length !== 4 || boxes[3].value !== data.last || boxes[3].checked) throw new Error();
        const saved = [first, boxes[1].value, data.last];
        boxes[0].click();
        boxes[2].click();
        boxes[3].click();
        const selected = () => [field("device-text-contact").value,
          ...Array.from(choices.querySelectorAll("input:checked"), box => box.value)];
        const matches = ids => selected().length === ids.length && selected().every((id, i) => id === ids[i]);
        if (!matches(saved) || field("device-text-action").value !== "receive_inbox" ||
            field("device-text-remember").checked || field("device-text-consent").checked) throw new Error();
        set("device-text-router", data.router);
        click("#device-text-remember");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("saved_three", () => contains("device-text-status", "Checked 3 of 3 inboxes."));
        const rows = [...field("device-text-messages").querySelectorAll("article")];
        if (rows.length !== 3 || rows.some((row, i) => row.querySelector("code").textContent !== saved[i] ||
            !row.textContent.includes("Router saved on this device")) ||
            !contains("device-text-title", "Reply pending")) throw new Error();
        stage = "mixed_four";
        const reviews = [...field("link-inbox-groups").querySelectorAll("button")];
        if (!reviews.some(b => b.textContent === "Review 3 inboxes")) throw new Error();
        reviews.find(b => b.textContent === "Receive only in 4 chats").click();
        if (!matches([first, ...boxes.slice(0, 3).map(box => box.value)]) ||
            field("device-text-action").value !== "receive_inbox" || field("device-text-router").value ||
            !visible("device-text-setup-source") || field("device-text-remember").checked ||
            field("device-text-pass").value || field("device-text-consent").checked ||
            !field("device-text-summary").checked) throw new Error();
        reply.saved = saved;
        break;
      }
      case "groups_wait":
        chooseHistoryRouter(true);
        if (!field("device-text-summary").checked || field("device-text-background").checked) throw new Error();
        click("#device-text-wait-for-text");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("four_waiting", () => contains("device-text-status", "Waiting up to 30 seconds"));
        break;
      case "groups_interrupted":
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
        } else if (data.step === "groups_interrupted") {
          stage = "three_received";
          const rows = [...field("device-text-messages").querySelectorAll("article")];
          if (!contains("device-text-status", "Checked 3 of 4 inboxes. A connection ended early") ||
              !contains("device-text-status", "3 of 5 inboxes checked on this router.") ||
              rows.length !== 4 || rows[0].querySelector("code").textContent !== data.peer ||
              !rows[0].textContent.includes("Connection lost") ||
              !rows.slice(1).every(row => row.textContent.includes("New texts received")) ||
              contains("device-text-messages", "Group text ")) throw new Error();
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
      case "groups_last": {
        stage = "last_review";
        if (!contains("device-text-status", "4 of 5 inboxes checked on this router.")) throw new Error();
        const review = [...field("device-text-reply-here").querySelectorAll("button")]
          .find(button => button.textContent === "Review last inbox · Receive only");
        review.click();
        if (field("device-text-router-saved").textContent !== data.router) throw new Error();
        expectSingleCheck("receive_inbox");
        if (field("device-text-single-display").value !== "summary") throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("last_summary", () => contains("device-text-status", "Chat left closed."));
        if (!contains("device-text-status", "5 of 5 inboxes checked on this router.") ||
            !contains("device-text-status", "New texts received") ||
            field("device-text-messages").textContent || !contains("device-text-title", "Reply pending") ||
            contains("device-text-reply-here", "Review next") || contains("device-text-reply-here", "Review last") ||
            contains("device-text-reply-here", "Recheck")) throw new Error();
        break;
      }
      case "groups_saved": {
        if (!data.disconnected) throw new Error();
        await reopen(false, "queue");
        await wait("verify_held_draft", () => contains("device-text-status", "One reply pending."));
        stage = "held_after_restart";
        const queue = field("device-text-unconfirmed");
        if (queue.children.length !== 1 || queue.querySelector("code")?.textContent !== data.peer ||
            !queue.textContent.includes("One unsent draft") || field("device-text-contact").value !== data.peer ||
            field("device-text-action").value !== "review_queue_inbox" || field("device-text-router").value ||
            field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        expectOnce("Held through group checks");
        if (field("device-text-messages").querySelectorAll("article").length !== 1) throw new Error();
        stage = "preview_saved_send";
        tap(field("device-text-reply-here"), "Review send with saved router");
        if (field("device-text-router").value !== data.router || field("device-text-contact").value !== data.peer ||
            !contains("device-text-submit", "Send reviewed replies") || field("device-text-pass").value ||
            field("device-text-consent").checked || !visible("device-text-activity") ||
            !contains("device-text-thread-messages", "Held through group checks")) throw new Error();
        // Leaving an authorized preview must not send, unlock the reader or discard the queue.
        pass("device-text-pass");
        click("#device-text-consent");
        tap(field("device-text-activity-chats"), "Read saved activity · 1 new text");
        await wait("locked_saved_activity", () => field("history-saved").value === data.peer &&
          contains("history-enter-hint", "oldest unread text"));
        if (field("device-text").open || field("device-text-pass").value || field("device-text-consent").checked ||
            field("device-text-thread-messages").textContent || field("device-text-activity-chats").children.length ||
            field("history-target-pass").value || field("history-view").textContent) throw new Error();
        click("#device-text-title");
        await wait("held_after_activity", () => field("device-text-action").value === "request_inbox" &&
          contains("device-text-unconfirmed", "One unsent draft"));
        stage = "saved_after_restart";
        const reviews = [...field("link-inbox-groups").querySelectorAll("button")];
        if (!reviews.some(b => b.textContent === "Review 3 inboxes") ||
            !reviews.some(b => b.textContent === "Receive only in 4 chats")) throw new Error();
        reviews.find(b => b.textContent === "Receive only").click();
        const saved = [field("device-text-contact").value,
          ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), box => box.value)];
        if (saved.length !== 3 || !data.saved.every(id => saved.includes(id)) ||
            field("device-text-router").value !== data.router || field("device-text-pass").value ||
            field("device-text-consent").checked || field("device-text-action").value !== "receive_inbox") throw new Error();
        // Start with the held chat in ordinary search, still offline.
        const directory = field("link-directory");
        let ready = directory.open;
        if (!ready) {
          directory.addEventListener("toggle", () => { ready = true; }, {once:true});
          click("#link-directory > summary");
        }
        await wait("search_held_chat", () => ready && visible("link-search"));
        set("link-search", data.peer);
        if (field("link-unread-only").checked || field("link-matches").querySelector("code")?.textContent !== data.peer)
          throw new Error();
        tap(field("link-matches"), "Read oldest update");
        await wait("held_reader", () => visible("history-target-pass") &&
          field("history-saved-id").textContent === data.peer && contains("history-enter-hint", "oldest unread text"));
        const firstRead = () => field("history-receive").querySelector('button[type="submit"]');
        if (firstRead().id !== "history-unopened" || field("history-view").textContent ||
            field("history-target-pass").value || field("device-text").open) throw new Error();
        for (const id of [data.peer, ...data.peers.filter(peer => peer !== data.peer)]) {
          const index = data.peers.indexOf(id);
          if (id !== data.peer) set("history-saved", id);
          pass("history-target-pass");
          firstRead().click();
          await wait("read_group_chat", () => contains("history-view", id) && contains("history-view", "Group text "));
          const rows = [...field("history-view").querySelectorAll("article p")].map(row => row.textContent);
          stage = "group_duplicates";
          if (firstRead().id !== "history-latest" || rows.filter(text => text.startsWith("Group text ")).length !== 1 ||
              !rows.includes("Group text " + index) || rows.includes("Held through group checks")) throw new Error();
        }
        break;
      }
      case "groups_edit":
      case "groups_followup": {
        const editing = data.step === "groups_edit";
        const original = editing ? "Held through group checks" : "Still held after editing";
        const draft = editing ? "Still held after editing" : "Unsent second reply";
        const incoming = editing ? "While editing the held reply" : "While writing a follow-up";
        if (editing) {
          await reopen(false, "queue");
          await wait("held_before_edit", () => contains("device-text-status", "One reply pending."));
        }
        expectOnce(original);
        if (editing) tap(field("device-text-messages"), "Edit reply");
        else tap(field("device-text-reply-here"), "Queue another reply");
        set("device-text-input", draft);
        stage = editing ? "edit_receive_review" : "followup_receive_review";
        if (!visible("device-text-check-draft") || field("device-text-router").value) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-check-draft");
        if (!visible("reply-activity-network") || field("reply-activity-router").textContent !== data.router ||
            field("reply-activity-contact").textContent !== data.peer || field("reply-activity-consent").checked ||
            field("reply-activity-pass").value || field("device-text-pass").value ||
            field("device-text-consent").checked) throw new Error();
        pass("reply-activity-pass");
        click("#reply-activity-consent");
        click("#reply-activity-read");
        await wait(editing ? "receive_while_editing" : "receive_during_followup",
          () => contains("device-text-thread-messages", incoming));
        const rows = [...field("device-text-thread-messages").querySelectorAll("article p")];
        for (const text of [incoming, original]) {
          if (rows.filter(row => row.textContent === text).length !== 1) throw new Error();
        }
        if (field("device-text-input").value !== draft || field("device-text-pass").value ||
            field("device-text-contact").value !== data.peer || field("device-text-consent").checked ||
            field("device-text-action").value !== (editing ? "review_queue_inbox" : "reply_inbox") ||
            !contains("device-text-submit", editing ? "Save edited reply" : "Queue another reply") ||
            field("reply-activity-pass").value || visible("reply-activity")) throw new Error();
        if (editing) await confirmLocal("save_after_receive", "Unsent reply updated");
        else {
          tap(field("device-text-reply-here"), "Cancel follow-up");
          await confirmLocal("review_after_receive", "One reply pending.");
        }
        expectOnce("Still held after editing");
        break;
      }
      case "groups_write": {
        if (!data.disconnected) throw new Error();
        await reopen(false, "write", {openInbox:false});
        await wait("choose_recipient", () => visible("link-search") && field("link-write-only").checked);
        const matches = field("link-matches");
        const ids = [...matches.querySelectorAll("code")].map(node => node.textContent);
        if (ids.length !== 4 || new Set(ids).size !== 4 || ids.includes(data.held) ||
            !ids.every(id => data.peers.includes(id)) || field("history-target").open) throw new Error();
        stage = "held_search";
        if (!visible("link-scan-search")) throw new Error();
        set("link-search", data.held);
        const held = matches.querySelector("details[open] article");
        if (held?.querySelector("code")?.textContent !== data.held ||
            matches.querySelectorAll("button").length !== 1 ||
            held.querySelector("button")?.textContent !== "View queued replies" ||
            visible("link-add-chat") || field("device-text").open || field("history-target").open) throw new Error();
        set("link-search", data.peer);
        if (matches.querySelectorAll("article").length !== 1 ||
            matches.querySelector("code")?.textContent !== data.peer) throw new Error();
        tap(matches, "Write a message");
        await wait("blank_composer", () => field("device-text-action").value === "reply_inbox" &&
          field("device-text-contact").value === data.peer && field("device-text-router").value === (data.queue ? "" : data.router));
        if (field("device-text-input").value || field("device-text-pass").value ||
            field("device-text-consent").checked || field("device-text-messages").children.length) throw new Error();
        set("device-text-input", data.queue ? "Before queue review" : "From the linked composer");
        if (data.queue) {
          click("#device-text-later");
          await confirmLocal("stage_second_chat", "Saved on this device");
        }
        break;
      }
      case "groups_receive_draft":
      case "groups_preview": {
        const receive = data.step === "groups_receive_draft";
        if (receive === Boolean(data.disconnected)) throw new Error();
        await reopen(false, "queue");
        const pending = field("device-text-unconfirmed");
        await wait("two_queues", () => pending.children.length === 2 && !field("device-text-messages").children.length);
        const row = id => [...pending.children].find(item => item.querySelector("code")?.textContent === id);
        if (!row(data.held) || !row(data.peer)) throw new Error();
        tap(row(data.peer), "View queued replies");
        await confirmLocal("review_selected_chat", "One reply pending.");
        expectOnce("Before queue review");
        if (receive) {
          const address = enterQueueAddress();
          pass("device-text-pass");
          click("#device-text-consent");
          tap(address, "Check for new texts · Receive only");
          stage = "queue_receive_only";
          expectSingleCheck("receive_inbox");
          if (field("device-text-single-display").value !== "summary") throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("receive_before_send", () => contains("device-text-status", "Chat left closed."));
          if (field("device-text-messages").children.length || field("device-text-thread-messages").textContent ||
              pending.children.length !== 2 || !row(data.held) || !row(data.peer)) throw new Error();
          break;
        }
        const readBesideQueue = async (original, draft, open) => {
          set("device-text-input", draft);
          pass("device-text-pass");
          click("#device-text-consent");
          open();
          if (!visible("reply-activity") || visible("reply-activity-network") || field("reply-activity-pass").value ||
              field("reply-activity-contact").textContent !== data.peer) throw new Error();
          pass("reply-activity-pass");
          click("#reply-activity-read");
          await wait("read_while_offline", () => contains("device-text-thread-messages", "Check before sending"));
          if (!contains("device-text-thread-messages", original) ||
              contains("device-text-thread-messages", "Held through group checks") ||
              field("device-text-input").value !== draft || field("device-text-contact").value !== data.peer ||
              field("device-text-router").value || field("device-text-pass").value ||
              field("device-text-consent").checked) throw new Error();
        };
        stage = "read_during_queue_edit";
        tap(field("device-text-messages"), "Edit reply");
        await readBesideQueue("Before queue review", "From the offline queue", () =>
          tap(field("device-text-activity-chats"), "Read saved activity · 1 new text"));
        await confirmLocal("save_after_read", "Unsent reply updated");
        expectOnce("From the offline queue");
        stage = "read_during_followup";
        tap(field("device-text-reply-here"), "Queue another reply");
        await readBesideQueue("From the offline queue", "Discard this follow-up", () =>
          click("#device-text-draft-latest"));
        tap(field("device-text-reply-here"), "Cancel follow-up");
        await confirmLocal("review_after_read", "One reply pending.");
        expectOnce("From the offline queue");
        reviewWithoutSavedRouter("From the offline queue");
        break;
      }
      case "groups_release": {
        stage = "confirm_selected_queue";
        expectSingleCheck("check_inbox");
        if (!contains("device-text-thread-messages", "From the offline queue")) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("queue_delivered", () => contains("device-text-status", "Reply delivered"));
        const pending = field("device-text-unconfirmed");
        if (pending.children.length !== 1 || pending.querySelector("code")?.textContent !== data.held ||
            !pending.textContent.includes("One unsent draft")) throw new Error();
        break;
      }
      case "groups_save_pair": {
        stage = "second_address";
        set("device-text-action", "receive_inbox");
        set("device-text-contact", data.pair[0]);
        const boxes = [...field("device-text-choices").querySelectorAll("input")];
        if (boxes.some(box => box.checked)) throw new Error();
        boxes.find(box => box.value === data.pair[1]).click();
        set("device-text-router", data.route);
        click("#device-text-remember");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("pair_saved", () => contains("device-text-status", "Checked 2 of 2 inboxes."));
        const rows = [...field("device-text-messages").querySelectorAll("article")];
        if (rows.length !== 2 || rows.some(row => !row.textContent.includes("Router saved on this device"))) throw new Error();
        break;
      }
      case "groups_routes": {
        await reopen(false, "receive", {openInbox:false});
        const review = async (list, ids, route, incoming) => {
          stage = "separate_addresses";
          const row = [...list.querySelectorAll("article")].find(item => item.querySelectorAll("code").length === ids.length);
          if (!row || [...row.querySelectorAll("code")].some(code => !ids.includes(code.textContent))) throw new Error();
          tap(row, "Review " + ids.length + " inboxes");
          await wait("separate_selection", () => field("device-text-router").value === route);
          const selected = [field("device-text-contact").value,
            ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), box => box.value)];
          if (selected.length !== ids.length || !ids.every(id => selected.includes(id)) ||
              field("device-text-action").value !== "receive_inbox" || field("device-text-pass").value ||
              field("device-text-consent").checked || field("device-text-sync").checked ||
              field("device-text-remember").checked || !field("device-text-summary").checked) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("separate_receive", () => contains("device-text-status", "Checked " + ids.length + " of " + ids.length));
          const rows = [...field("device-text-messages").querySelectorAll("article")];
          if (rows.length !== ids.length || rows.some(item => item.textContent.includes("New texts received") !==
              (item.querySelector("code").textContent === incoming))) throw new Error();
        };
        await review(field("link-receive-choices"), data.pair, data.route, data.pair[0]);
        stage = "remaining_three";
        const next = [...field("device-text-reply-here").querySelectorAll("details")]
          .find(item => item.querySelector("summary").textContent === "Unchecked since sign-in (3)");
        if (!next || next.querySelectorAll("article").length !== 1) throw new Error();
        next.querySelector("summary").click();
        await review(next, data.saved, data.router, data.held);
        stage = "routes_complete";
        const queue = field("device-text-unconfirmed");
        if (!contains("device-text-status", "All ready inboxes checked since sign-in") ||
            queue.children.length !== 1 || queue.querySelector("code")?.textContent !== data.held ||
            !queue.textContent.includes("One unsent draft")) throw new Error();
        break;
      }
      case "groups_send":
        stage = "confirm_recipient";
        if (field("device-text-contact").value !== data.peer || field("device-text-router").value !== data.router ||
            field("device-text-input").value !== "From the linked composer" || field("device-text-pass").value ||
            field("device-text-consent").checked) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("composer_sent", () => contains("device-text-status", "Reply delivered"));
        expectOnce("From the linked composer");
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
        if (!data.recovered) {
          const rows = [...field("device-text-messages").querySelectorAll("article")];
          for (const id of [data.peer, data.other]) {
            const row = rows.find(item => item.querySelector("code")?.textContent === id);
            if (!row?.textContent.includes("1 new text") ||
                row.textContent.includes("1 unseen linked reply") !== (id === data.peer) ||
                ![...row.querySelectorAll("button")].some(b => b.textContent === "Read oldest update")) throw new Error();
          }
        }
        submit("receive_inbox", {display:"summary"});
        await wait("single_summary", () => contains("device-text-status", "Chat left closed."));
        if (!contains("device-text-status", "1 new text · 1 unseen linked reply") ||
            field("device-text-messages").children.length || field("device-text-pass").value ||
            field("device-text-single-display").value !== "latest" || field("device-text-consent").checked ||
            !contains("device-text-reply-here", "Read saved copy")) throw new Error();
        // Stop at the passphrase. The next step restarts offline and must
        // still find both reminders and the original linked reply.
        stage = "summary_to_reader";
        tap(field("device-text-reply-here"), "Read oldest update");
        await wait("summary_reader", () => visible("history-activity") &&
          field("history-saved-id").textContent === data.peer);
        if (field("history-read-actions").firstElementChild !== field("history-activity") ||
            field("history-target-pass").value || field("history-view").textContent ||
            !contains("history-unopened", "(1)") || !contains("history-linked-replies", "(1)")) throw new Error();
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
      case "draft_summary":
        submit("receive_inbox", {display:"summary"});
        await wait("draft_summary", () => contains("device-text-status", "Chat left closed."));
        if (!contains("device-text-status", "1 unseen linked reply") ||
            field("device-text-messages").children.length || field("link-saved-chats").children.length !== 2) throw new Error();
        break;
      case "draft_activity": {
        if (!data.disconnected) throw new Error();
        await reopen();
        set("device-text-action", "reply_inbox");
        set("device-text-contact", data.peer);
        set("device-text-router", data.router);
        set("device-text-input", "Phone editor only");
        pass("device-text-pass");
        click("#device-text-consent");
        stage = "draft_read_prompt";
        const read = () => tap(field("device-text-activity-chats"), "Read saved activity · 1 unseen linked reply");
        read();
        if (!visible("reply-activity") || field("reply-activity-contact").textContent !== data.peer ||
            field("device-text-pass").value || field("device-text-consent").checked ||
            field("reply-activity-pass").value || contains("reply-activity", "Phone editor only")) throw new Error();
        pass("reply-activity-pass");
        click("#reply-activity-cancel");
        if (visible("reply-activity") || field("reply-activity-pass").value ||
            field("device-text-input").value !== "Phone editor only" || field("link-saved-chats").children.length !== 2)
          throw new Error();
        read();
        pass("reply-activity-pass");
        click("#reply-activity-read");
        await wait("read_beside_draft", () => contains("device-text-thread-messages", "Linux while drafting"));
        stage = "draft_isolation";
        const rows = [...field("device-text-thread-messages").querySelectorAll("article")];
        const latest = rows.filter(row => row.querySelector("p")?.textContent === "Linux while drafting");
        const unread = field("link-saved-chats").querySelectorAll("button");
        if (latest.length !== 1 || latest[0] !== document.activeElement ||
            latest[0].querySelector("small")?.textContent !== "You · Another linked device" ||
            contains("device-text-thread-messages", "Separate unread chat") ||
            unread.length !== 1 || unread[0].value !== data.other || visible("device-text-activity") ||
            field("device-text-input").value !== "Phone editor only" || field("device-text-router").value !== data.router ||
            field("device-text-contact").value !== data.peer || field("device-text-pass").value ||
            field("device-text-consent").checked || field("reply-activity-pass").value || visible("reply-activity"))
          throw new Error();
        break;
      }
      case "draft_recent": {
        if (!data.disconnected) throw new Error();
        await reopen();
        set("device-text-action", "reply_inbox");
        set("device-text-contact", data.peer);
        set("device-text-router", "");
        set("device-text-input", "Phone editor only");
        stage = "draft_offline";
        if (!visible("device-text-draft-latest") || visible("device-text-check-draft")) throw new Error();
        click("#device-text-draft-latest");
        if (visible("reply-activity-network") || field("reply-activity-contact").textContent !== data.peer ||
            !contains("reply-activity-read", "Read saved page 1")) throw new Error();
        pass("reply-activity-pass");
        click("#reply-activity-read");
        await wait("draft_recent_page", () => contains("device-text-thread-messages", "Linux while drafting"));
        if (field("device-text-router").value || field("device-text-input").value !== "Phone editor only" ||
            visible("device-text-draft-newer") || visible("device-text-draft-older") ||
            contains("device-text-thread-messages", "Separate unread chat")) throw new Error();
        break;
      }
      case "draft_receive": {
        set("device-text-router", data.router);
        stage = "draft_receive_review";
        if (!visible("device-text-check-draft") || !contains("device-text-thread-messages", "Linux while drafting"))
          throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-check-draft");
        if (!visible("reply-activity-network") || field("reply-activity-router").textContent !== data.router ||
            field("reply-activity-contact").textContent !== data.peer || field("reply-activity-consent").checked ||
            field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        pass("reply-activity-pass");
        click("#reply-activity-consent");
        click("#reply-activity-read");
        await wait("draft_incoming", () => contains("device-text-thread-messages", "While Android writes"));
        const unread = field("link-saved-chats").querySelectorAll("button");
        const rows = [...field("device-text-thread-messages").querySelectorAll("article")];
        const incoming = rows.filter(row => row.querySelector("p")?.textContent === "While Android writes");
        if (incoming.length !== 1 || incoming[0] !== document.activeElement || unread.length !== 1 ||
            unread[0].value !== data.other || field("device-text-input").value !== "Phone editor only" ||
            field("reply-activity-pass").value || field("device-text-pass").value || field("device-text-consent").checked)
          throw new Error();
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
        const expected = data.mixed ? ["Written on Android", "Written on Linux", "Second Linux reply", "Linux while drafting"]
          : ["Written on Android", "Written on Linux"];
        if (outgoing.length !== expected.length || outgoing.some((row, i) => row.textContent !== expected[i])) throw new Error();
        const checkOrigins = () => {
          const labels = [...field("device-text-messages").querySelectorAll("article.outgoing small")];
          if (labels.length !== expected.length || labels[0].textContent !== "You" ||
              labels.slice(1).some(label => label.textContent !== "You · Another linked device")) throw new Error();
        };
        checkOrigins();
        submit("receive_inbox", {remember:data.remember});
        await wait("sharing_repeat", () => contains("device-text-status", "No new texts"));
        if (data.remember && !contains("device-text-status", "Router saved on this device")) throw new Error();
        expectOnce("Written on Android", "Written on Linux");
        if (data.copied) expectOnce("After the short check");
        if (data.mixed) expectOnce("After the Linux reply", "Second Linux reply", "Open this chat only",
          "Linux while drafting", "While Android writes");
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
      case "before_removal":
        submit("reply_inbox", {input:"Before removal"});
        await wait("unconfirmed_removal", () => contains("device-text-status", "Reply pending"));
        if (contains("device-text-status", "Reply delivered")) throw new Error();
        await appendOffline("Held during removal", 2);
        break;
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
        if (data.pausedRenewals) {
          if (field("link-search").value || rows.length !== 2 || !visible("link-paused-renewals")) throw new Error();
          for (const id of [data.peer, data.other]) {
            const row = rows.find(item => item.querySelector("code")?.textContent === id);
            if (!row?.textContent.includes("Device list changed") || has(row, "Write a message") ||
                !has(row, "Receive only") || !has(row, "Renew this inbox")) throw new Error();
          }
          break;
        }
        if (field("link-search").value || paused?.querySelector("code")?.textContent !== data.peer ||
            !paused.textContent.includes("Device list changed") || has(paused, "Write a message") ||
            !has(paused, "Receive only") || has(paused, "Renew this inbox") === data.held ||
            has(paused, "View queued replies") !== data.held) {
          throw new Error();
        }
        if (data.held) break;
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
      case "paused_receipt":
        if (!data.disconnected) throw new Error();
        await reopen(false, "queue");
        await wait("paused_queue", () => contains("device-text-status", "2 replies pending"));
        expectOnce("Before removal", "Held during removal");
        stage = "paused_actions";
        if (!contains("device-text-status", "Sending and retries paused") ||
            !contains("device-text-messages", "Awaiting receipt") ||
            contains("device-text-messages", "Renew and keep") ||
            field("device-text-reply-here").querySelectorAll("button").length !== 1 ||
            field("device-text-router").value || field("device-text-contact").value !== data.peer) throw new Error();
        tap(field("device-text-reply-here"), "Check for receipt · Receive only");
        expectSingleCheck("receive_inbox");
        if (field("device-text-single-display").value !== "summary") throw new Error();
        break;
      case "collect_paused":
        expectSingleCheck("receive_inbox");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("removed_receipt", () => contains("device-text-status", "One reply confirmed"));
        if (!contains("device-text-status", "Sending and retries paused") ||
            !contains("device-text-unconfirmed", "One unsent draft") || field("device-text-messages").textContent ||
            !contains("device-text-status", "Chat left closed.")) throw new Error();
        break;
      case "renew_paused": {
        await reopen(false, "queue");
        await wait("remaining_draft", () => contains("device-text-status", "One reply pending."));
        expectOnce("Held during removal");
        stage = "paused_renewal";
        if (!contains("device-text-status", "Device list changed") ||
            contains("device-text-messages", "Before removal") || field("device-text-reply-here").children.length) throw new Error();
        tap(field("device-text-messages"), "Renew and keep unsent replies");
        set("device-text-duration", data.duration);
        const action = field("device-text-action").value;
        if (!["renew_inbox", "send_renewal_inbox"].includes(action) ||
            !contains("device-text-consent-label", "Keep the reviewed unsent replies")) throw new Error();
        expectSingleCheck(action);
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("paused_request", () => visible("device-text-output"));
        if (!contains("device-text-pending", "Unsent replies expire")) throw new Error();
        reply.code = field("device-text-code").value;
        break;
      }
      case "first_renewed":
      case "sharing_renewed":
        submit("finish_inbox", { input: data.copy });
        await wait("renewal_confirmed", () => contains("device-text-status", "Renewal confirmed"));
        submit("receive_inbox");
        await wait("renewal_ready", () => contains("device-text-status", data.held ? "No replies sent" : "You can reply"));
        if (contains("device-text-status", "Linked reply sharing allowed") !== !!data.renewedBody) throw new Error();
        if (data.held) {
          expectOnce("Before removal");
          if (contains("device-text-messages", "Held during removal") ||
              !contains("device-text-status", "Reply pending")) throw new Error();
          submit("check_inbox");
          await wait("release_after_removal", () => contains("device-text-status", "Reply delivered"));
          expectOnce("Before removal", "Held during removal");
          expectNoPendingReply();
        }
        submit("reply_inbox", { input: data.renewedBody || "After renewal" });
        await wait("renewed_send", () => contains("device-text-status", "Reply delivered"));
        expectOnce(data.renewedBody || "After renewal");
        if (!data.renewedBody || data.step === "first_renewed") expectOnce("Written on Android", "Written on Linux");
        break;
      case "resume":
        await wait("saved_sign_in", () => field("link-new").open && contains("gate-vault-discovery", "Saved device link found"));
        await reopen();
        if (!data.router.startsWith("127.0.0.1:")) {
          // A different canonical key at the approved address must fail before enrollment.
          const router = data.router.replace(/#(.)/, (_, first) => first === "A" ? "#B" : "#A");
          submit(data.routed ? "send_request_inbox" : "request_inbox", { router });
          // Newer versions reject a mismatched Lab pin in the form,
          // before the engine can return the older setup error.
          if (field("device-text-router-warning")) {
            await wait("wrong_router", () => visible("device-text-router-warning") &&
              contains("device-text-router-warning", "doesn’t match the Lab router") &&
              !field("device-text-pass").value && !field("device-text-consent").checked &&
              !field("device-text-remember").checked && document.activeElement === field("device-text-router"));
          } else {
            await wait("wrong_router", () => contains("device-text-status", "Check the IDs, router key"));
          }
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
            let setupIds = [data.peer, data.other];
            if (data.searchSetup) {
              setupIds = await reviewSetupPair(setupIds, "link-search-setup", "send_request_inbox", saved);
            } else if (data.saved_setup) chooseConversation("Set up 2 inboxes", "send_request_inbox", saved, data.other);
            else boxes[0].click();
            if (data.keepSharing) {
              set("device-text-duration", "preview_with_replies");
              if (!contains("device-text-consent-label", "copy new replies between")) throw new Error();
            }
            if (field("device-text-pass").value || field("device-text-consent").checked ||
                field("device-text-choices").querySelector("input:checked")?.value !== setupIds[1] ||
                field("device-text-sync").checked) throw new Error();
            pass("device-text-pass");
            click("#device-text-consent");
            click("#device-text-submit");
            await wait("group_requests", () => !field("device-text-submit").disabled);
            const rows = field("device-text-messages").querySelectorAll("article");
            if (rows.length !== 2 || visible("device-text-output") || field("device-text-code").value ||
                field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
            for (const [index, id] of setupIds.entries()) {
              if (rows[index].querySelector("code").textContent !== id ||
                  !rows[index].textContent.includes("Delivery unconfirmed") ||
                  !rows[index].textContent.includes("Both approvals due by") ||
                  !rows[index].textContent.includes("Inbox deadline")) throw new Error();
            }
            stage = "review_first_check";
            click("#device-text-reply-here button");
            const selected = field("device-text-choices").querySelectorAll("input:checked");
            if (field("device-text-action").value !== "check_inbox" ||
                field("device-text-contact").value !== setupIds[0] || selected.length !== 1 ||
                selected[0].value !== setupIds[1] || field("device-text-router").value !== data.router ||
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
        if (data.pickPrivatePin) {
          set("device-text-router", "");
          await wait("private_pin_ready", () => visible("device-text-use-lab-router"));
          pass("device-text-pass");
          click("#device-text-consent");
          break;
        }
        // The driver performs a trusted tap before resuming at privatepin.
      case "privatepin":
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
        if (data.privateRecovery) set("device-text-router", data.router);
        else chooseHistoryRouter();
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
        if (data.privateRecovery) {
          const texts = ["First after recovery", "Second after recovery"];
          const replies = ["First recovered reply", "Second recovered reply"];
          for (const [i, contact] of [data.peer, data.other].entries()) {
            submit("reply_inbox", {contact, input:replies[i]});
            await wait("private_recovery_reply", () => contains("device-text-status", "Reply delivered"));
            expectOnce(texts[i], replies[i]);
            if (["Before linking", texts[1-i], replies[1-i]].some(text => contains("device-text-messages", text)))
              throw new Error();
          }
        }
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
            if (data.searchSetup) await reviewSetupPair(ids, "link-search-wait", "receive_inbox", "");
            else buttons[0].click();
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
          if (data.searchSetup && !field("device-text-wait-for-setup").checked) throw new Error();
          if (!contains("link-matches", "must approve by") || !contains("link-matches", "Retry inbox setup")) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("receive_setup", () => contains("device-text-status", "Checked 2 of 2"),
            data.searchSetup ? 35000 : 18000);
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
      case "search_saved": {
        if (!data.disconnected) throw new Error();
        await reopen();
        if (!field("link-directory").open) click("#link-directory > summary");
        set("link-search", data.peer);
        const list = field("link-matches");
        const search = [...list.querySelectorAll("button")].find(b => b.textContent === "Search this chat");
        stage = "search_directory";
        if (list.children.length !== 1 || list.querySelector("code")?.textContent !== data.peer ||
            !search?.getClientRects().length || !contains("link-matches", "1 new text") ||
            contains("link-matches", "While away")) throw new Error();
        search.click();
        await wait("search_open", () => visible("history-query") && document.activeElement === field("history-query"));
        if (field("history-saved-id").textContent !== data.peer || field("history-search-pass").value ||
            visible("history-receive") || field("history-search-results").children.length) throw new Error();
        set("history-query", "wHiLe AwAy");
        pass("history-search-pass");
        click('button[value="history_search"]');
        const results = field("history-search-results");
        await wait("search_match", () => !field("history-query").disabled && results.children.length);
        if (results.children.length !== 1 || !visible("history-search-results") ||
            results.querySelector("article.incoming p mark")?.textContent !== "While away" ||
            field("history-search-pass").value || field("history-view").textContent ||
            !contains("link-saved-chats", "1 new text")) throw new Error();
        // Move focus off the keyboard before sending a real Android Back key.
        results.focus();
        break;
      }
      case "search_back":
        await wait("back_to_reader", () => !field("history-find").open && visible("history-receive"));
        if (field("history-query").value || field("history-search-results").textContent ||
            field("history-search-status").textContent || field("history-search-pass").value ||
            field("history-view").textContent || field("history-saved-id").textContent !== data.peer ||
            !visible("history-unopened") || !contains("history-unopened", "(1)")) throw new Error();
        break;
      case "unsaved_pair": {
        if (data.searched) {
          await wait("back_to_directory", () => !field("history-target").open && visible("link-search"));
          const rows = field("link-matches").querySelectorAll("article");
          if (field("link-search").value !== data.peer || rows.length !== 1 || !rows[0].getClientRects().length ||
              rows[0].querySelector("code")?.textContent !== data.peer || !contains("link-matches", "1 new text") ||
              contains("link-matches", "While away") || field("history-search-results").textContent) throw new Error();
          click("#device-text-title");
          await wait("return_to_inbox", () => field("device-text-action").value === "request_inbox");
        } else await reopen();
        const ids = [data.peer, data.other];
        if (data.shortWait) {
          set("device-text-action", "receive_inbox");
          set("device-text-contact", data.peer);
          set("device-text-router", data.router);
          chooseShortWait(1);
          expectSingleCheck("receive_inbox", true);
        }
        reviewGroup("link-inbox-groups", "receive_inbox", ids, "");
        stage = "unsaved_selection";
        if (visible("device-text-use-router") || !field("device-text-summary").checked ||
            field("device-text-wait-for-text").checked) throw new Error();
        set("device-text-router", data.router);
        if (field("device-text-pass").value || field("device-text-consent").checked ||
            field("device-text-remember").checked) throw new Error();
        if (data.shortWait) chooseShortWait(2);
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        if (data.shortWait && !contains("device-text-status", "Waiting up to 30 seconds for texts")) throw new Error();
        await wait("unsaved_receive", () => contains("device-text-status", "Checked 2 of 2 inboxes"),
          data.shortWait ? 37000 : 18000);
        const rows = [...field("device-text-messages").querySelectorAll("article")];
        stage = "unsaved_result";
        if (rows.length !== 2 || !ids.every(id => rows.some(row => row.querySelector("code")?.textContent === id &&
            row.textContent.includes("No new texts"))) || visible("device-text-use-router") ||
            !contains("link-inbox-groups", "Receive only in 2 chats") ||
            field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        break;
      }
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
      case "shared_reply": {
        const compose = [...field("device-text-reply-here").querySelectorAll("button")]
          .find(button => button.textContent === "Reply in this chat");
        compose.click();
        if (!visible("device-text-input") || field("device-text-input").value ||
            field("device-text-contact").value !== data.peer || field("device-text-router").value !== data.router ||
            field("device-text-action").value !== "reply_inbox") throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        break;
      }
      case "reply":
        if (data.disconnected) {
          stage = "reply_in_chat";
          if (data.shared) {
            await wait("android_shared_draft", () => field("device-text-input").value === "From the second device");
            if (!contains("device-text-status", "Draft only") || contains("device-text-title", "Reply pending") ||
                field("device-text-submit").disabled || field("device-text-later").checked) throw new Error();
          } else {
            const compose = [...field("device-text-reply-here").querySelectorAll("button")]
              .find(button => button.textContent === "Reply in this chat");
            compose.click();
            set("device-text-input", "From the second device");
          }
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
          if (data.followup) {
            stage = "review_before_share";
            const action = label => [...field("device-text-reply-here").querySelectorAll("button")]
              .find(button => button.textContent === label);
            action("View queued replies").click();
            expectSingleCheck("review_queue_inbox");
            pass("device-text-pass");
            click("#device-text-consent");
            click("#device-text-submit");
            await wait("queue_before_share", () => contains("device-text-messages", "Remove before retry"));
            action("Queue another reply").click();
            expectSingleCheck("reply_inbox");
            if (!contains("device-text-thread", "From the second device") ||
                !contains("device-text-thread", "Remove before retry")) throw new Error();
            pass("device-text-pass");
            click("#device-text-consent");
            break;
          }
          await appendOffline("Original follow-up draft", 3);
          selectPendingCheck();
          break;
        }
        await openChatAction("Reply from this device", "reply_inbox", data.labChat ? data.router : "");
        stage = "saved_page_reply";
        set("device-text-input", "From the second device");
        if (data.labChat) {
          if (visible("device-text-use-router") || field("device-text-remember").checked) throw new Error();
        } else if (visible("device-text-use-router")) {
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-use-router");
        } else set("device-text-router", data.router);
        if (field("device-text-input").value !== "From the second device" ||
            field("device-text-router").value !== data.router) throw new Error();
        if (!visible("device-text-thread") || !contains("device-text-thread", "Saved page 1") ||
            !contains("device-text-thread", "While away") || contains("device-text-thread", "Second contact only") ||
            field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        chooseConversation("Write a message", "reply_inbox",
          data.labChat || field("device-text-router-saved").textContent ? data.router : "", null, "From the second device");
        if (visible("device-text-thread")) throw new Error();
        if (!data.labChat) set("device-text-router", data.router);
        set("device-text-input", data.staged ? "Original first draft" : "From the second device");
        if (data.staged) {
          stage = "queue_first_reply";
          click("#device-text-later");
          if (!field("device-text-later").checked || !contains("device-text-submit", "Queue reply")) throw new Error();
          if (data.labChat && field("device-text-router").value) throw new Error();
        }
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("pending", () => contains("device-text-status", "Reply pending"));
        if (data.staged && !contains("device-text-status", "Saved on this device")) throw new Error();
        if (!contains("device-text-title", "Reply pending")) throw new Error();
        await appendOffline("Remove before retry", 2, data.labChat && data.staged ? "" : data.router);
        await appendOffline("Original follow-up draft", 3, data.labChat && data.staged ? "" : data.router);
        break;
      case "shared_followup": {
        if (!data.shared || !data.disconnected) throw new Error();
        const text = "Original follow-up draft";
        await wait("android_shared_followup", () => field("device-text-input").value === text);
        if (field("device-text-pass").value || field("device-text-consent").checked ||
            field("device-text-contact").value !== data.peer || field("device-text-router").value !== data.router ||
            !contains("device-text-status", "Draft only") || !contains("device-text-consent-label", "Do not connect") ||
            field("device-text-thread-messages").children.length !== 2) throw new Error();
        await saveFollowup(text, 3);
        selectPendingCheck();
        break;
      }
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
        if (data.mixed) {
          reviewGroup("link-inbox-groups", "receive_inbox", [data.peer, data.other], "");
          if (!contains("link-inbox-groups", "Only some chats") || !visible("device-text-setup-source")) throw new Error();
          chooseHistoryRouter(true);
          if (field("device-text-action").value !== "receive_inbox" ||
              !field("device-text-summary").checked || field("device-text-background").checked) throw new Error();
        }
        if (data.remember) {
          reviewGroup("link-inbox-groups", "check_inbox", [data.peer]);
          if (!contains("link-inbox-groups", "Reply pending")) throw new Error();
        }
        selectReminder("#device-text-unconfirmed button", "review_queue_inbox", "View queued replies");
        chooseConversation("View queued replies", "review_queue_inbox", data.remember ? data.router : "");
        submit("review_queue_inbox", { selected: true });
        await wait("queue_review", () => contains("device-text-status", "3 replies pending"));
        const pending = [...field("device-text-messages").querySelectorAll("article")];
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
        }
        break;
      }
      case "editpending": {
        const pending = [...field("device-text-messages").querySelectorAll("article")];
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
        if (data.singleReceipt) break;
        if (data.staged) await openChatAction("Receive only", "receive_inbox");
        else await openChatAction("Check for receipt · Receive only", "receive_inbox", data.remember ? data.router : "");
        break;
      }
      case "single_receipt": {
        await reopen(false, "queue");
        await wait("lab_receipt_queue", () => contains("device-text-status", "2 replies pending"));
        expectOnce("From the second device", "After offline restart");
        stage = "lab_receipt_shortcut";
        if (field("device-text-router").value || visible("device-text-use-router") ||
            !contains("device-text-messages", "Awaiting receipt")) throw new Error();
        tap(field("device-text-reply-here"), "Check for receipt · Receive only with lab router");
        expectSingleCheck("receive_inbox");
        if (field("device-text-single-display").value !== "summary") throw new Error();
        const label = "Check for receipt · Receive only";
        chooseConversation(label, "receive_inbox", data.router);
        expectSingleCheck("receive_inbox");
        pass("device-text-pass");
        click("#device-text-consent");
        await openChatAction(label, "receive_inbox", data.router);
        expectSingleCheck("receive_inbox");
        if (field("device-text-single-display").value !== "summary") throw new Error();
        break;
      }
      case "second_pending":
        submit("reply_inbox", {input:"Another pending reply"});
        await wait("second_in_flight", () => contains("device-text-status", "Reply pending") &&
          field("device-text-unconfirmed").querySelectorAll("article").length === 2);
        break;
      case "receipt_group":
        await reopen();
        stage = "select_receipts";
        reviewReceivePair("device-text-receipt-choices", "Review receipt check for 2 chats");
        break;
      case "receive_only": {
        stage = "hold_queue";
        if (data.singleReceipt) {
          expectSingleCheck("receive_inbox");
          if (field("device-text-single-display").value !== "summary") throw new Error();
        } else if (!data.receiptGroup) {
          if (field("device-text-action").value !== "receive_inbox" ||
              field("device-text-contact").value !== data.peer || field("device-text-consent").checked) throw new Error();
          chooseConversation(data.staged ? "Receive only" : "Check for receipt · Receive only",
            "receive_inbox", data.remember ? data.router : "");
          if (data.remember) reviewGroup("link-inbox-groups", "receive_inbox", [data.peer]);
          else {
            set("device-text-router", data.router);
            if (!data.staged) set("device-text-single-display", "latest");
          }
        }
        if (data.remember && !data.receiptGroup) {
          stage = "group_read_consent";
          const other = [...field("device-text-choices").querySelectorAll("input")]
            .find(box => box.value === data.other);
          if (!other || other.checked || visible("device-text-read-single")) throw new Error();
          other.click();
          set("device-text-router", data.router);
        }
        if (data.remember) {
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
        if (!visible("device-text-retries") || contains("device-text-messages", "After offline restart")) throw new Error();
        if (data.late_receipt) {
          stage = "group_late_receipt";
          if (data.receiptGroup && (visible("device-text-receipt-choices") ||
              !contains(summary, "One reply confirmed. No replies sent during this check.") ||
              field("device-text-unconfirmed").querySelectorAll("article").length !== 1 ||
              field("device-text-unconfirmed").querySelector("code")?.textContent !== data.peer)) throw new Error();
          if (!contains(summary, "One reply confirmed. Reply pending.") || !contains(summary, "One unsent draft") ||
              contains(summary, "awaits a receipt") || contains(summary, "2 replies pending")) throw new Error();
        } else if (!contains(summary, "2 replies pending")) throw new Error();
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
        if (data.singleReceipt) {
          stage = "single_receipt_closed";
          if (!contains(summary, "Chat left closed.") || visible("device-text-receipt-choices") ||
              field("device-text-messages").children.length) throw new Error();
        } else expectOnce("While replies are queued");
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
        if (!contains("device-text-status", data.late_receipt ? "Reply delivered to the contact." : "2 replies delivered")) {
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
        if (data.atSignIn) {
          await reopen(false, "sync");
          await wait("history_at_sign_in", () => field("device-text-action").value === "sync_history");
          const selected = [field("device-text-contact").value,
            ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), box => box.value)];
          if (selected.length !== 2 || !selected.includes(data.peer) || !selected.includes(data.other) ||
              field("device-text-router").value !== data.router || field("device-text-pass").value ||
              field("device-text-consent").checked || !field("device-text-summary").checked ||
              field("device-text-messages").textContent || field("history-view").textContent) throw new Error();
        } else {
          await reopen();
          reviewGroup("link-history-groups", "sync_history", [data.peer, data.other]);
        }
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("shared_reopened", () => contains("device-text-status", "of 2 chats up to date"), 35000);
        stage = "shared_reopened_partial";
        if (!contains("device-text-status", "2 of 2 chats up to date")) throw new Error();
        submit("forget_router_history");
        await wait("forget_history", () => contains("device-text-status", "History router removed"));
        reviewGroup("link-history-groups", "sync_history", [data.other]);
        reviewGroup("link-history-groups", "sync_history", [data.peer, data.other], "");
        chooseHistoryRouter();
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
        expectPrivateRenewalOnly();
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
        expectPrivateRenewalOnly();
        if (!data.disconnected) throw new Error();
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
        await reopen(false, "receive");
        const ids = [data.peer, data.other];
        const checkPair = () => {
          const selected = [field("device-text-contact").value,
            ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), box => box.value)];
          if (selected.length !== 2 || !ids.every(id => selected.includes(id)) ||
              field("device-text-action").value !== "receive_inbox" || field("device-text-router").value ||
              field("device-text-pass").value || field("device-text-consent").checked ||
              field("device-text-sync").checked || field("device-text-remember").checked ||
              !field("device-text-summary").checked || field("device-text-messages").textContent ||
              field("device-text-outbox").children.length) throw new Error();
        };
        await wait("sign_in_receive", () => field("device-text-action").value === "receive_inbox");
        if (field("link-inbox-groups").children.length || field("link-receive-choices").children.length ||
            !contains("device-text-use-router", "Use matching history router")) throw new Error();
        checkPair();
        reviewGroup("link-history-groups", "receive_inbox", ids, "");
        // Put the held draft in the additional chat. Neither the earlier
        // receive review nor a change of action can supply send consent.
        stage = "pending_second_chat";
        set("device-text-action", "check_inbox");
        set("device-text-contact", data.other);
        if (visible("device-text-outbox")) throw new Error();
        const extra = [...field("device-text-choices").querySelectorAll("input")].find(box => box.value === data.peer);
        extra.click();
        const warning = field("device-text-outbox");
        if (!visible(warning.id) || warning.querySelectorAll("code").length !== 1 ||
            warning.querySelector("code").textContent !== data.peer || !warning.textContent.includes("One unsent draft") ||
            warning.textContent.includes("Before offline edit") || warning.scrollWidth > warning.clientWidth) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        tap(warning, "Switch to Receive only");
        stage = "keep_both_inboxes";
        checkPair();
        if (field("device-text-contact").value !== data.other) throw new Error();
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
        if (data.search) {
          click("#device-text-title");
          if (!field("link-directory").open) click("#link-directory > summary");
          await wait("search_camera", () => !field("device-text").open && !field("history-target").open &&
            visible("link-scan-search") && !field("link-search").value);
        }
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
        if (data.search) await reviewSearchPair(sync, ids);
        else reviewGroup(sync ? "link-inbox-groups" : "link-history-groups",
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
          const label = field("device-text-router").value ? "Review send" : "Review send with matching history router";
          const review = [...field("device-text-reply-here").querySelectorAll("button")]
            .find(button => button.textContent === label);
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
        // Review with no address. Only the explicit shortcut can supply
        // the history router for the subsequent send confirmation.
        set("device-text-router", "");
        await confirmLocal("appended_queue", "No messages sent during review");
        if (field("device-text-router").value || !contains("device-text-reply-here",
            "Review send with matching history router")) throw new Error();
        reviewSend("Held until retry", "Second queued reply");
        break;
      }
      case "save_queue_route":
        stage = "hold_before_save";
        tap(field("device-text-reply-here"), "Keep queued");
        submit("receive_inbox", {remember:true, display:"summary"});
        await wait("save_queue_route", () => contains("device-text-status", "Router saved on this device"));
        if (!contains("device-text-status", "No replies sent during this check") ||
            !contains("device-text-status", "2 replies pending") || field("device-text-messages").textContent) throw new Error();
        break;
      case "preview_draft_renewal":
      case "review_late_receipt": {
        if (!data.disconnected) throw new Error();
        const late = data.step === "review_late_receipt";
        await reopen(false, "queue");
        await wait("offline_held_pair", () => contains("device-text-status", "2 replies pending"));
        expectOnce("Held until retry", "Second queued reply");
        stage = "offline_queue_state";
        const list = field("device-text-messages");
        const actions = field("device-text-reply-here");
        if (field("device-text-contact").value !== data.peer || field("device-text-router").value ||
            field("device-text-pass").value || field("device-text-consent").checked ||
            contains("device-text-messages", "Awaiting receipt") !== late ||
            contains("device-text-messages", "Renew and keep unsent replies") === late ||
            contains("device-text-reply-here", "Check for receipt") !== late) throw new Error();
        if (late) {
          stage = "saved_retry_preview";
          tap(actions, "Review retry with saved router");
          expectSingleCheck("check_inbox");
          if (!contains("device-text-submit", "Retry reviewed replies") ||
              !contains("device-text-consent-label", "may already have arrived") ||
              !contains("device-text-thread-messages", "Second queued reply")) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          tap(actions, "Keep queued");
        } else {
          stage = "saved_renewal_preview";
          tap(list, "Renew and keep unsent replies");
          expectSingleCheck("send_renewal_inbox");
          pass("device-text-pass");
          click("#device-text-consent");
          set("device-text-duration", "one_day");
          expectSingleCheck("send_renewal_inbox");
          if (!contains("device-text-consent-label", "Keep the reviewed unsent replies")) throw new Error();
          set("device-text-action", "review_queue_inbox");
        }
        await confirmLocal("review_held_pair", "2 replies pending");
        expectOnce("Held until retry", "Second queued reply");
        stage = "saved_queue_action";
        tap(actions, late ? "Check for receipt · Receive only" : "Review send with saved router");
        expectSingleCheck(late ? "receive_inbox" : "check_inbox");
        if (late && field("device-text-single-display").value !== "summary") throw new Error();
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
        if (data.forget_saved) {
          submit("forget_router_inbox");
          await wait("forget_queue_route", () => contains("device-text-status", "Saved router removed"));
        }
        break;
      }
      case "forget_pair":
      case "history_renew":
      case "renew_group":
      case "fetch_group": {
        const collect = data.step === "fetch_group";
        const historyOnly = data.step === "history_renew";
        const ids = [data.peer, data.other];
        if (!collect && !historyOnly && !data.keepSharing) {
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
        if (!data.scanned) await reopen();
        if (data.step === "forget_pair") {
          // Verify the saved shortcut first, then leave only the grants
          // and matching keys for renewal after a cold restart.
          reviewGroup("link-inbox-groups", "send_renewal_inbox", ids);
          submit("forget_router_history", {contact:data.other});
          await wait("forget_last_history", () => contains("device-text-status", "History router removed"));
          for (const contact of ids) {
            submit("forget_router_inbox", {contact});
            await wait("forget_pair_address", () => !field("device-text-submit").disabled &&
              contains("device-text-status", "Saved router removed"));
          }
          break;
        }
        stage = collect ? "reopen_renewals" : "choose_renewals";
        const pending = field("device-text-pending");
        const bothPending = () => pending.children.length === 2 && ids.every(id =>
          [...pending.querySelectorAll("code")].some(node => node.textContent === id));
        if (collect && !bothPending()) throw new Error();
        if (collect) {
          if (data.scanned) {
            await wait("scanned_confirmation_router", () => field("device-text-router").value === data.router);
            if (!contains("device-text-status", "Router scanned") || field("device-text-action").value !== "fetch_inbox" ||
                field("device-text-pass").value || field("device-text-consent").checked ||
                field("device-text-after-renewal").checked || field("device-text-remember").checked) throw new Error();
          } else if (data.searchSetup) {
            await reviewSetupPair(ids, "link-search-confirm", "fetch_inbox", data.router);
          } else reviewGroup("link-inbox-groups", "fetch_inbox", ids);
          if (field("device-text-contact").value === data.other) ids.reverse();
          const choices = field("device-text-choices").querySelectorAll("input");
          if (choices.length !== 1 || choices[0].value !== ids[1] || !choices[0].checked) throw new Error();
          if (!data.scanned) {
            pass("device-text-pass");
            click("#device-text-consent");
            choices[0].click();
            if (field("device-text-router").value || field("device-text-pass").value ||
                field("device-text-consent").checked) throw new Error();
            choices[0].click();
            if (field("device-text-router").value || !visible("device-text-use-router") ||
                field("device-text-router-saved").textContent !== data.router) throw new Error();
            click("#device-text-use-router");
          }
          stage = "receive_renewals";
          if (field("device-text-pass").value || field("device-text-consent").checked ||
              !visible("device-text-after-renewal") || field("device-text-after-renewal").checked ||
              visible("device-text-remember") || visible("device-text-sync")) throw new Error();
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
            expectPrivateRenewalOnly();
            reviewGroup("link-history-groups", "send_renewal_inbox", ids, "");
            chooseHistoryRouter();
          } else if (data.keepSharing) {
            reviewGroup("link-inbox-groups", "send_renewal_inbox", ids, "");
            stage = "keep_reply_sharing";
            if (visible("device-text-use-router") || !contains("device-text-renewal-sharing", "Stop sharing")) throw new Error();
            set("device-text-duration", data.duration === "day_with_setup_and_replies" ? "day_with_setup" : "one_day");
            pass("device-text-pass");
            click("#device-text-consent");
            click("#device-text-renewal-sharing button");
            if (field("device-text-pass").value || field("device-text-consent").checked ||
                !contains("device-text-renewal-sharing", "Keep sharing ·")) throw new Error();
            set("device-text-router", data.router);
            if (field("device-text-duration").value !== data.duration ||
                !contains("device-text-consent-label", "copy new replies between")) throw new Error();
          } else if (data.searchSetup) {
            await reviewSetupPair(ids, "link-search-renew-routed", "send_renewal_inbox", "");
            if (!visible("device-text-use-router") || field("device-text-router-saved").textContent !== data.router)
              throw new Error();
            click("#device-text-use-router");
          } else reviewGroup("link-inbox-groups", "send_renewal_inbox", ids);
          if (field("device-text-contact").value === data.other) ids.reverse();
          if (!data.keepSharing) set("device-text-duration", data.duration);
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
      case "review_pair":
        await reopen();
        if (!contains("link-inbox-groups", "Requested together")) throw new Error();
        reviewGroup("link-inbox-groups", "fetch_inbox", [data.peer, data.other], "");
        if (!visible("link-scan-router") || visible("device-text-use-router")) throw new Error();
        click("#device-text-after-renewal");
        click("#device-text-remember");
        pass("device-text-pass");
        click("#device-text-consent");
        break;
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
        if (data.keepSharing) {
          const allowed = [...field("link-matches").querySelectorAll("article")].filter(row =>
            row.textContent.includes("Linked reply sharing allowed for this inbox."));
          if (allowed.length !== 2 || ![data.peer, data.other].every(id =>
              allowed.some(row => row.querySelector("code")?.textContent === id))) throw new Error();
        }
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
      case "prepare_finish":
      case "finish":
      case "fetch_renewal": {
        const routed = data.step === "fetch_renewal";
        const pending = field("device-text-pending");
        const reviewBoth = routed && data.keep;
        let renewedUntil;
        if ("expected" in data) {
          await wait("confirmation_scan", () => data.scanned && contains("device-text-status", "Confirmation scanned.") &&
            field("device-text-input").value === data.expected);
          stage = "confirmation_selection";
          if (field("device-text-action").value !== "finish_inbox" || field("device-text-contact").value !== data.peer ||
              field("device-text-router").value !== data.router || field("device-text-after-renewal").checked ||
              field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        } else {
          if (reviewBoth) {
            await wait("renewal_login", () => field("link-new").open && visible("link-password") &&
              contains("gate-vault-discovery", "Saved device link found"));
            await reopen(false, "receive", {openInbox:false});
            stage = "renewal_choices";
            const chooser = field("link-receive-choices");
            const rows = chooser.querySelectorAll("article");
            if (rows.length !== 2 || chooser.scrollWidth > chooser.clientWidth ||
                rows[0].querySelector("button").textContent !== "Review 1 inbox" ||
                rows[0].querySelector("code").textContent !== data.other ||
                rows[1].querySelector("button").textContent !== "Review 1 confirmation" ||
                rows[1].querySelector("code").textContent !== data.peer) throw new Error();
            rows[1].querySelector("button").click();
            await wait("review_confirmation", () => visible("device-text-action") &&
              field("device-text-action").value === "fetch_inbox" && field("device-text-contact").value === data.peer);
            if (field("device-text-pass").value || field("device-text-consent").checked ||
                field("device-text-input").value || field("device-text-after-renewal").checked ||
                field("device-text-choices").querySelector("input:checked") ||
                !["", data.router].includes(field("device-text-router").value)) throw new Error();
          } else await reopen();
          stage = "pending_renewal";
          if ((!reviewBoth && !contains("link-new-status", "pending renewal")) || !visible("device-text-renewals") ||
              pending.children.length !== 1 || pending.querySelector("code").textContent !== data.peer ||
              pending.scrollWidth > pending.clientWidth) throw new Error();
          renewedUntil = pending.querySelector("p").textContent.replace(/^Finish by /, "");
          stage = "renewal_consent";
          selectReminder("#device-text-pending button", routed ? "fetch_inbox" : "finish_inbox",
            routed ? "Check for confirmation" : "Finish renewal");
          set("device-text-router", data.router);
          if (data.step === "prepare_finish") {
            stage = "confirmation_ready";
            if (!visible("link-scan-inbox-confirmation") || visible("link-scan-inbox-stop") ||
                field("device-text-input").value || field("device-text-consent").checked) throw new Error();
            pass("device-text-pass");
            click("#device-text-consent");
            break;
          }
          if (routed) {
            if ("copy" in data || visible("device-text-input") || field("device-text-input").required ||
                visible("device-text-duration")) throw new Error();
          } else {
            set("device-text-input", data.copy);
          }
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
      case "lab_draft": {
        await reopen(false, "receive");
        await wait("lab_sign_in", () => visible("device-text-submit") &&
          field("device-text-action").value === "receive_inbox");
        const ids = [field("device-text-contact").value,
          ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), box => box.value)];
        if (ids.length !== 2 || !ids.includes(data.peer) || !ids.includes(data.other) ||
            field("device-text-router").value !== data.router || field("device-text-pass").value ||
            field("device-text-consent").checked || field("device-text-remember").checked ||
            field("device-text-background").checked || field("device-text-sync").checked) throw new Error();
        chooseConversation("Wait for texts", "receive_inbox", data.router);
        expectSingleCheck("receive_inbox", true);
        chooseConversation("Write a message", "reply_inbox", data.router);
        expectSingleCheck("reply_inbox");
        stage = "lab_queue_draft";
        set("device-text-input", "Renewed reply");
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-later");
        if (field("device-text-router").value || field("device-text-router").required ||
            field("device-text-input").value !== "Renewed reply" || field("device-text-pass").value ||
            field("device-text-consent").checked || !contains("device-text-submit", "Queue reply")) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        await wait("held_lab_draft", () => contains("device-text-status", "Saved on this device"));
        break;
      }
      case "draft_before_pin":
        startHeldDraft("");
        await wait("draft_pin_ready", () => visible("device-text-use-lab-router"));
        pass("device-text-pass");
        click("#device-text-consent");
        if (!field("device-text-consent").checked || field("device-text-router").value) throw new Error();
        break;
      case "hold_before_schedule":
        for (const contact of [data.peer, data.other]) {
          set("device-text-action", "receive_inbox");
          set("device-text-contact", contact);
          if (!visible("device-text-use-router")) continue;
          submit("forget_router_inbox", {contact});
          await wait("forget_before_schedule", () => !field("device-text-submit").disabled &&
            contains("device-text-status", "Saved router removed"));
        }
        await holdBeforeBackground();
        break;
      case "schedule":
        if (data.afterReply) {
          if (data.other || data.sibling) throw new Error();
          if (data.scanned) await wait("reply_router_scan", () => field("device-text-router").value === data.router);
          if (data.labQueue) {
            await reopen(false, "queue");
            await wait("resume_lab_queue", () => contains("device-text-status", "One reply pending."));
            expectOnce("Renewed reply");
            stage = "lab_preview";
            if (field("device-text-router").value || field("device-text-contact").value !== data.peer ||
                field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
            tap(field("device-text-reply-here"), "Review send with lab router");
            expectSingleCheck("check_inbox");
            pass("device-text-pass");
            click("#device-text-consent");
            tap(field("device-text-reply-here"), "Keep queued");
            if (field("device-text-router").value || field("device-text-pass").value ||
                field("device-text-consent").checked || field("device-text-action").value !== "review_queue_inbox")
              throw new Error();
          } else submit("reply_inbox", { input: "Renewed reply" });
          if (data.reviewedReply) {
            if (!data.labQueue) await wait("saved_before_schedule", () => contains("device-text-status", "Saved on this device"));
            submit("review_queue_inbox", {router:data.labQueue ? "" : data.router});
            await wait("review_before_schedule", () => contains("device-text-status", "No messages sent during review"));
            expectOnce("Renewed reply");
            stage = "reviewed_schedule";
            tap(field("device-text-reply-here"), data.labQueue ? "Review send with lab router" : "Review send");
            expectSingleCheck("check_inbox");
            const rows = field("device-text-thread-messages").querySelectorAll("article p");
            if (rows.length !== 1 || rows[0].textContent !== "Renewed reply" ||
                !contains("device-text-submit", "Send reviewed replies")) throw new Error();
            pass("device-text-pass");
            click("#device-text-consent");
            chooseMailAfterDelivery();
            pass("device-text-pass");
            click("#device-text-consent");
            click("#device-text-submit");
          }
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
        if (data.secondOnly) {
          await reviewSecondInbox();
        } else {
          if (data.other) await holdBeforeBackground();
          // The detached reply already saved its router. Don't mask a
          // failed save by requesting another one before the offline check.
          submit(data.other || data.sibling ? "receive_inbox" : "check_inbox",
            { background: true, remember: !!(data.other || (data.sibling && !data.detached)) });
        }
        await wait("background_request", () => contains("device-text-status", data.other ? "Checked 2 of 2" : "You can reply"));
        stage = "background_held";
        if (data.other && !contains("device-text-messages", "No replies sent during this check")) throw new Error();
        stage = "background_saved";
        if (data.other && [...field("device-text-messages").querySelectorAll("article")].filter(
          row => row.textContent.includes("Router saved on this device")).length !== 2) throw new Error();
        stage = "background_offer";
        if (contains("device-text-status", "Background checks could not start")) throw new Error();
        if (field("device-text-background").checked || field("device-text-pass").value) throw new Error();
        break;
      case "saved": {
        if (data.repeatRejected) {
          await reopen(false, "", {fromAlert:data.fromAlert, openInbox:false});
          stage = contains("link-new-status", "approved Wi-Fi was unavailable") ? "repeat_wifi"
            : contains("link-new-status", "Charge your phone") ? "repeat_battery"
            : contains("link-new-status", "Allow notifications") ? "repeat_notifications"
            : contains("link-new-status", "lost a router response") ? "repeat_prior_loss"
            : contains("link-new-status", "stopped early") ? "repeat_stopped" : "repeat_no_reason";
          throw new Error();
        }
        const direct = data.sibling && data.detached;
        await reopen(false, direct ? "activity" : "", {fromAlert:direct || data.fromAlert});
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
        const first = data.secondary ? "Second chat while offline" : "While the phone was closed";
        const second = data.secondary ? "While Android was stopped" : "Second sealed copy";
        const later = data.later || [];
        const otherLater = data.otherLater || [];
        const shortcuts = field("link-saved-chats");
        let missed = data.secondOnly ? data.peer : null;
        if (data.lostResponse) {
          stage = "partial_background_result";
          const review = field("link-copy-review");
          const rows = [...review.querySelectorAll("article")];
          const copied = rows[0]?.querySelector("code")?.textContent;
          missed = rows[1]?.querySelector("code")?.textContent;
          if (!contains("link-new-status", "lost a router response") || rows.length !== 2 ||
              !rows[0].textContent.includes("Review receive only · 1 inbox") ||
              !rows[1].textContent.includes("Review for missed texts · 1 inbox") ||
              copied !== shortcuts.querySelector("button")?.value || copied === missed ||
              ![data.peer, data.other].every(id => id === copied || id === missed)) throw new Error();
        }
        if ((!data.secondary && shortcuts.children.length !== (data.other && !missed ? 2 : 1)) ||
            shortcuts.textContent.includes(first) || shortcuts.textContent.includes(second) ||
            [...later, ...otherLater].some(text => shortcuts.textContent.includes(text))) throw new Error();
        for (const [id, expected, excluded] of [[data.peer, first, second], [data.other, second, first]]) {
          if (!id || id === missed) continue;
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
          if (data.secondary && (rows.length !== 1 || field("history-target-pass").value)) throw new Error();
          const followup = id === data.peer ? later : otherLater;
          if (followup.length) {
            expectLockedTexts(rows, followup, expected, id === data.peer ? otherLater : later);
            stage = "repeat_reminders";
          }
        }
        if (data.secondary) {
          stage = "offline_receipt";
          if ([...shortcuts.querySelectorAll("button")].some(button => button.value === data.peer) ||
              field("link-copy-review").querySelector("code")?.textContent !== data.peer) throw new Error();
          break;
        }
        if (shortcuts.children.length) throw new Error();
        if (missed) {
          // A missing alert alone cannot show that the excluded chat stayed offline.
          set("history-saved", missed);
          pass("history-target-pass");
          click('button[value="history_show"]');
          await wait("excluded_chat_offline", () => contains("history-view", missed) &&
            contains("history-view", missed === data.peer ? "Renewed reply" : "Second contact only"));
          if ([first, second, ...later, ...otherLater].some(text => contains("history-view", text))) throw new Error();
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
          if (data.secondOnly) {
            await removeHeldReply();
          } else if (data.lostResponse) {
            stage = "combined_recovery_review";
            reviewReceivePair("link-copy-review", "Review both lists · 2 inboxes", true);
          } else {
            // Reading, reviewing and editing offline must all leave both
            // receipt reminders available for a separate receive-only check.
            submit("review_queue_inbox", {router:""});
            await wait("offline_held_review", () => contains("device-text-status", "One reply pending."));
            expectOnce(heldDraft);
            tap(field("device-text-messages"), "Edit reply");
            set("device-text-input", editedDraft);
            await confirmLocal("offline_held_edit", "Unsent reply updated");
            expectOnce(editedDraft);
            stage = "sealed_receipt_review";
            if (data.separateReceipts) {
              const picker = field("link-copy-review").querySelector("details");
              picker.querySelector("summary").click();
              const boxes = [...picker.querySelectorAll('input[type="checkbox"]')];
              if (boxes.length !== 2 || boxes.some(box => box.checked) ||
                  ![data.peer, data.other].every(id => boxes.some(box => box.value === id))) throw new Error();
              boxes.find(box => box.value === data.other).click();
              tap(picker, "Review 1 inbox");
            } else reviewReceivePair("link-copy-review", "Review receive only · 2 inboxes");
          }
        }
        break;
      }
      case "interrupted":
        await reopen();
        stage = "interrupted_warning";
        if (!contains("link-new-status", "A background check stopped early") ||
            contains("link-new-status", "New texts were saved from a sealed copy") ||
            !contains("device-text-unconfirmed", "One unsent draft")) throw new Error();
        stage = "missed_review";
        reviewReceivePair("link-copy-review", "Review for missed texts · 2 inboxes");
        break;
      case "remove_held":
        await removeHeldReply();
        break;
      case "reconnect":
        if (data.secondary || data.remaining || data.lastReceipt) {
          if (data.secondary) await reopen();
          stage = data.secondary ? "relocked_receipt" : "single_receipt";
          const review = field("link-copy-review");
          const ids = () => [...review.querySelectorAll("article code")].map(node => node.textContent);
          if (data.remaining) {
            if (ids().length !== 2 || !ids().includes(data.peer) || !ids().includes(data.remaining)) throw new Error();
          } else {
            if (ids().length !== 1 || ids()[0] !== data.peer ||
                [...field("link-saved-chats").querySelectorAll("button")].some(button => button.value === data.peer))
              throw new Error();
            tap(review, "Review receive only · 1 inbox");
          }
          if (field("device-text-action").value !== "receive_inbox" || field("device-text-contact").value !== data.peer ||
              field("device-text-router").value !== data.router || field("device-text-pass").value ||
              field("device-text-consent").checked || field("device-text-choices").querySelector("input:checked") ||
              field("device-text-single-display").value !== "summary" || field("device-text-background").checked ||
              field("device-text-sync").checked) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("receipt_returned", () => contains("device-text-status", "No new texts") &&
            (data.remaining ? ids().length === 1 && ids()[0] === data.remaining : !visible("link-copy-review")) &&
            !field("device-text-submit").disabled);
          if (field("device-text-messages").children.length ||
              field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
          break;
        }
        if (data.sibling) {
          stage = "wait_saved_route";
          expectSingleCheck("receive_inbox", true);
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("wait_started", () => contains("device-text-status", "Waiting up to 30 seconds for texts"));
          break;
        }
        if (data.receiptPeer) {
          stage = "return_receipts";
          const selected = [field("device-text-contact").value,
            ...Array.from(field("device-text-choices").querySelectorAll("input:checked"), box => box.value)];
          if (selected.length !== 2 || !selected.includes(data.peer) || !selected.includes(data.receiptPeer) ||
              field("device-text-action").value !== "receive_inbox" ||
              field("device-text-router").value !== data.router || field("device-text-pass").value ||
              field("device-text-consent").checked) throw new Error();
          pass("device-text-pass");
          click("#device-text-consent");
          click("#device-text-submit");
          await wait("receipts_checked", () => contains("device-text-status", "Checked 2 of 2 inboxes"));
          if (visible("link-copy-review") || field("device-text-consent").checked ||
              field("device-text-pass").value || contains("device-text-messages", "While the phone was closed") ||
              contains("device-text-messages", "Second sealed copy")) throw new Error();
          break;
        }
        submit("check_inbox");
        await wait("receipt_retry", () => contains("device-text-status", "You can reply"));
        expectOnce("While the phone was closed", "After renewal", "Renewed reply");
        if (data.later?.length) {
          expectLockedTexts(field("device-text-messages").querySelectorAll("article p"), data.later,
            "While the phone was closed", data.excluded);
        }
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
        if (data.later?.length) {
          expectLockedTexts(field("device-text-messages").querySelectorAll("article p"), data.later,
            "Second sealed copy", data.excluded);
        }
        if (data.interrupted) expectOnce("Another pending reply");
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
          field("device-text-consent").focus();
        }
        break;
      case "edit_back":
        await wait("edit_back", () => visible("reply-exit"));
        if (field("device-text-input").value !== "Unsaved edit" || field("device-text-pass").value ||
            field("device-text-consent").checked || visible("reply-exit-queue") ||
            !contains("reply-exit-discard", "Discard changes") || contains("reply-exit", "Unsaved edit") ||
            contains("reply-exit", "Edit before expiry")) throw new Error();
        break;
      case "edit_kept":
        await wait("edit_kept", () => !field("reply-exit").open && visible("device-text-input"));
        if (field("device-text-input").value !== "Unsaved edit" || field("device-text-pass").value ||
            field("device-text-consent").checked || field("device-text-contact").value !== data.peer ||
            !contains("device-text-thread", "Edit before expiry")) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        break;
      case "review_open":
        stage = "review_open";
        if (!visible("device-text-input") || field("device-text-input").value !== "Unsaved edit" ||
            !contains("device-text-thread", "Edit before expiry") || !field("device-text-consent").checked) throw new Error();
        if (data.warning) {
          stage = "expiry_warning";
          const warnings = field("link-draft-warnings");
          if (!visible("link-draft-warning") || warnings.children.length !== 1 ||
              warnings.querySelector("code")?.textContent !== data.peer ||
              !warnings.textContent.includes("1 draft expires at") || !warnings.textContent.includes("waiting for a receipt") ||
              warnings.querySelector("button")?.textContent !== "Review expiring drafts" ||
              ["Never retry after expiry", "Edit before expiry", "Unsaved edit"].some(text => warnings.textContent.includes(text)) ||
              warnings.scrollWidth > warnings.clientWidth) throw new Error();
        }
        break;
      case "review_cleared":
        await wait("review_cleared", () => contains("device-text-status", "may already have arrived"));
        if (visible("link-draft-warning") || field("link-draft-warnings").children.length) throw new Error();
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
      case "prepare_stop":
        stage = "stop_ready";
        set("device-text-action", "apply_stop_inbox");
        set("device-text-contact", data.peer);
        if (!visible("link-scan-inbox-stop") || visible("link-scan-inbox-confirmation") ||
            field("device-text-input").value || field("device-text-consent").checked ||
            visible("device-text-router")) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        break;
      case "wrong_stop":
      case "scan_stop": {
        await wait("stop_scan", () => data.scanned && contains("device-text-status", "Stop notice scanned.") &&
          field("device-text-input").value === data.expected);
        stage = "stop_selection";
        if (field("device-text-action").value !== "apply_stop_inbox" || field("device-text-contact").value !== data.peer ||
            field("device-text-pass").value || field("device-text-consent").checked || visible("device-text-router")) throw new Error();
        pass("device-text-pass");
        click("#device-text-consent");
        click("#device-text-submit");
        const wrong = data.step === "wrong_stop";
        await wait(data.step, () => contains("device-text-status", wrong ? "Could not apply the notice" : "Notice verified"));
        if (field("device-text-pass").value || field("device-text-consent").checked) throw new Error();
        if (wrong) {
          set("device-text-contact", data.other);
          if (!visible("link-scan-inbox-stop") || field("device-text-consent").checked) throw new Error();
        }
        if (field("device-text-input").value) throw new Error();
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
        const savedText = data.privateNotice ? "Second chat from desktop" : "Second inbox renewed";
        for (const [id, text, active] of [[data.other, savedText, false], [data.peer, "Renewed reply", true]]) {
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
