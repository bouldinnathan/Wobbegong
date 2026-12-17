"use strict";

const state = {
  snapshot: null,
  activeCommunityId: null,
  activeChannelId: null,
  replyTo: null,
  memberPanelOpen: window.innerWidth > 1120,
  channelPanelOpen: false,
  settingsTab: "appearance",
  searchTimer: null,
  noticeTimer: null,
  commandSelection: 0,
  muted: false,
  deafened: false,
  voicePreview: false,
};

const elements = {};

const byId = (id) => document.getElementById(id);

function cacheElements() {
  [
    "appShell",
    "conversation",
    "communityList",
    "communityTitle",
    "channelGroups",
    "dmList",
    "profileName",
    "profileHandle",
    "roomKindIcon",
    "roomTitle",
    "roomTopic",
    "confidentialityLabel",
    "routeLabel",
    "securityExplanation",
    "messageList",
    "timelineStatus",
    "messageInput",
    "composerForm",
    "composerCount",
    "replyBar",
    "replyAuthor",
    "memberPanel",
    "memberList",
    "toggleMembersButton",
    "closeMembersButton",
    "channelSidebar",
    "openChannelsButton",
    "mobileScrim",
    "liveRegion",
    "searchDialog",
    "searchInput",
    "searchScope",
    "searchResults",
    "commandDialog",
    "commandInput",
    "commandList",
    "settingsDialog",
    "settingsContent",
    "detailsDialog",
    "voiceTray",
    "voiceStatus",
    "voiceDetail",
    "microphoneButton",
    "headphonesButton",
    "jumpLatestButton",
  ].forEach((id) => {
    elements[id] = byId(id);
  });
}

function asArray(value) {
  if (Array.isArray(value)) return value;
  if (value && typeof value === "object") return Object.values(value).flat();
  return [];
}

function cleanSnapshot(raw) {
  const snapshot = raw && typeof raw === "object" ? raw : {};
  snapshot.communities = asArray(snapshot.communities);
  snapshot.categories = asArray(snapshot.categories);
  snapshot.channels = asArray(snapshot.channels);
  snapshot.messages = asArray(snapshot.messages);
  snapshot.members = asArray(snapshot.members);
  snapshot.profile = snapshot.profile || {};
  return snapshot;
}

function currentCommunity() {
  return (
    state.snapshot?.communities.find((item) => item.id === state.activeCommunityId) ||
    state.snapshot?.communities[0] ||
    null
  );
}

function currentChannel() {
  return (
    state.snapshot?.channels.find((item) => item.id === state.activeChannelId) ||
    state.snapshot?.channels[0] ||
    null
  );
}

function categoryLabel(channel) {
  if (channel.category) return String(channel.category);
  const category = asArray(state.snapshot?.categories).find(
    (entry) => entry.id === channel.category_id,
  );
  return category?.name || "Rooms";
}

function messagesFor(channelId) {
  return state.snapshot.messages
    .filter((message) => message.channel_id === channelId)
    .sort((left, right) => {
      const leftOrder = Number(left.sequence ?? left.ordinal ?? 0);
      const rightOrder = Number(right.sequence ?? right.ordinal ?? 0);
      if (leftOrder !== rightOrder) return leftOrder - rightOrder;
      return String(left.created_at || "").localeCompare(String(right.created_at || ""));
    });
}

function memberById(memberId) {
  return state.snapshot.members.find((member) => member.id === memberId) || {
    id: memberId,
    display_name: "Unknown member",
    handle: "unknown",
    presence: "offline",
    role: "Member",
  };
}

function initials(label) {
  return String(label || "?")
    .split(/\s+/u)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => Array.from(part)[0] || "")
    .join("")
    .toUpperCase();
}

function timeLabel(value) {
  if (!value) return "now";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  const today = new Date();
  const sameDay = date.toDateString() === today.toDateString();
  return new Intl.DateTimeFormat(undefined, sameDay
    ? { hour: "numeric", minute: "2-digit" }
    : { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }
  ).format(date);
}

function announce(message) {
  window.clearTimeout(state.noticeTimer);
  elements.liveRegion.textContent = "";
  window.requestAnimationFrame(() => {
    elements.liveRegion.textContent = message;
    elements.liveRegion.classList.add("visible");
  });
  state.noticeTimer = window.setTimeout(() => {
    elements.liveRegion.classList.remove("visible");
  }, 3200);
}

async function api(path, options = {}) {
  if (window.location.protocol === "file:") {
    return demoApi(path, options);
  }
  const request = {
    method: options.method || "GET",
    headers: {
      Accept: "application/json",
      "X-Wobbegong-Session": window.WOBBEGONG_SESSION || "",
    },
  };
  if (options.body !== undefined) {
    request.headers["Content-Type"] = "application/json";
    request.body = JSON.stringify(options.body);
  }
  const response = await fetch(path, request);
  let payload = null;
  try {
    payload = await response.json();
  } catch (_error) {
    payload = { error: "The local service returned an unreadable response." };
  }
  if (!response.ok) {
    throw new Error(payload.error || payload.message || `Local request failed (${response.status}).`);
  }
  return payload;
}

function demoApi(path, options = {}) {
  const demo = window.WOBBEGONG_DEMO_STATE;
  if (!demo) throw new Error("The bundled demo state is unavailable.");
  const snapshot = cleanSnapshot(demo);
  if (path === "/api/snapshot") return Promise.resolve(structuredClone(snapshot));
  if (path.startsWith("/api/search?")) {
    const params = new URLSearchParams(path.split("?", 2)[1]);
    const query = (params.get("q") || "").toLocaleLowerCase();
    const channelId = params.get("channel_id");
    const results = snapshot.messages
      .filter((message) => (!channelId || message.channel_id === channelId) && String(message.body).toLocaleLowerCase().includes(query))
      .slice(-20)
      .reverse();
    return Promise.resolve({ results: structuredClone(results) });
  }
  const body = options.body || {};
  if (path === "/api/select-channel") {
    snapshot.active_channel_id = body.channel_id;
    snapshot.active_community_id = snapshot.channels.find((channel) => channel.id === body.channel_id)?.community_id || snapshot.active_community_id;
    const channel = snapshot.channels.find((entry) => entry.id === body.channel_id);
    if (channel) channel.unread_count = 0;
  } else if (path === "/api/messages") {
    const profileId = snapshot.profile.member_id || snapshot.profile.id;
    snapshot.messages.push({
      id: `demo-message-${snapshot.messages.length + 1}`,
      channel_id: body.channel_id,
      author_id: profileId,
      body: body.body,
      created_at: new Date().toISOString(),
      delivery: "local",
      reply_to: body.reply_to || null,
      thread_id: body.thread_id || null,
      edited: false,
      reactions: [],
    });
  } else if (path === "/api/reactions") {
    const message = snapshot.messages.find((entry) => entry.id === body.message_id);
    const profileId = snapshot.profile.member_id || snapshot.profile.id;
    if (message) {
      message.reactions ||= [];
      let reaction = message.reactions.find((entry) => entry.emoji === body.emoji);
      if (!reaction) {
        reaction = { emoji: body.emoji, member_ids: [] };
        message.reactions.push(reaction);
      }
      const index = reaction.member_ids.indexOf(profileId);
      if (index >= 0) reaction.member_ids.splice(index, 1);
      else reaction.member_ids.push(profileId);
      if (!reaction.member_ids.length) message.reactions.splice(message.reactions.indexOf(reaction), 1);
    }
  } else if (path === "/api/threads") {
    const message = snapshot.messages.find((entry) => entry.id === body.message_id);
    if (message) message.thread_id ||= `demo-thread-${snapshot.messages.length}`;
  } else if (path === "/api/channels") {
    snapshot.channels.push({
      id: `demo-channel-${snapshot.channels.length + 1}`,
      community_id: body.community_id,
      name: body.name,
      kind: body.kind || "text",
      category: body.category || "TEXT CHANNELS",
      topic: body.topic || "",
      confidentiality: "Local plaintext prototype",
      route: "This device only",
      unread_count: 0,
    });
  } else {
    throw new Error("That action is not available in file demo mode.");
  }
  announce("File demo mode is temporary; reload discards this change.");
  return Promise.resolve(structuredClone(snapshot));
}

async function refreshSnapshot({ preserveSelection = true } = {}) {
  const raw = await api("/api/snapshot");
  const previousChannel = preserveSelection ? state.activeChannelId : null;
  state.snapshot = cleanSnapshot(raw);
  state.activeCommunityId =
    state.snapshot.active_community_id || state.activeCommunityId || state.snapshot.communities[0]?.id || null;
  state.activeChannelId =
    previousChannel || state.snapshot.active_channel_id || state.snapshot.channels[0]?.id || null;
  if (!state.snapshot.channels.some((channel) => channel.id === state.activeChannelId)) {
    state.activeChannelId = state.snapshot.channels[0]?.id || null;
  }
  const activeChannel = currentChannel();
  if (activeChannel?.community_id) state.activeCommunityId = activeChannel.community_id;
  renderAll();
}

function makeButton(className, label, onClick) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = className;
  button.addEventListener("click", onClick);
  if (label) button.setAttribute("aria-label", label);
  return button;
}

function renderAll() {
  renderCommunities();
  renderChannels();
  renderHeader();
  renderMessages();
  renderMembers();
  renderProfile();
  renderPanels();
}

function renderCommunities() {
  elements.communityList.replaceChildren();
  for (const community of state.snapshot.communities) {
    const button = makeButton("community-button", `Open ${community.name || community.title}`);
    const title = community.name || community.title || "Community";
    button.textContent = initials(title);
    button.title = title;
    button.dataset.communityId = community.id;
    button.setAttribute("aria-current", String(community.id === state.activeCommunityId));
    const unread = Number(community.unread_count || community.unread || state.snapshot.channels
      .filter((channel) => channel.community_id === community.id)
      .reduce((total, channel) => total + Number(channel.unread_count || 0), 0));
    if (unread > 0) {
      button.setAttribute("aria-label", `Open ${title}, ${unread} unread`);
      const badge = document.createElement("span");
      badge.className = "unread-badge";
      badge.textContent = unread > 99 ? "99+" : String(unread);
      badge.setAttribute("aria-label", `${unread} unread`);
      button.append(badge);
    }
    button.addEventListener("click", () => selectCommunity(community.id));
    elements.communityList.append(button);
  }
}

function channelKindIcon(channel) {
  if (["dm", "direct", "group_dm"].includes(channel.kind)) return "@";
  if (["voice", "call"].includes(channel.kind)) return "◖";
  if (["forum", "qa"].includes(channel.kind)) return "▤";
  return "#";
}

function channelTitle(channel) {
  return channel.name || channel.title || "untitled";
}

function channelButton(channel, directMessage = false) {
  const button = makeButton(directMessage ? "dm-link" : "channel-link", `Open ${channelTitle(channel)}`);
  button.dataset.channelId = channel.id;
  button.setAttribute("aria-current", channel.id === state.activeChannelId ? "page" : "false");
  if (directMessage) {
    const participants = asArray(channel.member_ids || channel.participant_ids);
    const profileId = state.snapshot.profile.member_id || state.snapshot.profile.id;
    const otherId = participants.find((id) => id !== profileId);
    const member = memberById(otherId || channel.peer_id);
    const wrap = document.createElement("span");
    wrap.className = "dm-avatar-wrap";
    const avatar = document.createElement("span");
    avatar.className = "avatar";
    avatar.textContent = initials(member.display_name);
    avatar.setAttribute("aria-hidden", "true");
    const presence = document.createElement("span");
    presence.className = `presence-dot presence-${member.presence || "offline"}`;
    presence.setAttribute("aria-label", member.presence || "offline");
    wrap.append(avatar, presence);
    const name = document.createElement("span");
    name.className = "dm-name";
    name.textContent = channelTitle(channel) || member.display_name;
    button.append(wrap, name);
  } else {
    const icon = document.createElement("span");
    icon.className = "channel-symbol";
    icon.textContent = channelKindIcon(channel);
    icon.setAttribute("aria-hidden", "true");
    const name = document.createElement("span");
    name.className = "channel-name";
    name.textContent = channelTitle(channel);
    button.append(icon, name);
  }
  const unread = Number(channel.unread_count || 0);
  if (unread > 0) {
    button.setAttribute("aria-label", `Open ${channelTitle(channel)}, ${unread} unread`);
    const badge = document.createElement("span");
    badge.className = "channel-unread";
    badge.textContent = unread > 99 ? "99+" : String(unread);
    badge.setAttribute("aria-label", `${unread} unread`);
    button.append(badge);
  }
  button.addEventListener("click", () => selectChannel(channel.id));
  return button;
}

function renderChannels() {
  const community = currentCommunity();
  elements.communityTitle.textContent = community?.name || community?.title || "Local community";
  elements.channelGroups.replaceChildren();
  elements.dmList.replaceChildren();
  const scoped = state.snapshot.channels.filter(
    (channel) => !community || !channel.community_id || channel.community_id === community.id,
  );
  const dms = scoped.filter((channel) => ["dm", "direct", "group_dm"].includes(channel.kind));
  const rooms = scoped.filter((channel) => !["dm", "direct", "group_dm"].includes(channel.kind));
  const categories = new Map();
  for (const channel of rooms) {
    const category = categoryLabel(channel);
    if (!categories.has(category)) categories.set(category, []);
    categories.get(category).push(channel);
  }
  for (const [category, channels] of categories.entries()) {
    const section = document.createElement("section");
    section.className = "channel-group";
    const heading = document.createElement("div");
    heading.className = "channel-group-heading";
    const title = document.createElement("h2");
    title.textContent = category;
    const add = makeButton("icon-button small", `Create a room in ${category}`);
    add.textContent = "+";
    add.title = "Create room";
    add.addEventListener("click", () => promptForChannel(category));
    heading.append(title, add);
    const list = document.createElement("div");
    channels.forEach((channel) => list.append(channelButton(channel)));
    section.append(heading, list);
    elements.channelGroups.append(section);
  }
  dms.forEach((channel) => elements.dmList.append(channelButton(channel, true)));
}

function renderHeader() {
  const channel = currentChannel();
  if (!channel) {
    elements.roomTitle.textContent = "No room selected";
    elements.roomTopic.textContent = "Create or select a room to begin.";
    return;
  }
  const direct = ["dm", "direct", "group_dm"].includes(channel.kind);
  elements.roomKindIcon.textContent = channelKindIcon(channel);
  elements.roomTitle.textContent = channelTitle(channel);
  elements.roomTopic.textContent = channel.topic || (direct ? "Direct conversation" : "Local-first room");
  elements.messageInput.placeholder = direct
    ? `Message ${channelTitle(channel)}`
    : `Message #${channelTitle(channel)}`;
  elements.confidentialityLabel.textContent = channel.confidentiality || "Local plaintext prototype";
  elements.routeLabel.textContent = channel.route || "This device only";
  elements.securityExplanation.textContent =
    "Local plaintext demo · no identity keys, E2EE, peer connection, or homeserver delivery.";
  elements.searchScope.textContent = `Searching ${channelTitle(channel)} on this device only. The index is prototype plaintext.`;
}

function appendFormattedBody(container, body) {
  const source = String(body || "");
  const parts = source.split("```");
  parts.forEach((part, index) => {
    if (index % 2 === 1) {
      const pre = document.createElement("pre");
      const code = document.createElement("code");
      const stripped = part.replace(/^\w*\n/u, "").replace(/\n$/u, "");
      code.textContent = stripped;
      pre.append(code);
      container.append(pre);
      return;
    }
    if (!part) return;
    const paragraph = document.createElement("p");
    paragraph.textContent = part;
    container.append(paragraph);
  });
}

function normalizedReactions(message) {
  if (Array.isArray(message.reactions)) {
    return message.reactions.map((reaction) => ({
      emoji: reaction.emoji || reaction.key || "?",
      count: Number(reaction.count ?? (asArray(reaction.member_ids || reaction.members).length || 1)),
      active: Boolean(reaction.active || asArray(reaction.member_ids || reaction.members).includes(state.snapshot.profile.member_id || state.snapshot.profile.id)),
    }));
  }
  if (message.reactions && typeof message.reactions === "object") {
    return Object.entries(message.reactions).map(([emoji, value]) => ({
      emoji,
      count: Number(typeof value === "number" ? value : value?.count ?? asArray(value).length),
      active: Array.isArray(value) && value.includes(state.snapshot.profile.member_id),
    }));
  }
  return [];
}

function messageElement(message, previousMessage) {
  if (message.kind === "system") {
    const item = document.createElement("li");
    item.className = "system-message";
    item.textContent = message.body;
    return item;
  }
  const author = memberById(message.author_id);
  const compact = previousMessage &&
    previousMessage.author_id === message.author_id &&
    !message.reply_to &&
    Math.abs(new Date(message.created_at || 0) - new Date(previousMessage.created_at || 0)) < 5 * 60 * 1000;
  const item = document.createElement("li");
  item.className = `message-item${compact ? " compact" : ""}`;
  item.dataset.messageId = message.id;
  item.tabIndex = -1;
  if (message.reply_to) {
    const parent = state.snapshot.messages.find((entry) => entry.id === message.reply_to);
    const preview = document.createElement("div");
    preview.className = "message-reply-preview";
    preview.textContent = parent
      ? `${memberById(parent.author_id).display_name}: ${String(parent.body).slice(0, 88)}`
      : "Reply to an unavailable message";
    item.append(preview);
  }
  const avatar = document.createElement("span");
  avatar.className = "avatar message-avatar";
  avatar.textContent = initials(author.display_name);
  avatar.setAttribute("aria-hidden", "true");
  const meta = document.createElement("div");
  meta.className = "message-meta";
  const authorName = document.createElement("span");
  authorName.className = "message-author";
  authorName.textContent = author.display_name;
  const time = document.createElement("time");
  time.className = "message-time";
  time.dateTime = message.created_at || "";
  time.textContent = timeLabel(message.created_at);
  const delivery = document.createElement("span");
  delivery.className = "message-delivery";
  const deliveryLabel = String(message.delivery || message.delivery_state || "local").replaceAll("_", " ");
  delivery.textContent = `${deliveryLabel}${message.edited ? " · edited" : ""}`;
  meta.append(authorName, time, delivery);
  const body = document.createElement("div");
  body.className = "message-body";
  appendFormattedBody(body, message.body);
  const actions = document.createElement("div");
  actions.className = "message-actions";
  const react = makeButton("message-action-button", "React with thumbs up", () => reactToMessage(message.id, "👍"));
  react.textContent = "☺";
  react.title = "React";
  const reply = makeButton("message-action-button", "Reply to message", () => beginReply(message));
  reply.textContent = "↩";
  reply.title = "Reply";
  const thread = makeButton("message-action-button", "Start or open thread", () => openThread(message));
  thread.textContent = "▤";
  thread.title = "Thread";
  const more = makeButton("message-action-button", "More message actions", () => announce("More message actions are not implemented in this local slice."));
  more.textContent = "⋯";
  more.title = "More";
  actions.append(react, reply, thread, more);
  item.append(avatar, meta, body, actions);
  const reactions = normalizedReactions(message);
  if (reactions.length) {
    const row = document.createElement("div");
    row.className = "reaction-row";
    reactions.forEach((reaction) => {
      const button = makeButton(`reaction-button${reaction.active ? " active" : ""}`, `${reaction.emoji}, ${reaction.count} reactions`, () => reactToMessage(message.id, reaction.emoji));
      button.textContent = `${reaction.emoji} ${reaction.count}`;
      button.setAttribute("aria-pressed", String(reaction.active));
      row.append(button);
    });
    item.append(row);
  }
  return item;
}

function renderMessages() {
  const channel = currentChannel();
  elements.messageList.replaceChildren();
  if (!channel) return;
  const welcome = document.createElement("li");
  welcome.className = "room-welcome";
  const icon = document.createElement("div");
  icon.className = "room-welcome-icon";
  icon.textContent = channelKindIcon(channel);
  icon.setAttribute("aria-hidden", "true");
  const title = document.createElement("h2");
  title.textContent = `Welcome to ${channelTitle(channel)}`;
  const description = document.createElement("p");
  description.textContent = channel.topic || "This is the beginning of this local conversation.";
  welcome.append(icon, title, description);
  elements.messageList.append(welcome);
  const messages = messagesFor(channel.id);
  messages.forEach((message, index) => {
    elements.messageList.append(messageElement(message, messages[index - 1]));
  });
  const count = messages.length;
  elements.timelineStatus.textContent = `${count} local ${count === 1 ? "message" : "messages"}. No remote delivery is active.`;
  window.requestAnimationFrame(() => {
    const surface = elements.messageList.parentElement;
    surface.scrollTop = surface.scrollHeight;
  });
}

function renderMembers() {
  elements.memberList.replaceChildren();
  const channel = currentChannel();
  const allowedIds = new Set(asArray(channel?.member_ids || channel?.participant_ids));
  const communityIds = new Set(asArray(currentCommunity()?.member_ids));
  const members = state.snapshot.members.filter((member) => {
    if (allowedIds.size) return allowedIds.has(member.id);
    if (communityIds.size) return communityIds.has(member.id);
    return true;
  });
  const groups = new Map();
  members.forEach((member) => {
    const label = member.presence === "offline" ? "Offline" : member.role || "Members";
    if (!groups.has(label)) groups.set(label, []);
    groups.get(label).push(member);
  });
  for (const [label, entries] of groups.entries()) {
    const section = document.createElement("section");
    section.className = "member-group";
    const heading = document.createElement("h3");
    heading.textContent = `${label} — ${entries.length}`;
    section.append(heading);
    entries.forEach((member) => {
      const button = makeButton(`member-row${member.presence === "offline" ? " member-offline" : ""}`, `View ${member.display_name}`);
      const wrap = document.createElement("span");
      wrap.className = "member-avatar-wrap";
      const avatar = document.createElement("span");
      avatar.className = "avatar";
      avatar.textContent = initials(member.display_name);
      avatar.setAttribute("aria-hidden", "true");
      const presence = document.createElement("span");
      presence.className = `presence-dot presence-${member.presence || "offline"}`;
      presence.setAttribute("aria-label", member.presence || "offline");
      wrap.append(avatar, presence);
      const copy = document.createElement("span");
      copy.className = "member-copy";
      const name = document.createElement("strong");
      name.textContent = member.display_name;
      const detail = document.createElement("span");
      detail.textContent = member.status || member.handle || member.role || "Member";
      copy.append(name, detail);
      button.append(wrap, copy);
      button.addEventListener("click", () => announce(`${member.display_name} is ${member.presence || "offline"}. Profile cards are not implemented.`));
      section.append(button);
    });
    elements.memberList.append(section);
  }
}

function renderProfile() {
  const profile = state.snapshot.profile || {};
  const member = memberById(profile.member_id || profile.id);
  elements.profileName.textContent = profile.display_name || member.display_name || "You";
  elements.profileHandle.textContent = profile.handle || member.handle || "local profile";
}

function renderPanels() {
  elements.appShell.classList.toggle("members-collapsed", !state.memberPanelOpen);
  elements.toggleMembersButton.setAttribute("aria-expanded", String(state.memberPanelOpen));
  elements.toggleMembersButton.setAttribute("aria-label", state.memberPanelOpen ? "Hide member list" : "Show member list");
  elements.channelSidebar.classList.toggle("open", state.channelPanelOpen);
  elements.openChannelsButton.setAttribute("aria-expanded", String(state.channelPanelOpen));
  const memberOverlay = window.innerWidth <= 1120 && state.memberPanelOpen;
  const channelOverlay = window.innerWidth <= 820 && state.channelPanelOpen;
  elements.channelSidebar.inert = (window.innerWidth <= 820 && !state.channelPanelOpen) || memberOverlay;
  elements.memberPanel.inert = (window.innerWidth <= 1120 && !state.memberPanelOpen) || channelOverlay;
  elements.conversation.inert = memberOverlay || channelOverlay;
  const rail = document.querySelector(".community-rail");
  if (rail) rail.inert = memberOverlay || channelOverlay;
  const overlayOpen = window.innerWidth <= 820 && (state.channelPanelOpen || state.memberPanelOpen);
  elements.mobileScrim.hidden = !overlayOpen;
}

async function selectCommunity(communityId) {
  state.activeCommunityId = communityId;
  const firstRoom = state.snapshot.channels.find(
    (channel) => channel.community_id === communityId && !["dm", "direct", "group_dm"].includes(channel.kind),
  );
  const first = firstRoom || state.snapshot.channels.find((channel) => channel.community_id === communityId);
  if (first) await selectChannel(first.id);
  else renderAll();
}

async function selectChannel(channelId) {
  const channel = state.snapshot.channels.find((entry) => entry.id === channelId);
  if (!channel) return;
  try {
    const snapshot = await api("/api/select-channel", { method: "POST", body: { channel_id: channelId } });
    state.snapshot = cleanSnapshot(snapshot);
  } catch (error) {
    announce(error.message);
  }
  state.activeChannelId = channelId;
  if (channel.community_id) state.activeCommunityId = channel.community_id;
  state.replyTo = null;
  state.channelPanelOpen = false;
  renderAll();
  elements.messageInput.focus();
}

async function sendMessage(event) {
  event.preventDefault();
  const channel = currentChannel();
  const body = elements.messageInput.value.trim();
  if (!channel || !body) return;
  const submit = byId("sendButton");
  submit.disabled = true;
  try {
    const payload = await api("/api/messages", {
      method: "POST",
      body: { channel_id: channel.id, body, reply_to: state.replyTo?.id || null },
    });
    if (payload.communities || payload.channels || payload.messages) {
      state.snapshot = cleanSnapshot(payload);
    } else {
      await refreshSnapshot();
    }
    elements.messageInput.value = "";
    resizeComposer();
    cancelReply();
    renderAll();
    announce("Message saved locally. It was not encrypted or delivered to a network peer.");
  } catch (error) {
    announce(`Message not saved: ${error.message}`);
  } finally {
    submit.disabled = false;
    elements.messageInput.focus();
  }
}

function beginReply(message) {
  state.replyTo = message;
  elements.replyAuthor.textContent = memberById(message.author_id).display_name;
  elements.replyBar.hidden = false;
  elements.messageInput.focus();
  announce(`Replying to ${elements.replyAuthor.textContent}.`);
}

function cancelReply() {
  state.replyTo = null;
  elements.replyBar.hidden = true;
  elements.replyAuthor.textContent = "";
}

async function reactToMessage(messageId, emoji) {
  try {
    const payload = await api("/api/reactions", { method: "POST", body: { message_id: messageId, emoji } });
    if (payload.communities || payload.messages) state.snapshot = cleanSnapshot(payload);
    else await refreshSnapshot();
    renderAll();
    const replacement = document.querySelector(`[data-message-id="${CSS.escape(messageId)}"] .reaction-button`);
    replacement?.focus();
    announce(`Reaction ${emoji} updated locally.`);
  } catch (error) {
    announce(`Reaction not saved: ${error.message}`);
  }
}

async function openThread(message) {
  if (message.thread_id) {
    announce("Thread details are retained in the local model; the split thread panel comes in a later slice.");
    return;
  }
  const title = String(message.body || "Thread").slice(0, 64).trim() || "Thread";
  try {
    await api("/api/threads", { method: "POST", body: { message_id: message.id, title } });
    await refreshSnapshot();
    const replacement = document.querySelector(`[data-message-id="${CSS.escape(message.id)}"] .message-action-button:nth-child(3)`);
    replacement?.focus();
    announce(`Thread “${title}” created locally.`);
  } catch (error) {
    announce(`Thread not created: ${error.message}`);
  }
}

function resizeComposer() {
  const input = elements.messageInput;
  input.style.height = "auto";
  input.style.height = `${Math.min(input.scrollHeight, 160)}px`;
  elements.composerCount.textContent = `${input.value.length} / 4000`;
  elements.composerCount.classList.toggle("near-limit", input.value.length > 3600);
}

function composerKeyDown(event) {
  if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
    event.preventDefault();
    elements.composerForm.requestSubmit();
  }
}

function showSearch() {
  if (!elements.searchDialog.open) elements.searchDialog.showModal();
  elements.searchInput.value = "";
  renderSearchResults([]);
  window.setTimeout(() => elements.searchInput.focus(), 0);
}

async function searchMessages() {
  window.clearTimeout(state.searchTimer);
  const query = elements.searchInput.value.trim();
  if (!query) {
    renderSearchResults([]);
    return;
  }
  state.searchTimer = window.setTimeout(async () => {
    try {
      const params = new URLSearchParams({ q: query, channel_id: state.activeChannelId || "" });
      const payload = await api(`/api/search?${params}`);
      renderSearchResults(asArray(payload.results ?? payload));
    } catch (error) {
      elements.searchResults.textContent = error.message;
    }
  }, 140);
}

function renderSearchResults(results) {
  elements.searchResults.replaceChildren();
  if (!elements.searchInput.value.trim()) {
    const empty = document.createElement("div");
    empty.className = "search-empty";
    empty.textContent = "Type a word or phrase to search this local room.";
    elements.searchResults.append(empty);
    return;
  }
  if (!results.length) {
    const empty = document.createElement("div");
    empty.className = "search-empty";
    empty.textContent = "No local messages matched.";
    elements.searchResults.append(empty);
    return;
  }
  results.forEach((message) => {
    const author = memberById(message.author_id);
    const button = makeButton("search-result", `Open message from ${author.display_name}`);
    const heading = document.createElement("strong");
    heading.textContent = `${author.display_name} · ${timeLabel(message.created_at)}`;
    const body = document.createElement("p");
    body.textContent = message.body;
    button.append(heading, body);
    button.addEventListener("click", () => {
      elements.searchDialog.close();
      if (message.channel_id !== state.activeChannelId) selectChannel(message.channel_id);
      window.setTimeout(() => {
        const target = document.querySelector(`[data-message-id="${CSS.escape(message.id)}"]`);
        target?.scrollIntoView({ block: "center" });
        target?.focus();
      }, 80);
    });
    elements.searchResults.append(button);
  });
}

function commandItems(query = "") {
  const normalized = query.trim().toLocaleLowerCase();
  const items = state.snapshot.channels.map((channel) => ({
    id: `channel:${channel.id}`,
    title: `${channelKindIcon(channel)} ${channelTitle(channel)}`,
    description: channel.topic || categoryLabel(channel),
    action: () => selectChannel(channel.id),
  }));
  items.unshift(
    { id: "search", title: "Search messages", description: "Search the current room on this device", action: showSearch },
    { id: "settings", title: "Open settings", description: "Appearance, privacy, and contribution lab", action: showSettings },
    { id: "members", title: "Toggle member list", description: "Show or hide room context", action: toggleMembers },
  );
  return normalized
    ? items.filter((item) => `${item.title} ${item.description}`.toLocaleLowerCase().includes(normalized))
    : items;
}

function showCommandPalette() {
  state.commandSelection = 0;
  elements.commandInput.value = "";
  renderCommands();
  if (!elements.commandDialog.open) elements.commandDialog.showModal();
  window.setTimeout(() => elements.commandInput.focus(), 0);
}

function renderCommands() {
  const items = commandItems(elements.commandInput.value);
  state.commandSelection = Math.max(0, Math.min(state.commandSelection, items.length - 1));
  elements.commandList.replaceChildren();
  items.forEach((item, index) => {
    const button = makeButton("command-item", item.title);
    button.setAttribute("role", "option");
    button.id = `command-option-${index}`;
    button.setAttribute("aria-selected", String(index === state.commandSelection));
    const title = document.createElement("strong");
    title.textContent = item.title;
    const description = document.createElement("p");
    description.textContent = item.description;
    button.append(title, description);
    button.addEventListener("click", () => runCommand(item));
    elements.commandList.append(button);
  });
  if (items.length) {
    elements.commandInput.setAttribute("aria-activedescendant", `command-option-${state.commandSelection}`);
  } else {
    elements.commandInput.removeAttribute("aria-activedescendant");
  }
}

function runCommand(item) {
  elements.commandDialog.close();
  item.action();
}

function commandKeyDown(event) {
  const items = commandItems(elements.commandInput.value);
  if (event.key === "ArrowDown") {
    event.preventDefault();
    state.commandSelection = Math.min(state.commandSelection + 1, items.length - 1);
    renderCommands();
  } else if (event.key === "ArrowUp") {
    event.preventDefault();
    state.commandSelection = Math.max(state.commandSelection - 1, 0);
    renderCommands();
  } else if (event.key === "Enter" && items[state.commandSelection]) {
    event.preventDefault();
    runCommand(items[state.commandSelection]);
  }
}

function showSettings(tab = state.settingsTab) {
  state.settingsTab = tab;
  document.querySelectorAll(".settings-tab").forEach((button) => {
    const active = button.dataset.settingsTab === tab;
    button.classList.toggle("active", active);
    button.setAttribute("aria-current", active ? "page" : "false");
  });
  renderSettings();
  if (!elements.settingsDialog.open) elements.settingsDialog.showModal();
}

function settingRow(title, description, control) {
  const row = document.createElement("div");
  row.className = "setting-row";
  const copy = document.createElement("div");
  copy.className = "setting-row-copy";
  const strong = document.createElement("strong");
  strong.textContent = title;
  const detail = document.createElement("span");
  detail.textContent = description;
  copy.append(strong, detail);
  row.append(copy, control);
  return row;
}

function switchControl(label, checked, onChange, disabled = false) {
  const wrap = document.createElement("label");
  wrap.className = "switch";
  const input = document.createElement("input");
  input.type = "checkbox";
  input.checked = checked;
  input.disabled = disabled;
  input.setAttribute("aria-label", label);
  input.addEventListener("change", () => onChange(input.checked));
  const visual = document.createElement("span");
  visual.setAttribute("aria-hidden", "true");
  wrap.append(input, visual);
  return wrap;
}

function renderSettings() {
  elements.settingsContent.replaceChildren();
  const heading = document.createElement("h3");
  const description = document.createElement("p");
  if (state.settingsTab === "appearance") {
    heading.textContent = "Appearance";
    description.textContent = "Tune the local client without hiding important state.";
    elements.settingsContent.append(heading, description);
    const segmented = document.createElement("div");
    segmented.className = "segmented-control";
    ["compact", "cozy", "touch"].forEach((density) => {
      const button = makeButton("", `${density} density`, () => {
        document.body.classList.remove("density-compact", "density-touch");
        if (density !== "cozy") document.body.classList.add(`density-${density}`);
        localStorage.setItem("wobbegong-density", density);
        renderSettings();
        const replacement = elements.settingsContent.querySelector(`[data-density="${density}"]`);
        replacement?.focus();
      });
      const current = localStorage.getItem("wobbegong-density") || "cozy";
      button.classList.toggle("active", density === current);
      button.dataset.density = density;
      button.setAttribute("aria-pressed", String(density === current));
      button.textContent = density[0].toUpperCase() + density.slice(1);
      segmented.append(button);
    });
    elements.settingsContent.append(settingRow("Message density", "Compact, cozy, or touch-friendly spacing.", segmented));
    const reduce = switchControl("Reduce motion", document.body.classList.contains("reduce-motion"), (checked) => {
      document.body.classList.toggle("reduce-motion", checked);
      localStorage.setItem("wobbegong-reduce-motion", String(checked));
    });
    elements.settingsContent.append(settingRow("Reduce motion", "Also follows your operating-system preference.", reduce));
  } else if (state.settingsTab === "privacy") {
    heading.textContent = "Privacy & safety";
    description.textContent = "This slice is intentionally honest about what it does not protect.";
    elements.settingsContent.append(heading, description);
    const localIndex = switchControl("Local search index", true, () => announce("The prototype local index remains on for this demo."), true);
    elements.settingsContent.append(settingRow("Local plaintext index", "Search data stays on this device, but it is not encrypted yet.", localIndex));
    const route = document.createElement("strong");
    route.textContent = "This device only";
    elements.settingsContent.append(settingRow("Carrier route", "No peer or homeserver route has been implemented.", route));
    const encryption = document.createElement("strong");
    encryption.textContent = "Not active";
    elements.settingsContent.append(settingRow("Endpoint encryption", "Do not enter secrets into this prototype.", encryption));
  } else {
    heading.textContent = "Contribution lab";
    description.textContent = "Shared capacity is deliberately last and cannot affect messaging.";
    elements.settingsContent.append(heading, description);
    const gate = document.createElement("div");
    gate.className = "moratorium-card";
    const gateTitle = document.createElement("strong");
    gateTitle.textContent = "Both safety gates remain active";
    const gateText = document.createElement("p");
    gateText.textContent = "No external jobs, arbitrary code, private AI work, reward, token, bid, or market can be activated here.";
    gate.append(gateTitle, gateText);
    elements.settingsContent.append(gate);
    [
      ["Storage contribution", "No encrypted shard service is running."],
      ["Bandwidth contribution", "No relay listener or network route is running."],
      ["Shared compute", "Only a separate off-by-default local controller model exists; it executes no work."],
    ].forEach(([title, detail]) => {
      elements.settingsContent.append(settingRow(title, detail, switchControl(title, false, () => {}, true)));
    });
  }
}

async function promptForChannel(category) {
  const name = window.prompt("Room name (letters, numbers, hyphens):");
  if (name === null) return;
  const normalized = name.trim().toLocaleLowerCase().replace(/\s+/gu, "-");
  if (!normalized) {
    announce("Room name cannot be empty.");
    return;
  }
  try {
    const payload = await api("/api/channels", {
      method: "POST",
      body: { community_id: state.activeCommunityId, name: normalized, category },
    });
    if (payload.communities || payload.channels) state.snapshot = cleanSnapshot(payload);
    else await refreshSnapshot();
    renderAll();
    announce(`Room ${normalized} created locally.`);
  } catch (error) {
    announce(`Room not created: ${error.message}`);
  }
}

function toggleMembers(force) {
  state.memberPanelOpen = typeof force === "boolean" ? force : !state.memberPanelOpen;
  if (window.innerWidth <= 820 && state.memberPanelOpen) state.channelPanelOpen = false;
  renderPanels();
  if (state.memberPanelOpen && window.innerWidth <= 1120) {
    elements.closeMembersButton.focus();
  } else if (!state.memberPanelOpen) {
    elements.toggleMembersButton.focus();
  }
}

function toggleChannels(force) {
  state.channelPanelOpen = typeof force === "boolean" ? force : !state.channelPanelOpen;
  if (window.innerWidth <= 820 && state.channelPanelOpen) state.memberPanelOpen = false;
  renderPanels();
  if (state.channelPanelOpen && window.innerWidth <= 820) {
    byId("communityMenuButton").focus();
  } else if (!state.channelPanelOpen) {
    elements.openChannelsButton.focus();
  }
}

function toggleVoicePreview() {
  state.voicePreview = !state.voicePreview;
  elements.voiceTray.classList.toggle("connected", state.voicePreview);
  elements.voiceStatus.textContent = state.voicePreview ? "Voice UI preview" : "Voice disconnected";
  elements.voiceDetail.textContent = state.voicePreview
    ? "No microphone · no network · no media keys"
    : "Preview only · no audio session";
  announce(state.voicePreview
    ? "Voice controls are now previewed. No microphone or network session was opened."
    : "Voice UI preview closed.");
}

function togglePressed(button, key, pressedLabel, releasedLabel) {
  state[key] = !state[key];
  button.setAttribute("aria-pressed", String(state[key]));
  button.setAttribute("aria-label", state[key] ? pressedLabel : releasedLabel);
  announce(state[key] ? pressedLabel : releasedLabel);
}

function insertCodeBlock() {
  const input = elements.messageInput;
  const start = input.selectionStart;
  const end = input.selectionEnd;
  const selected = input.value.slice(start, end);
  const insertion = `\`\`\`\n${selected}\n\`\`\``;
  input.setRangeText(insertion, start, end, "end");
  resizeComposer();
  input.focus();
}

function globalKeyDown(event) {
  const modifier = event.ctrlKey || event.metaKey;
  if (modifier && event.key.toLocaleLowerCase() === "k") {
    event.preventDefault();
    showCommandPalette();
  } else if (modifier && !event.shiftKey && event.key.toLocaleLowerCase() === "f") {
    event.preventDefault();
    showSearch();
  } else if (event.key === "Escape" && (state.channelPanelOpen || (state.memberPanelOpen && window.innerWidth <= 1120))) {
    if (state.channelPanelOpen) toggleChannels(false);
    else toggleMembers(false);
  }
}

function bindEvents() {
  elements.composerForm.addEventListener("submit", sendMessage);
  elements.messageInput.addEventListener("input", resizeComposer);
  elements.messageInput.addEventListener("keydown", composerKeyDown);
  byId("cancelReplyButton").addEventListener("click", cancelReply);
  byId("searchButton").addEventListener("click", showSearch);
  elements.searchInput.addEventListener("input", searchMessages);
  byId("securityDetailsButton").addEventListener("click", () => elements.detailsDialog.showModal());
  byId("toggleMembersButton").addEventListener("click", () => toggleMembers());
  elements.closeMembersButton.addEventListener("click", () => toggleMembers(false));
  elements.openChannelsButton.addEventListener("click", () => toggleChannels());
  elements.mobileScrim.addEventListener("click", () => {
    toggleChannels(false);
    toggleMembers(false);
  });
  ["openSettingsButton", "accountSettingsButton"].forEach((id) => byId(id).addEventListener("click", () => showSettings()));
  document.querySelectorAll(".settings-tab").forEach((button) => {
    button.addEventListener("click", () => showSettings(button.dataset.settingsTab));
  });
  elements.commandInput.addEventListener("input", () => {
    state.commandSelection = 0;
    renderCommands();
  });
  elements.commandInput.addEventListener("keydown", commandKeyDown);
  byId("talkButton").addEventListener("click", toggleVoicePreview);
  byId("voiceInfoButton").addEventListener("click", () => elements.detailsDialog.showModal());
  elements.microphoneButton.addEventListener("click", () => togglePressed(elements.microphoneButton, "muted", "Microphone muted in preview", "Mute microphone"));
  elements.headphonesButton.addEventListener("click", () => togglePressed(elements.headphonesButton, "deafened", "Audio deafened in preview", "Deafen audio"));
  byId("codeButton").addEventListener("click", insertCodeBlock);
  byId("emojiButton").addEventListener("click", () => {
    elements.messageInput.setRangeText("🙂", elements.messageInput.selectionStart, elements.messageInput.selectionEnd, "end");
    resizeComposer();
    elements.messageInput.focus();
  });
  byId("attachmentButton").addEventListener("click", () => announce("Attachments come after the message model. No file chooser was opened."));
  byId("inviteButton").addEventListener("click", () => announce("Invites require identity and verified contact work; no invite was created."));
  byId("newCommunityButton").addEventListener("click", () => announce("Community creation is not implemented in this local slice."));
  byId("newDmButton").addEventListener("click", () => announce("Direct-message creation requires identity work; no conversation was created."));
  byId("notificationButton").addEventListener("click", () => announce("Effective rule: mentions only. No operating-system notification integration is active."));
  byId("pinnedButton").addEventListener("click", () => announce("Pinned-message navigation is not implemented."));
  byId("communityMenuButton").addEventListener("click", () => announce("Community administration is not implemented in this slice."));
  elements.jumpLatestButton.addEventListener("click", () => {
    const surface = elements.messageList.parentElement;
    surface.scrollTop = surface.scrollHeight;
  });
  elements.messageList.parentElement.addEventListener("scroll", () => {
    const surface = elements.messageList.parentElement;
    elements.jumpLatestButton.hidden = surface.scrollHeight - surface.scrollTop - surface.clientHeight < 120;
  });
  window.addEventListener("keydown", globalKeyDown);
  window.addEventListener("resize", () => {
    if (window.innerWidth > 1120) state.memberPanelOpen = true;
    if (window.innerWidth > 820) state.channelPanelOpen = false;
    renderPanels();
  });
}

function restorePreferences() {
  const density = localStorage.getItem("wobbegong-density") || "cozy";
  if (["compact", "touch"].includes(density)) document.body.classList.add(`density-${density}`);
  if (localStorage.getItem("wobbegong-reduce-motion") === "true") document.body.classList.add("reduce-motion");
}

async function start() {
  cacheElements();
  restorePreferences();
  bindEvents();
  resizeComposer();
  try {
    await refreshSnapshot({ preserveSelection: false });
    announce(window.location.protocol === "file:"
      ? "File demo ready. Changes are temporary and disappear on reload."
      : "Local community ready. Messages remain on this device and are not E2EE yet.");
  } catch (error) {
    elements.communityTitle.textContent = "Local service unavailable";
    elements.roomTitle.textContent = "Could not open Wobbegong Local";
    elements.roomTopic.textContent = error.message;
    elements.timelineStatus.textContent = "Start the bundled local server and reload this page.";
    elements.messageInput.disabled = true;
    announce(error.message);
  }
}

window.addEventListener("DOMContentLoaded", start);
