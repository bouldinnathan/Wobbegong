"use strict";

(() => {
  // A loopback cookie crosses ports. Keep a second, independent proof
  // inside the tab and origin that completed the one-use pairing POST.
  const proofKey = "wbg-paired-origin";
  const handoff = document.querySelector('meta[name="wbg-origin-proof"]');
  let originProof = "";
  if (handoff) {
    const proof = handoff.content;
    handoff.remove();
    try {
      window.sessionStorage.setItem(proofKey, proof);
      window.location.replace("/");
    } catch (_err) {
      // The handoff page explains how to re-enable storage and pair again.
    }
    return;
  }
  try {
    originProof = window.sessionStorage?.getItem(proofKey) || "";
  } catch (_err) {
    // A browser with blocked site storage must pair again.
  }
  if (originProof && navigator.serviceWorker) {
    navigator.serviceWorker.addEventListener("message", (event) => {
      if (event.source && event.source === navigator.serviceWorker.controller &&
          event.data === "wbg-video-session" && event.ports.length === 1) {
        event.ports[0].postMessage(originProof);
      }
    });
    navigator.serviceWorker.register("/video-session.js", { updateViaCache: "none" })
      .then((registration) => {
        if (!navigator.serviceWorker.controller) {
          registration.active?.postMessage("wbg-claim-video-client");
        }
      })
      .catch(() => { /* The media endpoint fails closed when workers are disabled. */ });
  }
  const QUERY_DELIMITER = String.fromCharCode(63);
  const URL_DETECT_RE = /(https|http):\/\/[^\s<>()"']+/g;
  const QUICK_EMOJIS = ["👍", "🔒", "⚡", "🎉"];
  const ALL_REACTION_EMOJIS = [
    "👍", "🔒", "⚡", "🎉", "❤️", "🔥", "👀", "🚀",
    "✅", "😂", "🎯", "🛡️", "🌊", "🦈", "💯", "🙏",
  ];

  const BASE_DOC_TITLE = "Wobbegong Secure — WBG0 Signal-Grade E2EE Client";
  // Keep this breakpoint aligned with the single-pane workspace in styles.css.
  const phoneLayout = window.matchMedia?.("(max-width: 720px)");
  const tabletLayout = window.matchMedia?.("(min-width: 721px) and (max-width: 1100px)");
  const SCREEN_IDLE_MS = 4000;
  const SCREEN_FRAME_MS = 350;
  const MAX_ADDITIONAL_SCREENS = 2;
  const SCREEN_SURFACE_LABELS = new Map([
    ["browser", "a browser tab"],
    ["window", "a window"],
    ["monitor", "a monitor"],
  ]);
  const CAMERA_FRAME_MS = 250;
  const CAMERA_BASE64_LIMIT = 64 * 1024;
  const MAX_RELAY_COPY_REPORTS = 16;
  const RELAY_COPY_LABELS = {
    complete: "Reported complete",
    partial: "Reported incomplete",
    expired: "Reported expired",
    missing: "Reported missing",
    unchecked: "Unchecked",
  };
  const WATCH_REQUEST_WAIT_MS = [2000, 4000, 4000];
  const WATCH_SEND_TIMEOUT_MS = 5000;
  const WATCH_PLAYBACK_REFRESH_MS = 8000;
  const WATCH_PLAYBACK_TIMEOUT_MS = 3 * WATCH_PLAYBACK_REFRESH_MS;
  const HAVE_FUTURE_DATA = 3;
  const WATCH_MIN_RATE_MILLI = 250;
  const WATCH_MAX_RATE_MILLI = 4000;
  const WATCH_SHARING_NOTE = "Sharing play, pause, and seek with your contact.";
  const WATCH_DISCONNECTED_NOTE = "Connection lost. Playback paused while Wobbegong reconnects.";
  const DM_BLOCKED_NOTE = "DMs blocked. To resume messages and calls, choose Unblock DMs in Inspector → Security.";
  const PREF_KEY_NOTIFY = "wbg_ui_pref_notify";
  const PREF_KEY_QUIET_HOURS = "wbg_ui_pref_quiet_hours";
  const PREF_KEY_LAYOUT = "wbg_ui_pref_layout";
  const PREF_KEY_MEDIA_CACHE = "wbg_ui_pref_media_cache";
  const PREF_KEY_SAVE_DM_VIDEOS = "wbg_ui_pref_save_dm_videos";
  const PREF_KEY_DISABLE_YOUTUBE = "wbg_ui_pref_disable_youtube";
  const TYPING_THROTTLE_MS = 2500;
  const TYPING_EXPIRY_MS = 4000;
  const VOICE_NOTE_SECONDS = 60;
  const MAX_VOICE_NOTE_BYTES = 1024 * 1024;
  const VOICE_NOTE_FORMATS = [
    ["audio/webm", "webm"],
    ["audio/ogg", "ogg"],
    ["audio/mp4", "m4a"],
  ];
  let voiceNote = null;
  let mediaFileSelection = null;
  const GIFS = [
    { name: "Jumping with a dog", tags: "dog pet happy jump", path: "/gif-doggie.gif" },
    { name: "Coffee hug", tags: "coffee drink tired morning", path: "/gif-coffee.gif" },
    { name: "Sprinting", tags: "run running fast hurry", path: "/gif-sprinting.gif" },
  ];
  const bundledGifFrames = new Map();
  const reducedMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)");
  const pauseGif = new WeakMap();
  const MAX_SHARED_GIF_RESULTS = 48;
  const RELAY_KEY_MISMATCH = "Relay identity verification failed. Saved keys are unchanged. Check with the operator through a separate trusted channel. For a planned change, choose Review key replacement in Mesh.";
  let commonsMediaSearch = null;
  let composerMediaKind = "gif";
  const COMMONS_PICKER_FORMATS = {
    gif: { name: "GIF", mime: "image/gif", endpoint: "/api/v1/media/commons" },
    video: { name: "video", mime: "video/webm", endpoint: "/api/v1/media/commons/video" },
    image: { name: "image", endpoint: "/api/v1/media/commons/images" },
  };
  let commonsLinkPreview = null;
  let savedCommonsLink = null;
  let alternateCommonsLink = null;
  let youtubeReview = null;
  let attachmentShare = null;
  let relayRepairView = null;
  const dmSeedNotes = new Map();
  const dmSeedHints = new Map();
  let profileDiskRequest = null;
  let mediaStorageRequest = null;
  let mobileLimitRequest = null;
  let mobileTransfers = null;
  let vaultPassphraseCheck = null;
  let publicHandleRequest = null;
  let requestLimitsView = null;
  let localMediaInventory = null;
  let offlineSaveView = null;
  const offlineSaveSubmissions = new Map();
  let savedMediaSearch = null;
  let savedMediaSearchTimer = null;
  let savedVideoPreview = null;
  let savedImagePreview = null;
  const DISCORD_CHANNEL_TYPES = new Set([
    "GuildTextChat", "GuildNews", "GuildNewsThread", "GuildPublicThread",
  ]);
  const MAX_DISCORD_ARCHIVE_BYTES = 16 * 1024 * 1024;
  const MAX_DISCORD_BUNDLE_BYTES = 64 * 1024 * 1024;
  const MAX_DISCORD_SNAPSHOT_FILE_BYTES = 64 * 1024 * 1024;
  const DISCORD_SNAPSHOT_FORMAT = "wobbegong.discord-channel";
  const androidWebView = /\bWobbegongAndroidTest\b/.test(window.navigator?.userAgent || "");
  const androidTrialUpdates = androidWebView && /\bWobbegongTrialUpdates\b/.test(window.navigator.userAgent);
  const androidMailboxTrial = androidWebView && /\bWobbegongMailboxTrial\b/.test(window.navigator.userAgent);
  const RELAY_PINS_UNAVAILABLE = androidWebView
    ? "This phone can’t read its saved router keys. Keep your app data. Close and reopen Wobbegong before trying again."
    : "Saved relay keys are unavailable. Restore a valid relays.json in this vault's directory to allow new connections.";
  let wifiScan = null;
  const MAX_DISCORD_MESSAGES = 20_000;
  const MAX_DISCORD_MESSAGE_VERSIONS = 16;
  const MAX_DISCORD_EXPORT_PARTS = 64;
  const MAX_DISCRUB_PAGES = 64;
  const MAX_DISCRUB_GROUPS = 2048;
  const MAX_PACKAGE_DIRECTORY_BYTES = 8 * 1024 * 1024;
  const MAX_PACKAGE_DESCRIPTORS = 2048;
  const MAX_CHANNEL_DESCRIPTOR_BYTES = 16 * 1024;
  const PACKAGE_CHANNEL_TYPES = new Map([
    ["0", "GuildTextChat"], ["GUILD_TEXT", "GuildTextChat"],
    ["5", "GuildNews"], ["GUILD_ANNOUNCEMENT", "GuildNews"], ["GUILD_NEWS", "GuildNews"],
    ["10", "GuildNewsThread"], ["ANNOUNCEMENT_THREAD", "GuildNewsThread"], ["GUILD_NEWS_THREAD", "GuildNewsThread"],
    ["11", "GuildPublicThread"], ["PUBLIC_THREAD", "GuildPublicThread"], ["GUILD_PUBLIC_THREAD", "GuildPublicThread"],
  ]);
  let discordBundle = null;
  let discrubZip = null;
  let discordArchive = null;
  let discordHistory = null;
  let discordArchiveSource = null;
  let discordArchiveLoad = 0;
  let discordArchiveRead = null;
  let discordArchiveSave = null;
  let closeDiscordReply = null;
  let discordSavedChannelsLoad = 0;
  let discordSavedSearch = null;
  let discordArchiveMessageId = null;
  let manualCodeCopy = null;
  let generatedInvite = null;
  const DISCORD_ARCHIVE_API = "/api/v1/archives/discord";
  const DISCORD_SEARCH_FILTERS = [
    "discord-search-phrase", "discord-search-exclude",
    "discord-search-channel", "discord-search-author", "discord-search-from", "discord-search-through",
    "discord-search-attachment", "discord-search-message",
  ];

  const RECEIPT_STAGES = {
    QueuedLocal: {
      label: "Queued locally",
      hint: "The message is waiting on this device to be sent.",
    },
    AcceptedByCarrier: {
      label: "Forwarding attempted",
      hint: "This device tried to forward the message. Storage and delivery are unconfirmed.",
    },
    StoredRemotely: {
      label: "Stored remotely",
      hint: "A router confirmed it saved an encrypted copy. The copy can expire or be removed to free space. Delivery is still unconfirmed.",
    },
    DeliveredToRecipient: {
      label: "Delivered",
      hint: "The recipient’s device confirmed delivery.",
    },
    ReadByRecipient: {
      label: "Read",
      hint: "The recipient’s device sent a verified read receipt.",
    },
  };

  const RECEIPT_ALIASES = {
    queuedlocal: "QueuedLocal",
    queued_local: "QueuedLocal",
    acceptedbycarrier: "AcceptedByCarrier",
    accepted_by_carrier: "AcceptedByCarrier",
    storedremotely: "StoredRemotely",
    stored_remotely: "StoredRemotely",
    deliveredtorecipient: "DeliveredToRecipient",
    delivered_to_recipient: "DeliveredToRecipient",
    readbyrecipient: "ReadByRecipient",
    read_by_recipient: "ReadByRecipient",
  };

  const RECEIPT_RANK = {
    QueuedLocal: 0,
    AcceptedByCarrier: 1,
    StoredRemotely: 2,
    DeliveredToRecipient: 3,
    ReadByRecipient: 4,
  };

  function normalizeReceiptState(raw) {
    if (!raw) {
      return "QueuedLocal";
    }
    const cleaned = String(raw).trim().toLowerCase();
    return Object.hasOwn(RECEIPT_ALIASES, cleaned) ? RECEIPT_ALIASES[cleaned] : "QueuedLocal";
  }

  function maxReceiptState(existingRaw, incomingRaw) {
    const existing = normalizeReceiptState(existingRaw);
    const incoming = normalizeReceiptState(incomingRaw);
    const existingRank = RECEIPT_RANK[existing] || 0;
    const incomingRank = RECEIPT_RANK[incoming] || 0;
    return choose(incomingRank >= existingRank, incoming, existing);
  }

  // History, live receipts and pending-page snapshots can arrive in any order.
  function recordDmReceipt(messageId, incoming) {
    const target = findMessageById(messageId);
    const known = maxReceiptState(state.pendingReceipts.get(messageId), target?.receipt_state);
    const receipt = maxReceiptState(known, incoming);
    state.pendingReceipts.set(messageId, receipt);
    if (target && target.receipt_state !== receipt) {
      target.receipt_state = receipt;
      refreshDmReceipt(target);
    }
    return receipt;
  }

  function receiptDetails(receipt, retryUnavailable, held = false) {
    const stage = RECEIPT_STAGES[receipt] || RECEIPT_STAGES.QueuedLocal;
    if (held) {
      return {
        label: stage.label + " · Retry paused",
        hint: "This encrypted copy may contain an earlier IP address. Router only keeps it here. Switching back to your previous mode and restarting allows retries and may share that address.",
      };
    }
    if (!retryUnavailable) return stage;
    if (receipt === "QueuedLocal") {
      return { label: "Delivery unconfirmed", hint: "No saved retry copy on this device." };
    }
    return { label: stage.label, hint: stage.hint + " No saved retry copy on this device." };
  }

  function choose(condition, whenTrue, whenFalse) {
    if (condition) {
      return whenTrue;
    }
    return whenFalse;
  }

  function bytesToBase64(bytes) {
    const chunks = [];
    const step = 0x8000;
    for (let offset = 0; offset < bytes.length; offset += step) {
      const slice = bytes.subarray(offset, Math.min(offset + step, bytes.length));
      chunks.push(String.fromCharCode.apply(null, slice));
    }
    return window.btoa(chunks.join(""));
  }

  function base64ToBytes(b64) {
    const cleaned = String(b64 || "").replace(/\s+/g, "");
    const bin = window.atob(cleaned);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function shortId(id) {
    if (!id || typeof id !== "string") {
      return "unknown";
    }
    if (id.length <= 20) {
      return id;
    }
    return id.slice(0, 13) + "…" + id.slice(-6);
  }

  function formatTimestamp(ms) {
    if (!ms || Number.isNaN(Number(ms))) {
      return "now";
    }
    const d = new Date(Number(ms));
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  }

  function formatByteSize(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) {
      return n + " B";
    }
    if (n < 1024 * 1024) {
      return (n / 1024).toFixed(1) + " KiB";
    }
    return (n / (1024 * 1024)).toFixed(2) + " MiB";
  }

  function extractFirstUrl(text) {
    if (!text || typeof text !== "string") {
      return null;
    }
    URL_DETECT_RE.lastIndex = 0;
    const match = URL_DETECT_RE.exec(text);
    if (!match) {
      return null;
    }
    return match[0].replace(/[.,;:!]+$/, "");
  }

  // Preserve the raw order, escapes and repeated values. Unknown fields
  // could carry a signature or capability. Leave those links intact.
  function withoutLinkTracking(raw) {
    const query = raw.indexOf("?");
    const hash = raw.indexOf("#");
    if (query < 0 || (hash >= 0 && hash < query) || /[\s\\\u0000-\u001f]|%(?![0-9a-f]{2})/i.test(raw)) {
      return raw;
    }
    try {
      const url = new URL(raw);
      if (!["https:", "http:"].includes(url.protocol) || url.username || url.password ||
          !/^https?:\/\/[^/?#@]+(?:[/?#]|$)/i.test(raw)) return raw;
    } catch (_err) {
      return raw;
    }
    const fields = raw.slice(query + 1, hash < 0 ? undefined : hash).split("&");
    const kept = [];
    for (const field of fields) {
      if (!field.includes("=") || field.includes(";")) return raw;
      const name = field.slice(0, field.indexOf("="));
      if (/^(?:utm_(?:source|medium|campaign|term|content|id|source_platform|creative_format|marketing_tactic)|fbclid|gclid|dclid|msclkid|mc_cid|mc_eid|igshid)$/i.test(name)) {
        continue;
      }
      if (!/^(?:id|v|t|list|index|start|end|page|q|search|sort|lang|hl|time_continue)$/i.test(name)) {
        return raw;
      }
      kept.push(field);
    }
    return raw.slice(0, query) + (kept.length ? "?" + kept.join("&") : "") +
      (hash < 0 ? "" : raw.slice(hash));
  }

  function readUiPref(key, fallback) {
    try {
      if (window.localStorage && typeof window.localStorage.getItem === "function") {
        const val = window.localStorage.getItem(key);
        if (val !== null && val !== undefined && val !== "") {
          return String(val);
        }
      }
    } catch (_err) {
      // Ignore storage restrictions in private/headless contexts
    }
    return fallback;
  }

  function writeUiPref(key, val) {
    try {
      if (window.localStorage && typeof window.localStorage.setItem === "function") {
        window.localStorage.setItem(key, String(val));
      }
    } catch (_err) {
      // Ignore storage restrictions
    }
  }

  // A browser origin may serve different vaults. Never migrate a browser-wide
  // opt-in or use an account identifier as a persistent browser storage key.
  let dmVideoPrefKey = "";

  function dmVideoKey(account) {
    const scope = account?.media_preference_scope;
    return state.unlocked && typeof scope === "string" && /^[0-9a-f]{32}$/.test(scope)
      ? PREF_KEY_SAVE_DM_VIDEOS + "." + scope : "";
  }

  function autoSaveDmVideos() {
    return !!dmVideoPrefKey && dmVideoPrefKey === dmVideoKey(state.account) &&
      el("save-dm-videos").checked && readUiPref(dmVideoPrefKey, "0") === "1";
  }

  function dmVideoPlayLabel() {
    return el("save-dm-videos").checked ? "Play and save as you watch" : "Open video for this session";
  }

  function syncDmVideoPreference(account, force = false, requested = null) {
    const key = dmVideoKey(account);
    const input = el("save-dm-videos");
    if (!force && key === dmVideoPrefKey) return;
    const saving = requested !== null && key && key === dmVideoPrefKey;
    if (saving) writeUiPref(key, requested ? "1" : "0");
    dmVideoPrefKey = key;
    input.disabled = !key;
    const stored = key ? readUiPref(key, "") : "";
    const failed = saving && stored !== (requested ? "1" : "0");
    input.checked = !failed && stored === "1";
    el("save-dm-videos-help").textContent = failed
      ? "This browser couldn’t save the change. Automatic saving is off for this session."
      : key ? "Only for this vault in this browser. Turning this off stops new saves. Cancel an active save in the player."
        : "Automatic saving is unavailable for this vault. You can still choose Save as you watch for individual videos.";
    // Keep current players and their explicit save/cancel controls intact.
    for (const button of document.querySelectorAll(".dm-video-open")) button.textContent = dmVideoPlayLabel();
    for (const button of document.querySelectorAll(".dm-video-save")) button.classList.toggle("hidden", input.checked);
  }

  function stripDefaultRelayPort(endpointRaw) {
    const cleaned = String(endpointRaw || "").trim();
    if (!cleaned) {
      return "";
    }
    const hashIdx = cleaned.indexOf("#");
    const hostPort = choose(hashIdx >= 0, cleaned.slice(0, hashIdx), cleaned);
    return hostPort.replace(/:8080$/, "");
  }

  const state = {
    volatileCapability: "",
    pairedBrowser: false,
    browserSessionId: "",
    vaultLockGeneration: null,
    vaultViewRequiresUnlock: false,
    unlocked: false,
    vaultStatus: "checking",
    vaultUnlockError: null,
    listenAddr: "127.0.0.1:0",
    homeDomain: "",
    relayAddr: "",
    relayConnections: null,
    relayPreviewEnabled: false,
    offlineLaunch: false,
    offlineDmCodes: false,
    mobileMailWarningShown: false,
    network: null,
    networkUnavailable: false,
    networkTimer: null,
    networkBusy: false,
    networkSaving: false,
    networkRequest: 0,
    requireVerifiedContacts: null,
    verificationSaving: false,
    dmCallsEnabled: true,
    publicHandlePublicationEnabled: false,
    peerCount: 0,
    connectedPeers: [],
    account: null,
    youtubeCheckConfigured: false,
    dmSendDeduplication: false,
    dmShareDeduplication: false,

    notificationsEnabled: false,
    quietHours: { enabled: false, start: "22:00", end: "07:00" },
    quietTimer: null,

    navMode: "dm", // "dm" | "space"
    activeContactId: null,
    activeSpaceId: null,
    activeChannelId: null,
    activeThreadRootId: null,
    threadDrafts: new Map(),
    visibleThreadDraft: null,
    inspectorOpen: true,
    inspectorTab: "security",
    spaceInviteScope: null,
    watchSession: null,
    sharedVideoActivity: null,

    contacts: [],
    dmAlerts: null,
    dmRetention: null,
    dmBlocks: null,
    dmBlockPrompt: null,
    dmBlockUpdate: null,
    relayCopyGoals: null,
    relayGoalUpdate: null,
    relayPlacements: null,
    routerGroupView: null,
    routerGroupUpdate: null,
    placementDraft: null,
    placementUpdate: null,
    dmAlertUpdate: null,
    spaces: [],
    spaceInvitations: [],
    spaceSnapshotRequest: 0,
    channelKindsCache: new Map(),
    spaceRemovalRevision: 0,
    channelRemovalRevisions: new Map(),
    messagesByScope: new Map(), // key: "dm:<id>" | "channel:<id>" -> Array<MessageView>
    pendingHistoryReads: new Set(),
    dmHistory: null,
    pendingReceipts: new Map(), // message_id -> monotonic ReceiptState
    unreadScopes: new Set(),
    unreadCounts: new Map(), // scopeKey -> count
    dmUnreadCounts: new Map(), // contact ID -> saved count
    dmNotifications: new Map(),
    channelNotification: null,
    dmUnreadRefresh: null,
    readAckSent: new Set(),

    typingByScope: new Map(), // scopeKey -> Map<senderId, { alias, expiresAt, timer }>
    lastTypingSentAt: 0,
    typingEndpointUnsupported: false,

    messageEdit: null,
    openEmojiPickerMsgId: null,
    deferredReactions: new Set(),
    deferredChannel: null,
    highlightedMessageId: null,

    composeDrafts: new Map(),
    composeDraftKey: null,
    stagedAttachments: [],
    consentedMessageEmbeds: new Map(), // message_id -> EmbedPreview

    activeObjectUrls: new Set(),
    decryptedMediaCache: new Map(), // cidKey -> { url, mime, filename, totalBytes }
    mediaFetchInFlight: new Set(),
    videoExport: null,
    localMediaPreviewAttempts: new WeakSet(),
    relayRestoreInFlight: new Map(), // Attachment path → verification source, or "" during a copy.
    relayRecoveryNotes: new Map(),
    relayCheckInFlight: new Set(),
    relayCopyReports: new Map(),
    mediaSession: 0,

    eventAbortController: null,
    eventReconnectTimer: null,
    eventBackoffMs: 500,
    streamConnected: false,
    missedEvents: false,

    call: {
      deckOpen: false,
      joinedRoomId: null,
      joining: null,
      transmitSettings: new Map(),
      activeRooms: [],
      participants: [],
      departed: new Set(),
      rosterObservation: 0,
      rosterConfirmed: false,
      rosterRequest: 0,
      audioActive: false,
      deafened: false,
      screenActive: false,
      audioTimer: null,
      screenTimer: null,
      micCapture: null,
      pushToTalk: null,
      playbackCtx: null,
      playbackGain: null,
      participantAudio: new Map(),
      audioInputId: "",
      audioOutputId: "",
      devicesQuery: null,
      audioOutputSwitch: null,
      audioOutputBlocked: false,
      mediaStream: null,
      screenStream: null,
      screenCapture: null,
      screenSend: null,
      screenStop: null,
      screenView: null,
      screenTiles: new Map(),
      screenIdleTimer: null,
      screenLightbox: null,
      screenSequences: new Map(),
      cameraInputId: "",
      cameraInputAvailable: true,
      cameraCapture: null,
      cameraStop: null,
      cameraView: null,
      lastCameraSequence: 0,
      txAudioFrames: 0,
      txScreenFrames: 0,
      rxAudioFrames: 0,
      rxScreenFrames: 0,
    },
  };

  function el(id) {
    return document.getElementById(id);
  }

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function showToast(message, level) {
    const container = el("toast-container");
    if (!container) {
      return;
    }
    const kind = level || "info";
    const toast = makeEl("div", "toast toast-" + kind, message);
    container.appendChild(toast);
    window.setTimeout(() => {
      if (toast.parentNode) {
        toast.parentNode.removeChild(toast);
      }
    }, 4200);
  }

  const DISK_FULL = "This device is out of disk space. Free space on the device, then try again.";

  function showMediaQuotaNotice(reason, message = "This encrypted copy exceeds the available Wobbegong media limit. Free a local copy or raise the limit.") {
    if (reason === "disk_full") message = DISK_FULL;
    if (state.unlocked) {
      el("media-quota-message").textContent = message;
      el("media-quota-notice").classList.remove("hidden");
    }
    return message;
  }

  function dismissMediaQuotaNotice() {
    el("media-quota-notice").classList.add("hidden");
    el("media-quota-message").textContent = "";
  }

  async function manageLocalCopiesFromNotice() {
    if (!state.unlocked || el("media-quota-notice").classList.contains("hidden")) {
      return;
    }
    dismissMediaQuotaNotice();
    const usage = openModal("modal-vault");
    const copies = localMediaInventory ? null : toggleLocalMediaInventory();
    el("btn-review-unused-media").focus();
    await Promise.all([usage, copies]);
  }

  function registerObjectUrl(blobUrl) {
    state.activeObjectUrls.add(blobUrl);
    updateSecurityInspector();
    return blobUrl;
  }

  function revokeAllObjectUrls() {
    for (const url of state.activeObjectUrls) {
      try {
        URL.revokeObjectURL(url);
      } catch (_err) {
        // Ignore already-revoked URLs
      }
    }
    state.activeObjectUrls.clear();
    state.decryptedMediaCache.clear();
    state.mediaFetchInFlight.clear();
    state.localMediaPreviewAttempts = new WeakSet();
    state.relayRestoreInFlight.clear();
    state.relayRecoveryNotes = new Map();
    state.relayCheckInFlight.clear();
    state.relayCopyReports.clear();
    updateSecurityInspector();
  }

  function assertCleanApiPath(path) {
    if (typeof path !== "string" || !path.startsWith("/api/v1/")) {
      throw new Error("Invalid loopback IPC endpoint path");
    }
    if (path.indexOf(QUERY_DELIMITER) !== -1) {
      throw new Error("URL query strings are strictly forbidden on /api/v1/*");
    }
  }

  function buildApiHeaders(isStream) {
    const headers = {
      "X-Wbg-Ui-Request": "1",
      Accept: choose(isStream, "application/x-ndjson", "application/json"),
    };
    if (state.volatileCapability) {
      headers["X-Wbg-Capability"] = state.volatileCapability;
    }
    if (originProof) {
      headers["X-Wbg-Ui-Session"] = originProof;
    }
    return headers;
  }

  async function apiRequest(method, path, bodyObj, signal) {
    assertCleanApiPath(path);
    const session = state.mediaSession;
    const headers = buildApiHeaders(false);
    const init = {
      method,
      headers,
      credentials: "same-origin",
      mode: "same-origin",
      referrerPolicy: "same-origin",
      redirect: "error",
      signal,
    };
    if (method === "POST") {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(bodyObj || {});
    }
    const response = await window.fetch(path, init);
    let parsed = null;
    const rawText = await response.text();
    if (signal?.aborted) {
      throw new Error("request_aborted");
    }
    if (rawText) {
      try {
        parsed = JSON.parse(rawText);
      } catch (_err) {
        parsed = { raw: rawText };
      }
    }
    if (!response.ok) {
      const detail = (parsed && (parsed.error || parsed.message)) || ("HTTP " + response.status);
      if (response.status === 401 && detail === "browser_access_required") {
        returnToBrowserPairing("/pair");
      }
      let message = detail;
      if (detail === "disk_full") {
        message = DISK_FULL;
      } else if (detail === "relay_key_mismatch") {
        message = RELAY_KEY_MISMATCH;
      } else if (detail === "attachment_audience_mismatch") {
        message = "This attachment belongs to another conversation. Choose Share to another DM to send a separately encrypted copy.";
      } else if (detail === "router_only_hold") {
        message = "Router only paused this retry to protect your previous IP address.";
      } else if (detail === "relay_tunnel_required") {
        message = routerConnectionHelp();
      } else if (detail === "invite_route_incompatible") {
        message = "This code has no usable route for Router only. Ask the sender to connect to a Wobbegong router and create a new invite.";
      } else if (detail === "request_sender_blocked") {
        message = "You blocked new requests from this account. To accept, unblock it in Account and Vault → New requests, then try again.";
      } else if (detail === "dm_contact_blocked") {
        message = DM_BLOCKED_NOTE;
      } else if (detail === "request_limit_reached") {
        message = "You’ve reached a new request limit. Review your limits in Account and Vault → New requests.";
      } else if (detail === "relay_timeout") {
        message = "Connection timed out. Check that the router is running, you’re on the right network or VPN, and the firewall allows this TCP port. Then retry.";
      } else if (detail === "relay_connection_refused") {
        message = "Connection refused. Check that Wobbegong is running as a router on this host and listening on the selected TCP port.";
      } else if (detail === "relay_unreachable") {
        message = "Couldn’t reach the router. Check the hostname or IP address and your network or VPN connection.";
      } else if (detail === "relay_connection_interrupted") {
        message = "The connection closed during setup. Confirm the router’s TCP port with its operator and retry.";
      } else if (detail === "relay_not_router") {
        message = "This Wobbegong device isn’t acting as a router. Ask the operator for a router address.";
      } else if (detail === "relay_verification_failed") {
        message = "The service replied, but Wobbegong couldn’t verify its identity. Confirm the address, port and fingerprint with the operator through another channel. Keep any saved key.";
      } else if (detail === "remote_transport_disabled") {
        message = androidWebView
          ? "In Chats → NET, choose Router only, save and restart. Unlock your vault and connect to your router."
          : "Remote relays are disabled for this launch. Open the installed Wobbegong app or start with --allow-pinned-remote-relays.";
      } else if (detail === "mesh_access_denied") {
        message = "Check Mesh for a disconnected or blocked router. On a private mesh, confirm the invitation and both profiles’ access lists with the administrator.";
      } else if (detail === "relay_pins_unavailable") {
        message = RELAY_PINS_UNAVAILABLE;
      } else if (detail === "relay_pin_save_failed") {
        message = "Could not save the relay key. Check that the vault directory is writable and try again.";
      } else if (detail === "relay_pins_full") {
        message = "The saved relay list is full. Remove an old entry in Mesh to make room.";
      } else if (detail === "relay_connection_limit") {
        message = "This node has reached its outgoing relay limit. Restart with automatic discovery off, then select the relays you need.";
      } else if (detail === "relay_upgrade_required") {
        message = "This relay needs an update before it can accept a connection from this client.";
      } else if (detail === "local_request_busy") {
        message = "The local daemon is handling other large requests. Try again when they finish.";
      } else if (detail === "relay_read_busy") {
        message = "A router is busy serving stored data. The copy may still be available. Try again shortly.";
      }
      const err = new Error(message);
      err.status = response.status;
      err.code = detail;
      throw err;
    }
    // Display saves acknowledge device preferences only. A vault lock can
    // race the reply without invalidating the phone's saved selection.
    if (state.mediaSession !== session && path !== "/api/v1/account/lock" &&
        path !== "/api/v1/android/display-settings" &&
        path !== "/api/v1/ui/disconnect-browser") {
      throw new Error("vault_session_changed");
    }
    return parsed || {};
  }

  function mediaReadBusy(err) {
    return err.code === "relay_read_busy" || err.code === "local_request_busy";
  }

  /* Data Normalizers */
  function normalizeContact(raw) {
    if (!raw || typeof raw !== "object") {
      return null;
    }
    const id = raw.contact_id || raw.account_id;
    if (typeof id !== "string" || !id) {
      return null;
    }
    return {
      contact_id: id,
      alias: typeof raw.alias === "string" && raw.alias.trim() ? raw.alias : shortId(id),
      safety_code: typeof raw.safety_code === "string" ? raw.safety_code : "",
      verified: raw.verified === true,
      identity_pk: raw.identity_pk || null,
    };
  }

  // Aliases are display names. Keep all actions bound to the original account
  // ID, including when a paired browser changes a name in an open dialog.
  const sameNameIds = new Set();
  const contactLabelsById = new Map();
  const recipientLabels = new WeakMap();

  function sameNameIdentity(contact) {
    return contact && sameNameIds.has(contact.contact_id)
      ? shortId(contact.contact_id) + (contact.verified ? " · Verified" : " · Unverified") : "";
  }

  function recipientName(id) {
    const contact = contactLabelsById.get(id);
    const identity = sameNameIdentity(contact);
    return contact ? contact.alias + (identity ? " · " + identity : "") : shortId(id);
  }

  function bindRecipientLabel(node, contactId, render) {
    node.classList.add("dm-recipient-label");
    recipientLabels.set(node, { contactId, render });
    render(contactLabelsById.get(contactId));
    return node;
  }

  function refreshContactNames() {
    const first = new Map();
    sameNameIds.clear();
    contactLabelsById.clear();
    for (const contact of state.contacts) {
      const id = contact.contact_id;
      contactLabelsById.set(id, contact);
      const name = contact.alias.normalize("NFKC").trim().replace(/\s+/g, " ").toLowerCase();
      const previous = first.get(name);
      if (previous && previous !== id) {
        sameNameIds.add(previous);
        sameNameIds.add(id);
      } else {
        first.set(name, id);
      }
    }
    for (const node of document.querySelectorAll(".dm-recipient-label")) {
      const binding = recipientLabels.get(node);
      if (binding) binding.render(contactLabelsById.get(binding.contactId));
    }
    if (activeModal === el("modal-verify")) {
      const contact = contactLabelsById.get(el("verify-contact-form").dataset.contactId);
      if (contact) renderVerificationName(contact);
      else closeModals();
    }
  }

  function recipientOption(contact, alwaysShowId = false) {
    const option = makeEl("option");
    option.value = contact.contact_id;
    return bindRecipientLabel(option, contact.contact_id, current => {
      const identity = sameNameIdentity(current);
      option.textContent = !current ? "Unavailable" : identity ? identity + " · " + current.alias :
        current.alias + (alwaysShowId ? " · " + shortId(current.contact_id) : "");
    });
  }

  function labelDmRetry(button, id) {
    bindRecipientLabel(button, id, contact => {
      if (sameNameIdentity(contact)) button.setAttribute("aria-label", "Retry delivery to " + recipientName(id));
      else button.removeAttribute("aria-label");
    });
  }

  function upsertContact(contact) {
    if (dmRemoved(contact.contact_id)) return;
    const index = state.contacts.findIndex((item) => item.contact_id === contact.contact_id);
    if (index >= 0) {
      state.contacts[index] = Object.assign({}, state.contacts[index], contact);
    } else {
      state.contacts.push(contact);
    }
    refreshContactNames();
    refreshWarningContacts();
  }

  function normalizeChannel(raw, fallbackSpaceId) {
    if (!raw || typeof raw !== "object") {
      return null;
    }
    const channelId = raw.channel_id || raw.id;
    if (!channelId) {
      return null;
    }
    const idStr = String(channelId);
    const cachedKind = state.channelKindsCache.get(idStr);
    const kind = String(raw.kind || cachedKind || "text").toLowerCase();
    state.channelKindsCache.set(idStr, kind);
    return {
      channel_id: idStr,
      space_id: String(raw.space_id || fallbackSpaceId || ""),
      name: String(raw.name || "general"),
      kind,
    };
  }

  function normalizeSpace(raw) {
    if (!raw || typeof raw !== "object") {
      return null;
    }
    const spaceId = raw.space_id || raw.id;
    if (!spaceId) {
      return null;
    }
    const idStr = String(spaceId);
    const existing = state.spaces.find((s) => s.space_id === idStr);
    let rawChannels = [];
    if (Array.isArray(raw.channels)) {
      rawChannels = raw.channels;
    } else if (existing && Array.isArray(existing.channels)) {
      rawChannels = existing.channels;
    }
    const channels = rawChannels
      .map((ch) => normalizeChannel(ch, idStr))
      .filter(Boolean);
    let epochVal = 1;
    if (raw.epoch !== undefined && raw.epoch !== null) {
      epochVal = Number(raw.epoch);
    } else if (existing && existing.epoch !== undefined) {
      epochVal = Number(existing.epoch);
    }
    // Never carry owner privileges or a member count over an incomplete snapshot.
    const ids = Array.isArray(raw.members) ? raw.members.map((member) =>
      typeof member === "string" ? member : member?.member_id || member?.account_id) : null;
    const members = ids?.every((id) => typeof id === "string" && id.trim())
      ? [...new Set(ids)] : [];
    const ownerId = members.includes(raw.owner_id) ? raw.owner_id : null;
    const excluded = ownerId && ownerId === state.account?.account_id && Array.isArray(raw.revoked_members)
      ? raw.revoked_members.filter(id => typeof id === "string" && id.trim() && !members.includes(id)) : [];
    return {
      space_id: idStr,
      name: String(raw.name || (existing && existing.name) || "Space"),
      epoch: epochVal,
      owner_id: ownerId,
      legacy_record: raw.legacy_record === true,
      members,
      revoked_members: [...new Set(excluded)],
      channels,
    };
  }

  function normalizeReactions(rawReactions) {
    const myId = state.account && state.account.account_id;
    const summary = [];
    if (!rawReactions) {
      return summary;
    }
    if (Array.isArray(rawReactions)) {
      const grouped = new Map();
      for (const item of rawReactions) {
        if (item && typeof item === "object" && item.emoji) {
          const emoji = String(item.emoji);
          if (!grouped.has(emoji)) {
            grouped.set(emoji, { emoji, count: 0, actors: [] });
          }
          const entry = grouped.get(emoji);
          if (Array.isArray(item.actors)) {
            entry.actors.push(...item.actors);
            entry.count = Math.max(entry.count, entry.actors.length);
          } else if (typeof item.count === "number") {
            entry.count += item.count;
          } else {
            entry.count += 1;
            if (item.sender_id || item.account_id) {
              entry.actors.push(String(item.sender_id || item.account_id));
            }
          }
        }
      }
      for (const entry of grouped.values()) {
        if (entry.count > 0) {
          summary.push({
            emoji: entry.emoji,
            count: entry.count,
            reactedByMe: Boolean(myId && entry.actors.includes(myId)),
          });
        }
      }
      return summary;
    }
    if (typeof rawReactions === "object") {
      for (const [emoji, val] of Object.entries(rawReactions)) {
        if (Array.isArray(val) && val.length > 0) {
          summary.push({
            emoji,
            count: val.length,
            reactedByMe: Boolean(myId && val.includes(myId)),
          });
        } else if (typeof val === "number" && val > 0) {
          summary.push({ emoji, count: val, reactedByMe: false });
        }
      }
    }
    return summary;
  }

  function hasVerifiedEdit(row) {
    return row.scope_kind !== "dm" && row.edit_verified === true && typeof row.body === "string" &&
      Number.isSafeInteger(row.edited_at_ms) && row.edited_at_ms > 0;
  }

  function normalizeMessage(raw, defaultScopeKind, defaultScopeId) {
    if (!raw || typeof raw !== "object") {
      return null;
    }
    const msgId = raw.message_id || raw.id;
    if (!msgId) {
      return null;
    }
    let attachments = [];
    if (Array.isArray(raw.attachments)) {
      attachments = raw.attachments;
    } else if (typeof raw.attachments_json === "string" && raw.attachments_json) {
      try {
        const parsed = JSON.parse(raw.attachments_json);
        if (Array.isArray(parsed)) {
          attachments = parsed;
        }
      } catch (_err) {
        attachments = [];
      }
    }
    let embed = raw.embed || null;
    if (!embed && typeof raw.embed_json === "string" && raw.embed_json) {
      try {
        embed = JSON.parse(raw.embed_json);
      } catch (_err) {
        embed = null;
      }
    }
    const scopeKind = String(raw.scope_kind || defaultScopeKind || "dm").toLowerCase();
    const scopeId = String(raw.scope_id || raw.contact_id || raw.channel_id || defaultScopeId || "");
    const deleted = Boolean(raw.deleted || raw.tombstoned);
    let editedAtMs = null;
    if (raw.edited_at_ms !== undefined && raw.edited_at_ms !== null) {
      editedAtMs = Number(raw.edited_at_ms);
    }
    return {
      message_id: String(msgId),
      scope_kind: scopeKind,
      scope_id: scopeId,
      localExpiry: !deleted && scopeKind === "dm" ? dmExpiry(raw, scopeId) : null,
      thread_root_id: raw.thread_root_id || null,
      reply_to_id: raw.reply_to_id || null,
      sender_id: String(raw.sender_id || raw.author_id || "unknown"),
      sender_alias: String(raw.sender_alias || ""),
      body: choose(deleted, "", String(raw.body || "")),
      attachments: choose(deleted, [], attachments),
      embed: choose(deleted, null, embed),
      receipt_state: normalizeReceiptState(raw.receipt_state),
      retry_pending: typeof raw.retry_pending === "boolean" ? raw.retry_pending : null,
      retry_held: raw.retry_held === true,
      reactions: raw.reactions || {},
      deleted,
      edited_at_ms: choose(deleted, null, editedAtMs),
      post_verified: !deleted && scopeKind === "channel" && editedAtMs === null && raw.post_verified === true,
      edit_verified: !deleted && scopeKind === "channel" && hasVerifiedEdit(raw),
      created_at_ms: Number(raw.created_at_ms || raw.timestamp_ms || Date.now()),
    };
  }

  function scopeKey(kind, id) {
    return kind + ":" + id;
  }

  function currentScope() {
    if (state.navMode === "dm" && state.activeContactId) {
      return { kind: "dm", id: state.activeContactId };
    }
    if (state.navMode === "space" && state.activeChannelId) {
      return { kind: "channel", id: state.activeChannelId };
    }
    return null;
  }

  function composeDraftFor(key) {
    if (!state.composeDrafts.has(key)) {
      state.composeDrafts.set(key, {
        text: "", revision: 0, reply: null, embed: null, dismissedUrl: null, sending: false, dmSendAttempt: null,
      });
    }
    return state.composeDrafts.get(key);
  }

  function activeComposeDraft() {
    const scope = state.unlocked && currentScope();
    const key = scope ? scopeKey(scope.kind, scope.id) : null;
    if (state.composeDraftKey !== key) {
      const input = el("compose-input");
      const previous = state.composeDrafts.get(state.composeDraftKey);
      if (previous) {
        previous.text = input.value;
      }
      state.composeDraftKey = key;
      input.value = key === null ? "" : composeDraftFor(key).text;
    }
    return state.composeDrafts.get(key);
  }

  let coveredScope = null;

  function conversationCovered() {
    return activeModal || document.getElementById("relay-trust-dialog")?.open;
  }

  function viewedScope() {
    if (!state.unlocked || document.hidden ||
        (phoneLayout?.matches && el("workspace-grid").dataset.phonePane !== "conversation")) {
      return null;
    }
    const scope = currentScope();
    if (conversationCovered()) {
      coveredScope = scope;
      return null;
    }
    return scope;
  }

  function resumeCoveredConversation() {
    if (!coveredScope || conversationCovered()) return;
    const previous = coveredScope;
    coveredScope = null;
    const session = state.mediaSession;
    // A dialog action can open another dialog or navigate to a different chat.
    // Let it finish before deciding which messages are actually visible.
    window.setTimeout(() => {
      if (session !== state.mediaSession) return;
      const visible = viewedScope();
      if (visible?.kind !== previous.kind || visible.id !== previous.id) return;
      void markVisibleConversationRead();
    }, 0);
  }

  function showPhonePane(pane) {
    if (pane !== "inspector" && state.dmBlockPrompt) cancelDmBlockPrompt();
    el("workspace-grid").dataset.phonePane = pane;
    syncInspectorButton();
    if (phoneLayout?.matches && pane !== "conversation") stopPushToTalk();
    const chats = el("btn-phone-chats");
    chats.setAttribute("aria-expanded", String(pane === "list"));
    if (!state.unlocked || !phoneLayout?.matches) {
      return;
    }
    if (pane === "conversation") {
      el("conv-title").focus();
      void markVisibleConversationRead();
    } else if (pane === "inspector") {
      el("btn-close-inspector").focus();
    } else {
      chats.focus();
    }
  }

  function closeEmojiPicker() {
    if (!state.openEmojiPickerMsgId) {
      return false;
    }
    const msg = findMessageById(state.openEmojiPickerMsgId);
    state.openEmojiPickerMsgId = null;
    if (msg) refreshReactionCards(msg);
    return true;
  }

  function backWithinWorkspace() {
    const trustDialog = document.getElementById("relay-trust-dialog");
    if (trustDialog?.open) {
      trustDialog.close();
      return true;
    }
    if (!el("modal-backdrop").classList.contains("hidden")) {
      closeModals();
      return true;
    }
    if (closeEmojiPicker()) {
      return true;
    }
    const pane = el("workspace-grid").dataset.phonePane;
    if (!state.unlocked || !phoneLayout?.matches || !["inspector", "conversation"].includes(pane)) {
      return false;
    }
    showPhonePane(pane === "inspector" ? "conversation" : "list");
    return true;
  }

  async function markVisibleConversationRead() {
    const scope = viewedScope();
    if (!scope) {
      return;
    }
    const history = state.dmHistory;
    if (scope.kind === "dm" && (!history || history.loading || history.failed)) {
      return;
    }
    const key = scopeKey(scope.kind, scope.id);
    if (scope.kind === "channel") {
      const unread = state.unreadScopes.has(key);
      if (unread) {
        clearUnreadForScope(key);
        renderSpaceRail();
        renderSidebar();
      }
      if (unread || state.deferredChannel === scope.id ||
          el("message-timeline").dataset.view !== JSON.stringify(["channel", scope.id, null])) {
        state.deferredChannel = null;
        renderThreadDrawer();
        renderTimeline();
      }
    } else {
      if (history.deferredMessages) renderTimeline();
      await acknowledgeUnreadDmMessages(scope.id, state.messagesByScope.get(key) || []);
    }
  }

  // A snapshot may have been read before a live edit or deletion, even when
  // the affected row has never been on screen. Keep changes only while a
  // request is in flight and discard them on lock.
  async function readHistoryPage(...args) {
    const changes = new Map();
    state.pendingHistoryReads.add(changes);
    try {
      const page = await apiRequest(...args);
      for (const row of Array.isArray(page.messages) ? page.messages : []) {
        const change = changes.get(row.message_id || row.id);
        if (change) mergeMessageChange(row, change);
      }
      return page;
    } finally {
      state.pendingHistoryReads.delete(changes);
    }
  }

  // An unconfirmed clock can be far ahead. Prefer the exact signed text,
  // then compare timestamps only between versions with the same evidence.
  function keepExistingEdit(row, change, history = false) {
    const signed = hasVerifiedEdit(row);
    if (signed !== hasVerifiedEdit(change)) return signed;
    const previous = Number(row.edited_at_ms) || 0;
    const incoming = Number(change.edited_at_ms) || 0;
    if (previous !== incoming) return previous > incoming;
    return previous > 0 && (signed || history);
  }

  function mergeMessageChange(row, change) {
    if (row.deleted || row.tombstoned) return;
    if (change.deleted) {
      Object.assign(row, { deleted: true, body: "", attachments: [], embed: null, edited_at_ms: null,
        post_verified: false, edit_verified: false, localExpiry: null });
    } else if (!keepExistingEdit(row, change)) {
      row.body = change.body;
      row.edited_at_ms = change.edited_at_ms;
      row.post_verified = false;
      row.edit_verified = hasVerifiedEdit(change);
    }
  }

  function updateReplyDrafts(id, change) {
    let changed = false;
    for (const draft of state.composeDrafts.values()) {
      if (draft.reply?.message_id !== id) continue;
      if (change.deleted) draft.reply = null;
      else mergeMessageChange(draft.reply, change);
      changed = true;
    }
    return changed;
  }

  // A reconnect can deliver a tombstone only in history. Wait for the whole
  // page before checking for another message that still grants the same file.
  function clearDeletedReferences(removed) {
    if (!removed.size) return;
    if (localMediaInventory && (localMediaInventory.busy ||
        localMediaInventory.messageIds?.some(id => removed.has(id)))) {
      clearLocalMediaInventory();
    }
    const keys = new Set();
    for (const [id, attachments] of removed) {
      for (const changes of state.pendingHistoryReads) changes.set(id, { deleted: true });
      for (const attachment of attachments) keys.add(attachmentKey(attachment));
    }
    for (const [key, entry] of state.decryptedMediaCache) {
      for (const id of entry.pagedSources?.keys() || []) {
        if (removed.has(id)) {
          entry.pagedSources.delete(id);
          keys.add(key);
        }
      }
    }
    clearMessageViews(removed);
    invalidateMessageSearch(removed);
    evictUnreferencedMedia(keys);
  }

  // A missing page is not a tombstone. Drop outdated previews without
  // marking any row deleted in a history request that may still be in flight.
  function clearMessageViews(removed) {
    for (const draft of state.composeDrafts.values()) {
      if (removed.has(draft.reply?.message_id)) draft.reply = null;
    }
    for (const id of removed.keys()) state.consentedMessageEmbeds.delete(id);
    if (removed.has(state.sharedVideoActivity?.messageId)) clearSharedVideoActivity();
    if ([lightboxMessageId, youtubeReview?.watch?.messageId, dmReport?.id, dmDeletion?.review.message_id, offlineDm?.id,
         relayRepairView?.target?.messageId, attachmentShare?.messageId, state.watchSession?.messageId]
        .some(id => removed.has(id))) closeModals();
    if (removed.has(state.messageEdit?.messageId)) state.messageEdit = null;
    if (removed.has(savedImagePreview?.entry.message_id)) clearSavedImagePreview();
    if (removed.has(savedVideoPreview?.messageId)) clearSavedVideoPreview();
    if (savedMediaSearch && (savedMediaSearch.busy ||
        savedMediaSearch.entries.some(entry => removed.has(entry.message_id)))) {
      searchSavedMedia();
    } else if (savedMediaSearch && composerMediaKind === "gif" &&
        Array.from(el("gif-results").children).some(card => removed.has(card.dataset.sourceMessage))) {
      // In-chat GIFs can also appear directly from the timeline.
      renderMediaPickerResults();
    }
    state.stagedAttachments = state.stagedAttachments.filter(entry =>
      !removed.has(entry.source?.messageId) && !removed.has(entry.reusedAttachment?.message_id));
    renderComposeStaging();
  }

  function applyMessageChange(data, deleted) {
    const id = String(data.message_id || "");
    if (!state.unlocked || !id) return;
    const target = findMessageById(id);
    const change = deleted ? { deleted: true } :
      { body: String(data.body ?? ""), edited_at_ms: Number(data.edited_at_ms || Date.now()),
        edit_verified: target?.scope_kind !== "dm" && hasVerifiedEdit(data) };
    if (!deleted && target && (target.deleted || keepExistingEdit(target, change))) return;
    const attachments = target?.attachments || [];
    if (target) mergeMessageChange(target, change);
    if (deleted) {
      if ((data.scope_kind || target?.scope_kind) === "dm" &&
          dmEstimateIncludes(data.scope_id || target?.scope_id)) clearDmStorageEstimate();
      clearDeletedReferences(new Map([[id, attachments]]));
      refreshPendingDms(id);
      if (data.scope_kind === "dm" || target?.scope_kind === "dm") void refreshDmUnreadCounts();
    } else {
      for (const changes of state.pendingHistoryReads) {
        const previous = changes.get(id);
        if (!previous) changes.set(id, { ...change });
        else mergeMessageChange(previous, change);
      }
      if (updateReplyDrafts(id, change)) renderComposeStaging();
      invalidateMessageSearch(new Set([id]));
      if (state.sharedVideoActivity?.messageId === id) hideSharedVideo();
      if (youtubeReview?.watch?.messageId === id || dmReport?.id === id ||
          dmDeletion?.review.message_id === id || offlineDm?.id === id) closeModals();
    }
    if (target) {
      renderTimeline();
      renderThreadDrawer();
    }
  }

  function mergeHistoryPage(messages) {
    const removed = new Map();
    for (const msg of messages) upsertMessageInState(msg, removed);
    clearDeletedReferences(removed);
  }

  function upsertMessageInState(msg, historyRemovals = null) {
    if (!msg || !msg.scope_id ||
        (msg.scope_kind === "dm" && dmRemoved(msg.scope_id)) ||
        (msg.scope_kind === "channel" && !hasSpaceChannel(msg.scope_id))) {
      return false;
    }
    const pendingReceipt = state.pendingReceipts.get(msg.message_id);
    if (pendingReceipt) {
      msg.receipt_state = maxReceiptState(msg.receipt_state, pendingReceipt);
    }
    const key = scopeKey(msg.scope_kind, msg.scope_id);
    const history = state.dmHistory;
    if (!historyRemovals && msg.scope_kind === "dm" && history?.contactId === msg.scope_id && !history.anchor) {
      history.messageIds.add(msg.message_id);
    }
    const list = state.messagesByScope.get(key) || [];
    const idx = list.findIndex((m) => m.message_id === msg.message_id);
    const previousAttachments = list[idx]?.attachments || [];
    let isBrandNew = false;
    if (idx >= 0) {
      const prev = list[idx];
      const mergedDeleted = Boolean(prev.deleted || msg.deleted);
      const version = keepExistingEdit(prev, msg, Boolean(historyRemovals)) ? prev : msg;
      list[idx] = Object.assign({}, prev, msg, {
        receipt_state: maxReceiptState(prev.receipt_state, msg.receipt_state),
        deleted: mergedDeleted,
        localExpiry: mergedDeleted ? null : (msg.localExpiry ?? prev.localExpiry),
        edited_at_ms: mergedDeleted ? null : version.edited_at_ms,
        // Only a complete incoming original can attest to all of its displayed fields.
        post_verified: !mergedDeleted && version === msg && msg.post_verified === true,
        edit_verified: !mergedDeleted && hasVerifiedEdit(version),
        body: mergedDeleted ? "" : version.body,
        attachments: choose(mergedDeleted, [], msg.attachments),
        embed: choose(mergedDeleted, null, msg.embed),
      });
    } else {
      isBrandNew = true;
      list.push(msg);
      list.sort((a, b) => a.created_at_ms - b.created_at_ms ||
        (a.message_id < b.message_id ? -1 : Number(a.message_id > b.message_id)));
    }
    state.messagesByScope.set(key, list);
    const current = idx >= 0 ? list[idx] : msg;
    if (msg.scope_kind === "dm" && dmEstimateIncludes(msg.scope_id) &&
        ((!historyRemovals && msg.attachments?.length) || (msg.deleted && previousAttachments.length))) {
      clearDmStorageEstimate();
    }
    if (msg.deleted) {
      if (historyRemovals) historyRemovals.set(msg.message_id, previousAttachments);
      else clearDeletedReferences(new Map([[msg.message_id, previousAttachments]]));
    } else if (current.edited_at_ms && updateReplyDrafts(current.message_id, current)) {
      renderComposeStaging();
    }
    if (msg.scope_kind === "dm" && savedImagePreview?.entry.message_id === msg.message_id) {
      const source = idx >= 0 ? list[idx] : msg;
      const { attachment_index, blob_cid } = savedImagePreview.entry;
      if (source.deleted ||
          canonicalMediaCid(source.attachments[attachment_index]?.blob_cid) !== canonicalMediaCid(blob_cid)) {
        clearSavedImagePreview();
      }
    }
    return isBrandNew;
  }

  function findMessageById(messageId) {
    for (const list of state.messagesByScope.values()) {
      const found = list.find((m) => m.message_id === messageId);
      if (found) {
        return found;
      }
    }
    return null;
  }

  function resolveAuthorLabel(senderId, fallbackAlias) {
    if (state.account && senderId === state.account.account_id) {
      return (state.account.alias || "You") + " (you)";
    }
    const contact = state.contacts.find((c) => c.contact_id === senderId);
    if (contact) {
      return contact.alias;
    }
    if (fallbackAlias && typeof fallbackAlias === "string") {
      return fallbackAlias;
    }
    return shortId(senderId);
  }

  function computeActiveDomainLabel() {
    return state.homeDomain || stripDefaultRelayPort(state.relayAddr);
  }

  function homeRelayEndpoint() {
    // Home labels omit legacy port 8080. A newly typed host uses 19410.
    const label = computeActiveDomainLabel();
    return !label || /:\d+$/.test(label) ? label : label + ":8080";
  }

  function computeLocalHandleAddress() {
    if (!state.unlocked || !state.account) {
      return "";
    }
    return typeof state.account.address === "string" ? state.account.address.trim() : "";
  }

  // Persist only display choices, never account state, notification permission
  // or automatic transfer consent. Wait for each write before the next one
  // so fast changes do not arrive out of order at the owner-only gateway.
  let savedPhoneDisplay = window.wbgTheme?.phone;
  let phoneWrite = Promise.resolve();
  const phoneStatusWrites = new WeakMap();
  function savePhoneDisplay(statusId) {
    const next = {
      theme: window.wbgTheme.current.id,
      accent: window.wbgTheme.accent.id,
      layout: el("browser-layout").value,
      quiet_hours: { ...state.quietHours },
    };
    const status = statusId ? el(statusId) : null;
    const pending = "Saving on this phone…";
    if (status) status.textContent = pending;
    const session = state.mediaSession;
    const write = phoneWrite.then(async () => {
      const response = await apiRequest("POST", "/api/v1/android/display-settings",
        { previous: savedPhoneDisplay, next });
      if (response?.ok !== true) throw new Error("Display settings unconfirmed");
      savedPhoneDisplay = next;
    });
    phoneWrite = write.then(() => true, () => false);
    const latest = phoneWrite;
    if (status) phoneStatusWrites.set(status, latest);
    latest.then(saved => {
      if (session !== state.mediaSession) return;
      const message = saved ? "Saved on this phone."
        : "Applied for this session only. Reopen the app to check the saved settings.";
      if (status && phoneStatusWrites.get(status) === latest && status.textContent === pending) {
        status.textContent = message;
      }
      if (latest === phoneWrite && (!status || !saved)) showToast(message, saved ? "info" : "error");
    });
  }

  function setupAppearance() {
    if (!window.wbgTheme?.accents) {
      // A failed preference script must not prevent unlocking the vault.
      el("btn-cycle-theme").hidden = true;
      el("browser-theme").disabled = el("browser-accent").disabled = true;
      el("browser-appearance-status").textContent = "Reload to use appearance and transfer settings.";
      el("settings-transfer").hidden = true;
      return;
    }
    if (savedPhoneDisplay) {
      el("browser-layout-help").textContent = "Simple starts with technical details collapsed. Appearance, layout and quiet hours are saved on this phone.";
      el("quiet-hours-help").textContent = "Uses your phone’s local time. Calls, unread counts and Android mailbox notifications are separate.";
    }
    const { themes, accents, select, selectAccent } = window.wbgTheme;
    for (const [field, choices, choose] of [
      [el("browser-theme"), themes, select],
      [el("browser-accent"), accents, selectAccent],
    ]) {
      for (const choice of choices) {
        const option = document.createElement("option");
        option.value = choice.id;
        option.textContent = choice.label;
        field.appendChild(option);
      }
      field.addEventListener("change", () => {
        const saved = choose(field.value);
        renderAppearance();
        if (savedPhoneDisplay) return savePhoneDisplay("browser-appearance-status");
        el("browser-appearance-status").textContent = saved
          ? "Saved for this browser at this address."
          : "Applied in this tab only. This browser could not save the setting.";
      });
    }
    renderAppearance();
  }

  function renderAppearance() {
    const btn = el("btn-cycle-theme");
    const { current: theme, accent } = window.wbgTheme;
    el("browser-theme").value = theme.id;
    el("browser-accent").value = accent.id;
    el("browser-appearance-status").textContent = "";
    btn.textContent = "Theme: " + theme.short;
    btn.title = theme.label + " (click to switch)";
  }

  function cycleTheme() {
    const saved = window.wbgTheme.cycle();
    renderAppearance();
    if (savedPhoneDisplay) return savePhoneDisplay(null);
    showToast("Switched theme to " + window.wbgTheme.current.label + (saved ? "." : " in this tab only."), "info");
  }

  function applyBrowserLayout(value) {
    const advanced = value !== "simple";
    el("browser-layout").value = advanced ? "advanced" : "simple";
    el("local-identity-details").open = advanced;
    el("mesh-connection-details").open = advanced;
    // Only set the desktop starting position. Keep the current phone pane
    // and never open a tablet overlay underneath the settings dialog.
    setInspectorOpen(advanced, false);
  }

  function saveBrowserLayout(commit = true) {
    applyBrowserLayout(el("browser-layout").value);
    if (savedPhoneDisplay) {
      if (commit) savePhoneDisplay("browser-layout-status");
      else el("browser-layout-status").textContent = "";
      return true;
    }
    const layout = el("browser-layout").value;
    writeUiPref(PREF_KEY_LAYOUT, layout);
    const saved = readUiPref(PREF_KEY_LAYOUT, "") === layout;
    el("browser-layout-status").textContent = saved
      ? "Layout saved for this browser." : "Browser storage is unavailable. Layout changed for this tab only.";
    return saved;
  }

  function validQuietTimes(start, end) {
    const time = /^(?:[01]\d|2[0-3]):[0-5]\d$/;
    return typeof start === "string" && typeof end === "string" &&
      time.test(start) && time.test(end) && start !== end;
  }

  function inQuietHours(now = new Date()) {
    const { enabled, start, end } = state.quietHours;
    if (!enabled) return false;
    const time = String(now.getHours()).padStart(2, "0") + ":" + String(now.getMinutes()).padStart(2, "0");
    return start < end ? time >= start && time < end : time >= start || time < end;
  }

  function refreshQuietHours() {
    window.clearTimeout(state.quietTimer);
    state.quietTimer = null;
    renderNotifyToggleButton();
  }

  function syncQuietHours() {
    const { enabled, start, end } = state.quietHours;
    el("quiet-hours-enabled").checked = enabled;
    el("quiet-hours-start").value = start;
    el("quiet-hours-end").value = end;
    el("quiet-hours-start").disabled = el("quiet-hours-end").disabled = !enabled;
    refreshQuietHours();
  }

  function savedQuietHours() {
    if (savedPhoneDisplay) return { ...savedPhoneDisplay.quiet_hours };
    let pref;
    try { pref = JSON.parse(readUiPref(PREF_KEY_QUIET_HOURS, "null")); } catch (_) {}
    return typeof pref?.enabled === "boolean" && validQuietTimes(pref.start, pref.end)
      ? { enabled: pref.enabled, start: pref.start, end: pref.end }
      : { enabled: false, start: "22:00", end: "07:00" };
  }

  function loadQuietHours() {
    state.quietHours = savedQuietHours();
    el("quiet-hours-status").textContent = "";
    syncQuietHours();
  }

  function saveQuietHours(event) {
    event.preventDefault();
    const enabled = el("quiet-hours-enabled").checked;
    const start = el("quiet-hours-start").value;
    const end = el("quiet-hours-end").value;
    const status = el("quiet-hours-status");
    if (enabled && !validQuietTimes(start, end)) {
      status.textContent = "Choose different start and end times.";
      return;
    }
    const saved = applyQuietHours({ enabled, start, end });
    if (savedPhoneDisplay) return savePhoneDisplay("quiet-hours-status");
    const message = enabled ? "Quiet hours saved." : "Quiet hours off.";
    status.textContent = saved ? message : "Applied in this tab only. This browser could not save the setting.";
  }

  function applyQuietHours({ enabled, start, end }) {
    state.quietHours = enabled ? { enabled, start, end } : { ...state.quietHours, enabled };
    const value = JSON.stringify(state.quietHours);
    if (!savedPhoneDisplay) writeUiPref(PREF_KEY_QUIET_HOURS, value);
    syncQuietHours();
    return !!savedPhoneDisplay || readUiPref(PREF_KEY_QUIET_HOURS, "") === value;
  }

  // This is a readable preference code. Never serialize the app state, a
  // storage enumeration, or an object supplied by the other browser.
  let settingsPreview = null;

  function resetSettingsPreview(message = "") {
    settingsPreview = null;
    el("transfer-changes").classList.add("hidden");
    for (const key of ["theme", "accent", "layout", "quiet"]) {
      el("apply-" + key).checked = false;
      el("transfer-" + key + "-label").textContent = "";
    }
    el("transfer-status").textContent = message;
  }

  function clearSettingsTransfer(message = "") {
    resetSettingsPreview(message);
    el("transfer-code").value = "";
    el("transfer-theme").checked = true;
    el("transfer-accent").checked = false;
    el("transfer-layout").checked = false;
    el("transfer-quiet").checked = false;
  }

  async function copySettings() {
    if (!state.unlocked) return;
    const prefs = { format: "wobbegong.settings", version: 1 };
    if (el("transfer-theme").checked) prefs.theme = window.wbgTheme.current.id;
    if (el("transfer-accent").checked) prefs.accent = window.wbgTheme.accent.id;
    if (el("transfer-layout").checked) prefs.layout = el("browser-layout").value;
    if (el("transfer-quiet").checked) {
      const { enabled, start, end } = state.quietHours;
      prefs.quiet_hours = enabled ? { enabled, start, end } : { enabled };
    }
    const field = el("transfer-code");
    if (!prefs.theme && !prefs.accent && !prefs.layout && !prefs.quiet_hours) {
      field.value = "";
      return resetSettingsPreview("Choose a setting to copy.");
    }
    resetSettingsPreview();
    const code = JSON.stringify(prefs);
    field.value = code;
    const session = state.mediaSession;
    await copyToClipboard(code, "settings", () => {
      if (!state.unlocked || session !== state.mediaSession || field.value !== code) return;
      field.focus();
      field.select();
      el("transfer-status").textContent = "Copy the selected code manually.";
    });
  }

  function parseSettings(raw) {
    if (!raw || raw.length > 512) return null;
    let prefs;
    try { prefs = JSON.parse(raw); } catch (_) { return null; }
    // A round trip also rejects ambiguous duplicate keys in the compact code.
    if (prefs?.format !== "wobbegong.settings" || prefs.version !== 1 || JSON.stringify(prefs) !== raw ||
        Object.keys(prefs).some(key => !["format", "version", "theme", "accent", "layout", "quiet_hours"].includes(key))) return null;
    if (Object.hasOwn(prefs, "theme") && !window.wbgTheme.labelFor(prefs.theme)) return null;
    if (Object.hasOwn(prefs, "accent") && !window.wbgTheme.accentLabelFor(prefs.accent)) return null;
    if (Object.hasOwn(prefs, "layout") && !["simple", "advanced"].includes(prefs.layout)) return null;
    if (Object.hasOwn(prefs, "quiet_hours")) {
      const q = prefs.quiet_hours;
      if (typeof q?.enabled !== "boolean" || Object.keys(q).length !== (q.enabled ? 3 : 1) ||
          (q.enabled && !validQuietTimes(q.start, q.end))) return null;
    }
    return prefs.theme || prefs.accent || prefs.layout || prefs.quiet_hours ? prefs : null;
  }

  // Appearance and layout can stay different in another tab. Review both
  // this tab and the saved destination, even before a storage event arrives.
  function transferDestination(key) {
    if (savedPhoneDisplay) {
      if (key === "theme") return [window.wbgTheme.current.id];
      if (key === "accent") return [window.wbgTheme.accent.id];
      if (key === "layout") return [el("browser-layout").value];
      return [state.quietHours];
    }
    if (key === "theme") return [window.wbgTheme.current.id, readUiPref("wbg_ui_pref_theme", "system")];
    if (key === "accent") return [window.wbgTheme.accent.id, readUiPref("wbg_ui_pref_accent", "default")];
    if (key === "layout") return [el("browser-layout").value, readUiPref(PREF_KEY_LAYOUT, "advanced")];
    return [state.quietHours, savedQuietHours()];
  }

  function previewSettings() {
    if (!state.unlocked) return;
    const code = el("transfer-code").value.trim();
    const prefs = parseSettings(code);
    if (!prefs) return resetSettingsPreview("Use an unedited Wobbegong settings code. Nothing changed.");
    const destinations = {};
    const change = (key, name, incoming, label) => {
      el("transfer-" + key + "-row").classList.toggle("hidden", !incoming);
      el("apply-" + key).checked = Boolean(incoming);
      const description = el("transfer-" + key + "-label");
      description.textContent = "";
      if (!incoming) return;
      const destination = transferDestination(key);
      destinations[key] = JSON.stringify(destination);
      const [active, saved] = destination.map(label);
      const from = saved && saved !== active ? active + " in this tab, " + saved + " saved" : active;
      description.textContent = name + " · " + from + " → " + label(incoming);
    };
    change("theme", "Theme", prefs.theme, window.wbgTheme.labelFor);
    change("accent", "Accent color", prefs.accent, window.wbgTheme.accentLabelFor);
    change("layout", "Browser layout", prefs.layout, value => value === "simple" ? "Simple" : "Advanced");
    change("quiet", "Quiet hours", prefs.quiet_hours, q => q.enabled ? q.start + "–" + q.end + " local time" : "Off");
    settingsPreview = { code, prefs, destinations };
    el("transfer-status").textContent = savedPhoneDisplay
      ? "Choose which changes to apply on this phone." : "Choose which changes to apply in this browser.";
    el("transfer-changes").classList.remove("hidden");
  }

  function applySettings() {
    if (!state.unlocked || !settingsPreview || settingsPreview.code !== el("transfer-code").value.trim()) {
      return resetSettingsPreview("Preview the settings before applying changes.");
    }
    const { theme, accent, layout, quiet_hours: hours } = settingsPreview.prefs;
    const useTheme = theme && el("apply-theme").checked;
    const useAccent = accent && el("apply-accent").checked;
    const useLayout = layout && el("apply-layout").checked;
    const useHours = hours && el("apply-quiet").checked;
    if (!useTheme && !useAccent && !useLayout && !useHours) {
      el("transfer-status").textContent = "Select a change to apply.";
      return;
    }
    const changed = key => settingsPreview.destinations[key] !== JSON.stringify(transferDestination(key));
    if ((useTheme && changed("theme")) || (useAccent && changed("accent")) ||
        (useLayout && changed("layout")) || (useHours && changed("quiet"))) {
      resetSettingsPreview("A selected setting changed. Nothing was applied. Preview changes again to review it.");
      el("transfer-preview").focus();
      return;
    }
    const unsaved = [];
    if (useTheme && !window.wbgTheme.select(theme)) unsaved.push("theme");
    if (useAccent && !window.wbgTheme.selectAccent(accent)) unsaved.push("accent color");
    if (useTheme || useAccent) renderAppearance();
    if (useLayout) {
      el("browser-layout").value = layout;
      if (!saveBrowserLayout(false)) unsaved.push("layout");
    }
    if (useHours) {
      if (!applyQuietHours(hours)) unsaved.push("quiet hours");
      el("quiet-hours-status").textContent = "";
    }
    if (savedPhoneDisplay) {
      clearSettingsTransfer();
      return savePhoneDisplay("transfer-status");
    }
    clearSettingsTransfer(unsaved.length
      ? "Applied changes. These settings will last only in this tab — " + unsaved.join(", ") + "."
      : "Selected settings saved in this browser.");
  }

  function renderNotifyToggleButton() {
    const btn = el("btn-toggle-notify");
    if (!btn) {
      return;
    }
    btn.disabled = Boolean(state.call.screenCapture);
    const now = new Date();
    const quiet = inQuietHours(now);
    if (quiet || !state.notificationsEnabled) closeMessageNotifications();
    if (!state.unlocked || !state.notificationsEnabled || !state.quietHours.enabled) {
      window.clearTimeout(state.quietTimer);
      state.quietTimer = null;
    } else if (state.quietTimer === null) {
      // Every message rechecks wall time even if the browser suspended this timer.
      const next = [state.quietHours.start, state.quietHours.end].map(time => {
        const [hour, minute] = time.split(":").map(Number);
        const date = new Date(now);
        date.setHours(hour, minute, 0, 0);
        if (date <= now) date.setDate(date.getDate() + 1);
        return date - now;
      });
      state.quietTimer = window.setTimeout(refreshQuietHours, Math.min(...next, 3600000));
    }
    btn.textContent = btn.disabled && state.notificationsEnabled ? "Alerts: Paused" :
      quiet && state.notificationsEnabled ? "Alerts: Quiet" :
      choose(state.notificationsEnabled, "Alerts: On", "Alerts: Off");
    btn.setAttribute("aria-pressed", String(state.notificationsEnabled));
    btn.className =
      "ribbon-btn" + choose(state.notificationsEnabled && !quiet && !btn.disabled, " btn-emerald", "");
  }

  function playNotificationChime() {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) {
      return;
    }
    try {
      const ctx = new AudioCtx();
      const now = ctx.currentTime || 0;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(523.25, now);
      osc.frequency.setValueAtTime(659.25, now + 0.065);
      gain.gain.setValueAtTime(0.045, now);
      gain.gain.exponentialRampToValueAtTime(0.0008, now + 0.16);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now);
      osc.stop(now + 0.17);
      window.setTimeout(() => {
        try {
          ctx.close();
        } catch (_err) {
          // Ignore close error
        }
      }, 260);
    } catch (_err) {
      // Ignore audio policy block
    }
  }

  function toggleNotificationsPreference() {
    if (state.call.screenCapture) return;
    state.notificationsEnabled = !state.notificationsEnabled;
    writeUiPref(PREF_KEY_NOTIFY, choose(state.notificationsEnabled, "1", "0"));
    renderNotifyToggleButton();
    if (state.notificationsEnabled) {
      if (!inQuietHours()) playNotificationChime();
      if (
        typeof window.Notification === "function" &&
        window.Notification.permission === "default" &&
        typeof window.Notification.requestPermission === "function"
      ) {
        try {
          window.Notification.requestPermission();
        } catch (_err) {
          // Ignore permission error
        }
      }
      showToast(inQuietHours() ? "Alerts will resume after quiet hours." : "Enabled sound and private desktop alerts.", "info");
    } else {
      closeMessageNotifications();
      showToast("Muted background notification alerts.", "info");
    }
  }

  function sumUnreadCounts(counts) {
    let total = 0;
    for (const count of counts.values()) {
      total += count;
    }
    return total;
  }

  function updateDocumentTitleBadge() {
    const count = sumUnreadCounts(state.unreadCounts) + sumUnreadCounts(state.dmUnreadCounts);
    const label = count > 0 ? "Unread (" + count + ")" : "Unread";
    el("btn-unread-dms").textContent = label;
    el("btn-unread-space").textContent = label;
    el("btn-phone-chats").textContent = count > 0 ? "Chats (" + count + ")" : "Chats";
    if (count > 0) {
      document.title = "(" + count + ") Wobbegong Secure";
    } else {
      document.title = BASE_DOC_TITLE;
    }
  }

  function clearUnreadForScope(key) {
    state.unreadScopes.delete(key);
    state.unreadCounts.delete(key);
    updateDocumentTitleBadge();
  }

  function incrementUnreadForScope(key) {
    state.unreadScopes.add(key);
    const next = (state.unreadCounts.get(key) || 0) + 1;
    state.unreadCounts.set(key, next);
    updateDocumentTitleBadge();
  }

  // Never open a history or fetch previews just to populate this view.
  // The roster is authoritative for visibility, even if a count lingers.
  function unreadConversations() {
    const rows = [];
    for (const { contact_id: contactId } of state.contacts) {
      const count = state.dmUnreadCounts.get(contactId);
      if (count > 0 && !dmRemoved(contactId)) {
        rows.push({ kind: "contact", contactId, count, title: recipientName(contactId), context: "Direct message" });
      }
    }
    for (const space of state.spaces) {
      for (const channel of space.channels) {
        const count = state.unreadCounts.get(scopeKey("channel", channel.channel_id));
        if (count > 0) {
          rows.push({ kind: "channel", spaceId: space.space_id, channelId: channel.channel_id,
            count, title: "#" + channel.name, context: space.name });
        }
      }
    }
    return rows;
  }

  let unreadInbox = null;

  function clearUnreadInbox() {
    if (!unreadInbox) return;
    unreadInbox = null;
    el("unread-conversations").replaceChildren();
    el("unread-summary").textContent = "";
  }

  function renderUnreadInbox() {
    if (activeModal !== el("modal-unread") || !state.unlocked) return;
    const rows = unreadConversations();
    const list = el("unread-conversations");
    const previous = unreadInbox;
    const sameChat = (a, b) => a.kind === b.kind && a.contactId === b.contactId &&
      a.channelId === b.channelId && a.spaceId === b.spaceId;
    if (previous && previous.length === rows.length && previous.every((row, i) =>
      sameChat(row, rows[i]) && row.title === rows[i].title &&
      row.context === rows[i].context && row.count === rows[i].count)) return;
    const focused = previous?.[Array.from(list.children).indexOf(document.activeElement)];
    unreadInbox = rows;
    const session = state.mediaSession;
    const buttons = rows.map(row => {
      const button = makeEl("button", "nav-item");
      button.type = "button";
      const main = makeEl("span", "nav-item-main");
      main.appendChild(makeEl("span", "nav-item-title", row.title));
      main.appendChild(makeEl("span", "nav-item-sub", row.context));
      button.appendChild(main);
      const badge = makeEl("span", "unread-badge", String(row.count));
      badge.setAttribute("aria-label", row.count + " unread");
      button.appendChild(badge);
      button.addEventListener("click", () => {
        if (rows !== unreadInbox || session !== state.mediaSession || !state.unlocked ||
            activeModal !== el("modal-unread")) return;
        if (!unreadConversations().some(current => sameChat(current, row))) return renderUnreadInbox();
        return jumpToSearchResult(row);
      });
      return button;
    });
    list.replaceChildren(...buttons);
    el("unread-summary").textContent = rows.length === 0 ? "No unread conversations here." :
      rows.length === 1 ? "1 unread conversation" : rows.length + " unread conversations";
    if (focused) {
      const next = buttons[rows.findIndex(row => sameChat(row, focused))];
      (next || el("btn-close-unread")).focus();
    }
  }

  function applyDmUnreadCounts(counts) {
    const next = new Map(Object.entries(counts).filter(([id]) => !dmRemoved(id)));
    for (const contactId of state.dmNotifications.keys()) {
      if (!next.get(contactId)) {
        closeDmNotification(contactId);
      }
    }
    if (next.size === state.dmUnreadCounts.size &&
        Array.from(next).every(([id, count]) => state.dmUnreadCounts.get(id) === count)) {
      return;
    }
    state.dmUnreadCounts = next;
    updateDocumentTitleBadge();
    renderSpaceRail();
    renderSidebar();
    renderDmHistoryControls(currentScope()?.kind === "dm" ? state.dmHistory : null);
  }

  async function refreshDmUnreadCounts() {
    if (!state.unlocked) {
      return;
    }
    if (state.dmUnreadRefresh) {
      state.dmUnreadRefresh.dirty = true;
      return;
    }
    const refresh = { dirty: true };
    state.dmUnreadRefresh = refresh;
    try {
      while (refresh.dirty && state.dmUnreadRefresh === refresh) {
        refresh.dirty = false;
        const res = await apiRequest("GET", "/api/v1/dms/unread").catch(() => null);
        // A newer DM can arrive before this snapshot. Its old zero count
        // would dismiss the new notification before the next refresh.
        if (!refresh.dirty && state.dmUnreadRefresh === refresh && res?.unread_counts) {
          applyDmUnreadCounts(res.unread_counts);
        }
      }
    } finally {
      if (state.dmUnreadRefresh === refresh) {
        state.dmUnreadRefresh = null;
      }
    }
  }

  function closeDmNotification(contactId) {
    const note = state.dmNotifications.get(contactId);
    if (note) {
      state.dmNotifications.delete(contactId);
      note.onclick = null;
      note.close?.();
    }
  }

  function closeMessageNotifications() {
    state.channelNotification?.close?.();
    state.channelNotification = null;
    for (const id of state.dmNotifications.keys()) {
      closeDmNotification(id);
    }
  }

  function linkDmNotification(note, contactId) {
    // Routing stays in memory. Never pass an identity, message or token to the OS.
    const session = state.mediaSession;
    closeDmNotification(contactId);
    state.dmNotifications.set(contactId, note);
    note.onclose = () => {
      if (state.dmNotifications.get(contactId) === note) {
        state.dmNotifications.delete(contactId);
      }
    };
    note.onclick = async () => {
      if (!state.unlocked || session !== state.mediaSession ||
          state.dmNotifications.get(contactId) !== note) return;
      closeDmNotification(contactId);
      window.focus?.();
      if (!state.contacts.some(contact => contact.contact_id === contactId)) return;
      closeModals();
      await selectDmContact(contactId);
    };
  }

  function maybeNotifyIncomingMessage(msg, isCurrentActiveScope) {
    const myId = state.account && state.account.account_id;
    if (!msg || msg.deleted || (myId && msg.sender_id === myId)) {
      return;
    }
    if (!state.notificationsEnabled || state.call.screenCapture || inQuietHours()) {
      return;
    }
    if (msg.scope_kind === "dm" && (!state.dmAlerts || state.dmAlerts.mutedContacts.has(msg.scope_id) ||
        dmBlocked(msg.scope_id))) {
      return;
    }
    const isHidden = Boolean(document.hidden);
    if (!isCurrentActiveScope || isHidden) {
      playNotificationChime();
      if (
        typeof window.Notification === "function" &&
        window.Notification.permission === "granted"
      ) {
        try {
          const note = new window.Notification("Wobbegong Secure", {
            body: "New message",
          });
          if (msg.scope_kind === "dm") {
            linkDmNotification(note, msg.scope_id);
          } else {
            state.channelNotification?.close?.();
            state.channelNotification = note;
          }
        } catch (_err) {
          // Ignore Notification constructor errors
        }
      }
    }
  }

  function clearAllTypingTimers() {
    for (const scopeMap of state.typingByScope.values()) {
      for (const entry of scopeMap.values()) {
        if (entry.timer) {
          window.clearTimeout(entry.timer);
        }
      }
    }
    state.typingByScope.clear();
  }

  function clearSenderTyping(scopeKind, scopeId, senderId) {
    const key = scopeKey(scopeKind, scopeId);
    const scopeMap = state.typingByScope.get(key);
    if (!scopeMap || !senderId) {
      return;
    }
    const entry = scopeMap.get(senderId);
    if (entry && entry.timer) {
      window.clearTimeout(entry.timer);
    }
    scopeMap.delete(senderId);
    if (scopeMap.size === 0) {
      state.typingByScope.delete(key);
    }
    renderTypingIndicatorBar();
  }

  function recordIncomingTyping(data) {
    if (!data || typeof data !== "object") {
      return;
    }
    const senderId = String(data.sender_id || "");
    if (!senderId) {
      return;
    }
    if (state.account && senderId === state.account.account_id) {
      return;
    }
    const scopeKind = String(data.scope_kind || "dm").toLowerCase();
    let scopeId = String(data.scope_id || "");
    if (scopeKind === "dm") {
      if (dmBlocked(senderId)) return;
      if (!scopeId || (state.account && scopeId === state.account.account_id)) {
        scopeId = senderId;
      }
    } else if (!scopeId && data.channel_id) {
      scopeId = String(data.channel_id);
    }
    if (!scopeId) {
      return;
    }
    const key = scopeKey(scopeKind, scopeId);
    let scopeMap = state.typingByScope.get(key);
    if (!scopeMap) {
      scopeMap = new Map();
      state.typingByScope.set(key, scopeMap);
    }
    const existing = scopeMap.get(senderId);
    if (existing && existing.timer) {
      window.clearTimeout(existing.timer);
    }
    const alias = resolveAuthorLabel(senderId, data.sender_alias);
    const expiresAt = Date.now() + TYPING_EXPIRY_MS;
    const timer = window.setTimeout(() => {
      const m = state.typingByScope.get(key);
      if (m) {
        m.delete(senderId);
        if (m.size === 0) {
          state.typingByScope.delete(key);
        }
      }
      renderTypingIndicatorBar();
    }, TYPING_EXPIRY_MS + 50);
    scopeMap.set(senderId, { alias, expiresAt, timer });
    renderTypingIndicatorBar();
  }

  function renderTypingIndicatorBar() {
    const bar = el("typing-indicator-bar");
    if (!bar) {
      return;
    }
    const scope = currentScope();
    if (!scope) {
      bar.classList.add("hidden");
      bar.textContent = "";
      return;
    }
    const key = scopeKey(scope.kind, scope.id);
    const scopeMap = state.typingByScope.get(key);
    if (!scopeMap || scopeMap.size === 0) {
      bar.classList.add("hidden");
      bar.textContent = "";
      return;
    }
    const now = Date.now();
    const names = [];
    for (const [sid, entry] of scopeMap.entries()) {
      if (entry.expiresAt <= now) {
        scopeMap.delete(sid);
      } else {
        names.push(entry.alias);
      }
    }
    if (names.length === 0) {
      bar.classList.add("hidden");
      bar.textContent = "";
      return;
    }
    if (names.length === 1) {
      bar.textContent = names[0] + " is typing...";
    } else if (names.length === 2) {
      bar.textContent = names[0] + " and " + names[1] + " are typing...";
    } else {
      bar.textContent = names.length + " participants are typing...";
    }
    bar.classList.remove("hidden");
  }

  function maybeEmitTypingNotification() {
    if (!state.unlocked || state.typingEndpointUnsupported) {
      return;
    }
    const scope = currentScope();
    if (!scope || (scope.kind === "dm" && dmBlocked(scope.id))) {
      return;
    }
    const text = el("compose-input").value.trim();
    if (!text) {
      return;
    }
    const now = Date.now();
    if (now - state.lastTypingSentAt < TYPING_THROTTLE_MS) {
      return;
    }
    state.lastTypingSentAt = now;
    apiRequest("POST", "/api/v1/typing", {
      scope_kind: scope.kind,
      scope_id: scope.id,
    }).catch((err) => {
      if (err && err.status === 404) {
        state.typingEndpointUnsupported = true;
      }
    });
  }

  /* Modal Helpers */
  const MODAL_IDS = [
    "modal-vault",
    "modal-recovery",
    "modal-mesh",
    "modal-invites",
    "modal-verify",
    "modal-dm-report",
    "modal-delete-for-me",
    "modal-offline-dm",
    "modal-spaces",
    "modal-space-rules",
    "modal-capability",
    "modal-search",
    "modal-unread",
    "modal-pending-dms",
    "modal-gifs",
    "modal-voice-note",
    "modal-discord-archive",
    "modal-attachment-share",
    "modal-relay-repairs",
    "modal-youtube",
    "modal-watch",
    "modal-lightbox",
  ];

  let activeModal = null;
  let modalOpener = null;

  function setModalBackground(inert) {
    // Keep live announcements available, but prevent clicks, shortcuts that
    // move focus, and screen readers from entering the covered workspace.
    for (const id of ["security-ribbon", "workspace-grid", "media-quota-notice"]) {
      el(id).inert = inert;
    }
  }

  function cycleDialogFocus(event) {
    if (!activeModal || event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey) return;
    // Recompute only on Tab. Panels can expand and enable new actions while open.
    const stops = Array.from(activeModal.querySelectorAll(
      "button, input, select, textarea, a[href], summary, video[controls], audio[controls], iframe, [tabindex]"
    )).filter(node => node.tabIndex >= 0 && !node.matches(":disabled") &&
      !node.closest("[inert]") && node.getClientRects().length && getComputedStyle(node).visibility === "visible");
    const index = stops.indexOf(document.activeElement);
    if (index < 0 || index === (event.shiftKey ? 0 : stops.length - 1)) {
      event.preventDefault();
      ((event.shiftKey ? stops.at(-1) : stops[0]) || activeModal).focus();
    }
  }

  // Checkmarks are manual. Preparing a draft does not count as warning someone.
  const warnedContacts = new Set();

  function clearRecoveryWarning() {
    warnedContacts.clear();
    el("recovery-warning-contacts").replaceChildren();
    el("recovery-warning-progress").textContent = "";
    el("recovery-warning-status").textContent = "";
    el("recovery-warning-list").classList.add("hidden");
  }

  function warningContacts() {
    return state.unlocked && state.dmBlocks && !state.call.screenCapture
      ? state.contacts.filter(c => c.verified && !dmBlocked(c.contact_id)) : [];
  }

  function draftRecoveryWarning(button, contactId) {
    if (activeModal !== el("modal-recovery") || !el("recovery-warning").open ||
        !button.isConnected || !warningContacts().some(c => c.contact_id === contactId)) return;
    const status = el("recovery-warning-status");
    if (!state.streamConnected) {
      status.textContent = "Wait for this browser to reconnect to the vault, or copy the warning instead.";
      return;
    }
    const input = el("compose-input");
    const selected = activeComposeDraft();
    const draft = composeDraftFor(scopeKey("dm", contactId));
    const active = selected === draft;
    if ((active ? input.value : draft.text) || draft.reply || draft.embed || draft.sending ||
        draft.dmSendAttempt || stagedAttachmentsForScope({ kind: "dm", id: contactId }).length) {
      status.textContent = "This DM already has a draft or an unfinished send. Review it first, or copy the warning instead.";
      return;
    }
    // Bind the text to the chosen DM before navigation starts a history read.
    // Do not dispatch an input event, which would announce typing to the peer.
    draft.text = el("recovery-warning-text").textContent.trim();
    draft.revision += 1;
    if (active) input.value = draft.text;
    closeModals();
    if (active) {
      showPhonePane("conversation");
      renderComposeStaging();
    } else {
      void selectDmContact(contactId);
    }
    input.focus();
    showToast("Draft only. Review the recipient and wording, then choose Send.", "info");
  }

  function refreshWarningContacts() {
    if (activeModal !== el("modal-recovery") || !el("recovery-warning").open) return;
    const contacts = warningContacts();
    const eligible = new Set(contacts.map(c => c.contact_id));
    for (const id of warnedContacts) if (!eligible.has(id)) warnedContacts.delete(id);
    const list = el("recovery-warning-contacts");
    list.replaceChildren();
    el("recovery-warning-list").classList.toggle("hidden", !contacts.length);
    const progress = () => {
      el("recovery-warning-progress").textContent = contacts.length
        ? warnedContacts.size + " of " + contacts.length + " marked as warned." : "";
    };
    for (const contact of contacts) {
      const id = contact.contact_id;
      const label = makeEl("label", "checkbox-row");
      const box = makeEl("input", "");
      box.type = "checkbox";
      box.checked = warnedContacts.has(id);
      box.addEventListener("change", () => {
        if (!box.isConnected || !state.unlocked || !el("recovery-warning").open) return;
        if (box.checked) warnedContacts.add(id);
        else warnedContacts.delete(id);
        progress();
      });
      label.appendChild(box);
      label.appendChild(makeEl("bdi", "", contact.alias));
      label.appendChild(makeEl("span", "", shortId(id)));
      const button = makeEl("button", "btn btn-secondary btn-sm", "Draft DM");
      button.type = "button";
      button.setAttribute("aria-label", "Draft DM for " + contact.alias + " · " + shortId(id));
      button.addEventListener("click", () => draftRecoveryWarning(button, id));
      const row = makeEl("div", "warning-contact");
      row.appendChild(label);
      row.appendChild(button);
      list.appendChild(row);
    }
    progress();
  }

  async function copyRecoveryWarning() {
    if (activeModal !== el("modal-recovery") || !el("recovery-warning").open) return;
    const message = el("recovery-warning-text").textContent.trim();
    const copied = await copyToClipboard(message, "warning", () => {});
    if (activeModal === el("modal-recovery") && el("recovery-warning").open) {
      el("recovery-warning-status").textContent = copied
        ? "Copied. Send it individually through a different trusted channel."
        : "Select the warning text and copy it manually.";
    }
  }

  function openRecoveryGuide() {
    el("recovery-warning").open = false;
    clearRecoveryWarning();
    const found = state.unlocked || state.vaultStatus === "found";
    const failed = state.vaultUnlockError;
    if (androidWebView) {
      el("recovery-status").textContent = state.unlocked
        ? "Stay in Wobbegong. Switching apps or opening a file picker locks this vault. Check your passphrase here first. A wrong guess leaves the vault open."
        : el("gate-vault-discovery").textContent;
      el("recovery-android-check").classList.toggle("hidden", !state.unlocked);
    } else {
      el("recovery-status").textContent = state.unlocked
        ? "This vault is open. Confirm you know the passphrase before locking or restarting."
        : failed ? failed.message
        : found ? "Vault files found. Unlock them with the original passphrase."
        : el("gate-vault-discovery").textContent;
      el("recovery-browser").open = found && !failed;
      el("recovery-files").open = !found || failed?.folder === true;
      el("recovery-lost").open = found && failed?.passphrase === true;
    }
    openModal("modal-recovery");
    el("recovery-close").focus();
  }

  function openModal(modalId) {
    cancelSignupPreview?.();
    if (modalId !== "modal-unread") clearUnreadInbox();
    clearSpaceDialogs();
    if (activeModal === el("modal-mesh")) clearMeshInputs();
    if (state.spaceInviteScope) clearSpaceInviteReview();
    if (state.spaceInviteScope?.revoke) clearSpaceRevokeReview();
    if (activeModal === el("modal-recovery")) clearRecoveryWarning();
    if (modalId !== "modal-mesh") clearWifiScan();
    if (!activeModal) modalOpener = document.activeElement;
    clearManualCodeCopy(el("btn-copy-space-invite"));
    if (modalId !== "modal-invites") {
      clearManualCodeCopy(el("btn-copy-invite-code"));
    }
    stopPushToTalk();
    if (modalId !== "modal-discord-archive") {
      clearDiscordExcerptCopy();
    }
    if (modalId !== "modal-search") {
      clearTimelineSearch();
    }
    if (modalId !== "modal-pending-dms") {
      clearPendingDms();
    }
    if (modalId !== "modal-vault") {
      clearVaultPanel();
    }
    if (modalId !== "modal-voice-note") {
      clearVoiceNote();
    }
    if (modalId !== "modal-attachment-share") {
      clearAttachmentShare();
    }
    if (modalId !== "modal-relay-repairs") {
      clearRelayRepairView();
    }
    if (modalId !== "modal-youtube") {
      clearYouTubeReview();
    }
    if (modalId !== "modal-gifs") {
      clearComposerMediaPicker();
    }
    if (modalId !== "modal-lightbox") {
      clearImageLightbox();
    }
    if (modalId !== "modal-verify") {
      clearContactVerification();
    }
    if (modalId !== "modal-dm-report") clearDmReport();
    if (modalId !== "modal-delete-for-me") clearDmDeletion();
    if (modalId !== "modal-offline-dm") clearOfflineDm();
    if (modalId !== "modal-watch") {
      clearWatchSession();
    }
    const backdrop = el("modal-backdrop");
    backdrop.classList.remove("hidden");
    activeModal = el(modalId);
    if (modalId === "modal-mesh") {
      el("server-domain-input").value = homeRelayEndpoint();
    }
    for (const id of MODAL_IDS) {
      const card = el(id);
      if (id === modalId) {
        card.classList.remove("hidden");
      } else {
        card.classList.add("hidden");
      }
    }
    renderScreenSharingControl();
    activeModal.focus();
    setModalBackground(true);
    if (modalId === "modal-vault") {
      renderRemovedContacts();
      return refreshMediaStorageUsage();
    }
    if (modalId === "modal-mesh") {
      return Promise.all([refreshMeshRelayStatus(), refreshNetwork()]);
    }
  }

  async function refreshMeshRelayStatus() {
    const previous = state.relayConnections;
    try {
      const { relay_connections: relayConnections } = await apiRequest("GET", "/api/v1/status");
      if (relayConnections && state.relayConnections === previous) {
        state.relayConnections = relayConnections;
        renderMeshModalList();
      }
    } catch (_err) {
      // Keep the most recent status delivered by the daemon.
    }
  }

  function clearMobileLimits() {
    mobileLimitRequest?.abort();
    mobileLimitRequest = null;
    mobileTransfers = null;
    el("mobile-media-limits").classList.add("hidden");
    el("mobile-media-limits").open = false;
    el("mobile-limit-settings").disabled = true;
    el("mobile-refresh").disabled = false;
    el("mobile-limit-status").textContent = "";
    el("mobile-transfer-status").textContent = "";
    el("mobile-pause-reason").classList.add("hidden");
    el("offline-mobile-paused").classList.add("hidden");
    for (const id of ["mobile-quota-mib", "mobile-relay-copy-limit"]) {
      el(id).value = el(id).defaultValue = "";
    }
  }

  function showMobileTransfers(value) {
    if (value === "paused" || value === "ready") {
      mobileTransfers = value;
      const status = el("mobile-transfer-status");
      const text = value === "paused" ? "Optional transfers paused" : "Optional transfers allowed";
      el("mobile-pause-reason").classList.toggle("hidden", !androidWebView || value !== "paused");
      if (status.textContent !== text) status.textContent = text;
    }
    el("offline-mobile-paused").classList.toggle("hidden", mobileTransfers !== "paused" || !offlineSaveView?.pending);
  }

  function showMobileLimits(usage) {
    const quota = usage.quota_bytes / (1024 * 1024);
    const copies = usage.relay_copy_limit;
    if (!state.unlocked || !["ready", "paused"].includes(usage.mobile_transfers) ||
        !Number.isInteger(quota) || quota < 1 || quota > 4294967295 ||
        !Number.isInteger(copies) || copies < 0 || copies > 32) {
      if (mobileTransfers !== null) clearMobileLimits();
      return;
    }
    // A queue refresh must not overwrite an edit in the other form.
    for (const [id, value] of [["mobile-quota-mib", quota], ["mobile-relay-copy-limit", copies]]) {
      const field = el(id);
      if (mobileTransfers === null || field.value === field.defaultValue) field.value = String(value);
      field.defaultValue = String(value);
    }
    el("mobile-media-limits").classList.remove("hidden");
    el("mobile-limit-settings").disabled = Boolean(mobileLimitRequest);
    showMobileTransfers(usage.mobile_transfers);
  }

  async function saveMobileLimit(event, key, field) {
    event.preventDefault();
    if (!state.unlocked || mobileTransfers === null || mobileLimitRequest) return;
    const status = el("mobile-limit-status");
    const value = field.valueAsNumber;
    if (!Number.isInteger(value) || value < Number(field.min) || value > Number(field.max)) {
      status.textContent = "Enter a whole number between " + field.min + " and " + field.max + ".";
      field.focus();
      return;
    }
    const request = new AbortController();
    mobileLimitRequest = request;
    el("mobile-limit-settings").disabled = el("mobile-refresh").disabled = true;
    status.textContent = "Saving…";
    try {
      const result = await apiRequest("POST", "/api/v1/android/media-limit", { [key]: value }, request.signal);
      if (mobileLimitRequest !== request) return;
      if (result?.ok !== true) throw new Error("save_not_confirmed");
      status.textContent = key === "quota_mib" ? "Storage limit saved." : "Router limit saved.";
      await refreshMediaStorageUsage();
    } catch (error) {
      if (mobileLimitRequest !== request) return;
      if (error.code === "vault_locked") return clearBrowserVault();
      status.textContent = error.code === "media_limit_in_use" ?
        "Active transfers still need this space. Let them finish or cancel them before lowering the limit." :
        error.code === "disk_full" ? DISK_FULL : "Couldn’t confirm the change. Refresh status to check the active limit.";
    } finally {
      if (mobileLimitRequest === request) {
        mobileLimitRequest = null;
        el("mobile-limit-settings").disabled = el("mobile-refresh").disabled = false;
      }
    }
  }

  async function refreshMediaStorageUsage() {
    mediaStorageRequest?.abort();
    const request = new AbortController();
    mediaStorageRequest = request;
    const label = el("media-storage-usage");
    const configuration = el("media-storage-configuration");
    label.textContent = "Checking encrypted block storage…";
    configuration.textContent = "";
    configuration.classList.add("hidden");
    try {
      const status = await apiRequest("GET", "/api/v1/status", undefined, request.signal);
      if (request !== mediaStorageRequest || !observeVaultLock(status.vault_lock_generation)) return;
      if (state.unlocked && status.unlocked === false) return clearBrowserVault();
      if (request !== mediaStorageRequest) return;
      const usage = status.media_storage;
      if (usage && Number.isSafeInteger(usage.used_bytes) && Number.isSafeInteger(usage.quota_bytes)) {
        showMobileLimits(usage);
        const configurationNotes = [];
        label.textContent = formatByteSize(usage.used_bytes) + " of " +
          formatByteSize(usage.quota_bytes) + " used for encrypted blocks";
        if (usage.used_bytes >= usage.quota_bytes) {
          const overLimit = usage.over_quota_bytes ?? usage.used_bytes - usage.quota_bytes;
          label.textContent += overLimit > 0 ? " · " + formatByteSize(overLimit) + " over the limit" : " · storage full";
          configurationNotes.push("Existing copies remain readable. Free space to upload or keep another copy offline. " +
            (mobileTransfers ? "You can raise the limit under Storage and transfers on this device." :
              "The host owner can also raise the media limit."));
        } else if (usage.available_bytes === 0) {
          label.textContent += " · remaining space reserved by active transfers";
          configurationNotes.push("Check again when the current transfers finish or free space now.");
        }
        if (Number.isSafeInteger(usage.relay_reserved_bytes) && usage.relay_reserved_bytes > 0) {
          label.textContent += " · " + formatByteSize(usage.relay_reserved_bytes) + " reserved for relay uploads";
        }
        if (Number.isSafeInteger(usage.attachment_reserved_bytes) && usage.attachment_reserved_bytes > 0) {
          label.textContent += " · " + formatByteSize(usage.attachment_reserved_bytes) + " reserved for attachment copies";
        }
        if (Number.isSafeInteger(usage.available_bytes) && usage.available_bytes >= 0) {
          label.textContent += " · " + formatByteSize(usage.available_bytes) + " available";
        }
        if (Number.isSafeInteger(usage.relay_local_reserve_bytes) && usage.relay_local_reserve_bytes > 0 &&
            Number.isSafeInteger(usage.relay_available_bytes)) {
          const capacityLabel = usage.relay_uploads_paused === true ? " relay capacity" : " available to relay uploads";
          label.textContent += " · " + formatByteSize(usage.relay_available_bytes) + capacityLabel +
            " (" + formatByteSize(usage.relay_local_reserve_bytes) + " local reserve)";
        }
        if (usage.relay_uploads_paused === true) {
          label.textContent += " · new relay uploads paused";
        }
        if (usage.relay_disk_space_unknown === true) {
          label.textContent += " · cannot check free disk space, new copies unavailable";
        } else if (usage.relay_disk_space_limited === true) {
          label.textContent += " · storage disk needs 256 MiB free plus room for database writes";
        }
        if (Number.isSafeInteger(usage.relay_free_upload_slots)) {
          const slots = usage.relay_free_upload_slots;
          label.textContent += slots ? " · " + slots + (slots === 1 ? " relay upload slot free" : " relay upload slots free") :
            " · all relay upload slots busy";
        }
        if (Number.isSafeInteger(usage.relay_new_copy_limit_bytes) && usage.relay_uploads_paused !== true) {
          const limit = usage.relay_new_copy_limit_bytes;
          if (limit > 0) {
            label.textContent += " · up to " + formatByteSize(limit) + " per new relay copy";
          } else if (usage.relay_free_upload_slots !== 0) {
            label.textContent += " · no room for new relay copies";
          }
        }
        if (Number.isSafeInteger(usage.relay_retention_hours) && usage.relay_retention_hours > 0) {
          const hours = usage.relay_retention_hours;
          label.textContent += " · new relay copies expire after " + hours + (hours === 1 ? " hour" : " hours");
        }
        if (Number.isSafeInteger(usage.relay_active_copies) && Number.isSafeInteger(usage.relay_active_bytes)) {
          const count = usage.relay_active_copies;
          label.textContent += " · " + count + (count === 1 ? " tracked live relay copy" : " tracked live relay copies") +
            " (" + formatByteSize(usage.relay_active_bytes) + ")";
        }
        if (Number.isSafeInteger(usage.relay_expired_bytes) && usage.relay_expired_bytes > 0) {
          label.textContent += " · " + formatByteSize(usage.relay_expired_bytes) + " awaiting expired relay cleanup";
        }
        if (Number.isSafeInteger(usage.relay_next_expiry_ms)) {
          const nextExpiry = new Date(usage.relay_next_expiry_ms);
          if (Number.isFinite(nextExpiry.getTime())) {
            label.textContent += " · next relay expiry " + nextExpiry.toLocaleString();
          }
        }
        if (usage.relay_copy_limit === 0) {
          label.textContent += " · automatic attachment relay copies off";
        } else if (Number.isSafeInteger(usage.relay_copy_limit) && usage.relay_copy_limit > 0) {
          const limit = usage.relay_copy_limit;
          label.textContent += " · new attachments try up to " + limit + (limit === 1 ? " relay" : " relays");
        }
        if (mobileTransfers) {
          const buttons = [];
          if (usage.configured_quota_unavailable) {
            configurationNotes.push("Wobbegong couldn’t read your saved storage limit. The current limit is " +
              usage.quota_bytes / (1024 * 1024) + " MiB.");
            buttons.push("Save storage limit");
          }
          if (usage.configured_relay_copy_limit_unavailable) {
            const limit = usage.relay_copy_limit;
            configurationNotes.push("Wobbegong couldn’t read your saved router limit. " + (limit === 0
              ? "Automatic router copies are off."
              : "New attachments can use up to " + limit + (limit === 1 ? " router." : " routers.")));
            buttons.push("Save router limit");
          }
          if (buttons.length) {
            configurationNotes.push("Existing files are kept. Open Storage and transfers on this device, " +
              "choose your limits and tap " + buttons.join(" and ") + ".");
          }
        } else if (usage.configured_quota_unavailable === true) {
          configurationNotes.push("The saved media limit is unreadable. Set a new limit on this host or run wbg media limit default before restarting.");
        } else if (Number.isSafeInteger(usage.configured_quota_bytes) &&
            usage.configured_quota_bytes !== usage.quota_bytes) {
          configurationNotes.push("The host is configured for " + formatByteSize(usage.configured_quota_bytes) +
            ". Run wbg media limit apply on the host, or restart Wobbegong without a media quota override.");
        }
        if (!mobileTransfers && usage.configured_relay_copy_limit_unavailable === true) {
          configurationNotes.push("The saved attachment relay limit is unreadable. Automatic relay copies will be off after restarting without an override.");
        } else if (!mobileTransfers) {
          const savedRelayLimit = usage.configured_relay_copy_limit ?? null;
          if (savedRelayLimit !== (usage.relay_copy_limit ?? null)) {
            let policy = "try every connected relay";
            if (savedRelayLimit === 0) {
              policy = "stay on this device";
            } else if (Number.isSafeInteger(savedRelayLimit) && savedRelayLimit > 0) {
              policy = "try up to " + savedRelayLimit + (savedRelayLimit === 1 ? " relay" : " relays");
            }
            configurationNotes.push("New attachments will " + policy + " after restarting without a relay limit override.");
          }
        }
        configuration.textContent = configurationNotes.join(" ");
        configuration.classList.toggle("hidden", !configuration.textContent);
        return;
      }
    } catch (_err) {
      // Usage is unavailable when the local daemon cannot report its blockstore.
    }
    if (request === mediaStorageRequest) label.textContent = "Encrypted block storage usage unavailable.";
  }

  function clearVaultPanel() {
    if (androidTrialUpdates) setUpdateReview(false);
    clearSettingsTransfer();
    el("settings-transfer").open = false;
    mediaStorageRequest?.abort();
    mediaStorageRequest = null;
    el("media-storage-usage").textContent = el("media-storage-configuration").textContent = "";
    clearMobileLimits();
    clearPassphraseCheck();
    el("removed-contacts").open = false;
    el("removed-contacts-list").replaceChildren();
    el("removed-contacts-status").textContent = "";
    clearPublicHandle();
    clearRequestLimits();
    clearProfileDiskUse();
    clearLocalMediaInventory();
    clearOfflineSaves();
  }

  function clearPassphraseCheck() {
    vaultPassphraseCheck?.abort();
    vaultPassphraseCheck = null;
    el("modal-unlock-passphrase").value = "";
    el("modal-unlock-passphrase").disabled = false;
    el("btn-modal-unlock").disabled = false;
    el("vault-passphrase-status").textContent = "";
  }

  function vaultStorageAdvice(error) {
    if (error.code === "disk_full" || error.status === 507) {
      if (androidWebView) return "Phone storage is full. Keep Wobbegong’s app data. Free space elsewhere before trying again.";
      return "The vault drive is full. Keep all vault files. Free space outside the vault folder on that drive, then try again.";
    }
    if (error.code === "local_request_busy") return "Wobbegong is busy. Wait a moment, then try again.";
    if (error.status >= 500) {
      if (androidWebView) return "Keep Wobbegong’s app data. Check available phone storage and try again.";
      return "Check free space and write access to the vault folder. Keep all vault files and try again.";
    }
    return "";
  }

  async function checkVaultPassphrase(event) {
    event.preventDefault();
    const field = el("modal-unlock-passphrase");
    const button = el("btn-modal-unlock");
    const status = el("vault-passphrase-status");
    const open = () => state.unlocked && !el("modal-vault").classList.contains("hidden");
    if (!open() || vaultPassphraseCheck || !field.value) {
      field.value = "";
      return;
    }
    const session = state.mediaSession;
    const controller = new AbortController();
    vaultPassphraseCheck = controller;
    const current = () => vaultPassphraseCheck === controller && session === state.mediaSession && open();
    field.disabled = button.disabled = true;
    status.textContent = "Checking passphrase…";
    const failed = "Couldn’t check the passphrase. Keep this session open and try again.";
    try {
      const request = apiRequest("POST", "/api/v1/account/check-passphrase", { passphrase: field.value }, controller.signal);
      field.value = "";
      const result = await request;
      if (current()) {
        status.textContent = result.verified === true ? "Passphrase verified. Your vault is still open." : failed;
      }
    } catch (error) {
      if (!current()) return;
      if (error.code === "vault_locked") {
        clearBrowserVault();
        return;
      }
      const advice = vaultStorageAdvice(error);
      status.textContent = error.code === "invalid_passphrase" ?
        (androidWebView ? "Incorrect passphrase. Your vault is still open. Try again before leaving Wobbegong." :
          "Incorrect passphrase. Your vault is still open. Try again before locking or restarting.") :
        advice ? "Keep this session open. " + advice : failed;
    } finally {
      if (vaultPassphraseCheck === controller) {
        vaultPassphraseCheck = null;
        field.value = "";
        field.disabled = button.disabled = false;
      }
    }
  }

  function resetHandleConsent() {
    el("public-handle-confirm").checked = false;
    el("public-handle-publish").disabled = true;
  }

  function clearPublicHandle() {
    publicHandleRequest?.abort();
    publicHandleRequest = null;
    el("public-handle").open = false;
    el("public-handle-status").textContent = "";
    el("public-handle-settings").classList.add("hidden");
    el("public-handle-settings").disabled = true;
    el("public-handle-withdraw").classList.add("hidden");
    el("public-handle-retry").classList.add("hidden");
    el("public-handle-consent").classList.add("hidden");
    resetHandleConsent();
  }

  function renderPublicHandle(info) {
    const { launch_enabled: enabled, home_selected: homeSelected, withdrawn, publishing,
      pending_withdrawals: pending, tracked_destinations: tracked } = info;
    if (![enabled, withdrawn, publishing].every(value => typeof value === "boolean") ||
        (homeSelected !== undefined && typeof homeSelected !== "boolean") ||
        ![pending, tracked].every(value => Number.isSafeInteger(value) && value >= 0)) {
      throw new Error("invalid_handle_status");
    }
    // Older daemons have no home_selected field. A connected backup alone
    // cannot tell us whether the user selected a publication destination.
    const needsHome = enabled && homeSelected === false;
    let note = withdrawn ? "Withdrawn on this device. Renewal is off." :
      publishing ? "Public handle renewal is enabled." :
      enabled ? "Public discovery is enabled for this launch. The handle is currently inactive." :
      "Public discovery is off for this launch. You can still share a personal invitation.";
    if (needsHome) {
      note = withdrawn
        ? "Withdrawn on this device. Choose a router under Mesh and routers → Home relay before publishing again."
        : "Inactive until you choose a router under Mesh and routers → Home relay. Choosing one may publish your handle unless you withdraw it first.";
    }
    const history = tracked > 0 || pending > 0;
    el("public-handle-status").textContent = note + (history ?
      " Tracking " + tracked + (tracked === 1 ? " destination. " : " destinations. ") +
      pending + (pending === 1 ? " withdrawal pending." : " withdrawals pending.") : "");
    el("public-handle-settings").classList.toggle("hidden", !enabled && !history && !withdrawn);
    el("public-handle-withdraw").classList.toggle("hidden", withdrawn);
    el("public-handle-retry").classList.toggle("hidden", !pending);
    el("public-handle-consent").classList.toggle("hidden", !enabled || needsHome || !withdrawn);
  }

  async function updatePublicHandle(action) {
    const panel = el("public-handle");
    const settings = el("public-handle-settings");
    const status = el("public-handle-status");
    if (!state.unlocked || !panel.open || publicHandleRequest || (action && settings.disabled)) return;
    if (action === "publish" && (el("public-handle-consent").classList.contains("hidden") ||
        !el("public-handle-confirm").checked)) return;
    const session = state.mediaSession;
    const account = state.account?.account_id;
    const sameAccount = () => state.unlocked && session === state.mediaSession && account === state.account?.account_id;
    const controller = new AbortController();
    publicHandleRequest = controller;
    const current = () => sameAccount() && publicHandleRequest === controller && panel.open;
    settings.disabled = true;
    el("public-handle-consent").classList.add("hidden");
    resetHandleConsent();
    status.textContent = action ? "Updating public discovery…" : "Checking public discovery…";
    try {
      // Closing a panel can cancel a read, but a submitted change can still
      // commit. Refresh this account's visible address even after closing.
      const info = await apiRequest(action ? "POST" : "GET", "/api/v1/account/public-handle",
        action ? { action } : undefined, action ? undefined : controller.signal);
      if (sameAccount() && info.withdrawn === true && state.account?.address) {
        state.account.address = null;
        renderLocalAccountFooter();
        updateSecurityInspector();
      }
      if (current()) renderPublicHandle(info);
    } catch (error) {
      if (current() && error.code === "vault_locked") {
        clearBrowserVault();
      } else if (current()) {
        status.textContent = error.code === "relay_pins_unavailable" ? RELAY_PINS_UNAVAILABLE :
          action === "publish" && ["forbidden", "conflict"].includes(error.code) ?
            "Check the --publish-public-handles launch option and your selection under Mesh and routers → Home relay. Connect an approved router and reopen Public handle." :
            "Couldn’t confirm public discovery settings. Close and reopen Public handle to check again.";
      }
    } finally {
      if (action && sameAccount()) void refreshDaemonStatus();
      if (publicHandleRequest === controller) {
        publicHandleRequest = null;
        settings.disabled = settings.classList.contains("hidden");
      }
    }
  }

  function clearRequestLimits() {
    const panel = el("request-limits");
    if (!requestLimitsView && !panel.open) return;
    requestLimitsView?.controller.abort();
    requestLimitsView = null;
    panel.open = false;
    el("request-limits-settings").disabled = true;
    el("request-limits-settings").classList.add("hidden");
    el("request-hourly").value = el("request-daily").value = el("request-block-id").value = "";
    el("request-limits-status").textContent = "";
    el("request-block-title").textContent = "Blocked senders";
    el("request-block-list").replaceChildren();
  }

  // A canonical 32-byte account ID has 43 unpadded base64url characters.
  // The last character's two unused bits must be zero.
  const REQUEST_ACCOUNT_ID = /^WBG0:[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
  const MAX_REQUEST_BLOCKS = 256;

  function renderRequestBlocks(view, ids) {
    const list = el("request-block-list");
    list.replaceChildren();
    el("request-block-title").textContent = "Blocked senders (" + ids.length + " of " + MAX_REQUEST_BLOCKS + ")";
    const names = new Map(state.contacts.map(contact => [contact.contact_id, contact.alias]));
    for (const id of ids) {
      const row = makeEl("li");
      const name = names.get(id) || "Unknown account";
      const identity = makeEl("details");
      const summary = makeEl("summary");
      summary.appendChild(makeEl("bdi", "", name));
      summary.appendChild(makeEl("code", "", " · " + shortId(id)));
      identity.appendChild(summary);
      identity.appendChild(makeEl("code", "code-break", id));
      const copy = makeEl("button", "btn btn-secondary btn-xs", "Copy full ID");
      copy.type = "button";
      copy.addEventListener("click", () => {
        if (view === requestLimitsView && state.unlocked) return copyToClipboard(id, "account ID");
      });
      identity.appendChild(copy);
      row.appendChild(identity);
      const unblock = makeEl("button", "btn btn-secondary btn-xs", "Unblock");
      unblock.type = "button";
      unblock.setAttribute("aria-label", "Unblock new requests from " + name + " " + shortId(id));
      unblock.addEventListener("click", () => updateRequestLimits(view, { unblock_account: id }));
      row.appendChild(unblock);
      list.appendChild(row);
    }
  }

  function validRequestLimit(value) {
    return Number.isInteger(value) && value >= 0 && value <= 1000;
  }

  async function updateRequestLimits(view, change) {
    const current = () => view && view === requestLimitsView && state.unlocked &&
      state.mediaSession === view.session && el("request-limits").open;
    if (!current() || view.busy || (change && !view.saved)) return;
    const status = el("request-limits-status");
    const settings = el("request-limits-settings");
    const hourly = el("request-hourly");
    const daily = el("request-daily");
    view.busy = settings.disabled = true;
    status.textContent = change ? "Saving…" : "Loading limits…";
    try {
      const result = await apiRequest(change ? "POST" : "GET", "/api/v1/account/request-limits", change, view.controller.signal);
      if (!current()) return;
      const ids = result.blocked_senders;
      if (!validRequestLimit(result.hourly) || !validRequestLimit(result.daily) ||
          !Array.isArray(ids) || ids.length > MAX_REQUEST_BLOCKS ||
          !ids.every(id => typeof id === "string" && REQUEST_ACCOUNT_ID.test(id))) {
        throw new Error("invalid_request_settings");
      }
      // An independent block change must not discard unsaved limit edits.
      if (!view.saved || change?.hourly !== undefined ||
          (hourly.valueAsNumber === view.saved.hourly && daily.valueAsNumber === view.saved.daily)) {
        hourly.value = String(result.hourly);
        daily.value = String(result.daily);
      }
      view.saved = result;
      if (change?.block_account) el("request-block-id").value = "";
      renderRequestBlocks(view, ids);
      settings.classList.remove("hidden");
      status.textContent = change?.block_account ? "New requests from this sender are blocked." :
        change?.unblock_account ? "Sender unblocked. Your limits still apply." :
        !result.hourly || !result.daily ? "Unsolicited requests are off." : change ? "Limits saved." : "";
    } catch (error) {
      if (current() && error.code === "vault_locked") {
        clearBrowserVault();
      } else if (current()) {
        status.textContent = error.code === "bad_request" && change?.block_account ?
          "Check the account ID and the 256-sender limit. You cannot block yourself." :
          change ? "Couldn’t confirm the change. Reopen New requests to check your settings." :
          "Couldn’t load these settings. Close and reopen New requests to try again.";
      }
    } finally {
      if (current()) {
        view.busy = false;
        settings.disabled = !view.saved;
      }
    }
  }

  function clearProfileDiskUse() {
    profileDiskRequest?.abort();
    profileDiskRequest = null;
    el("btn-profile-disk-use").disabled = false;
    el("profile-disk-use").replaceChildren();
  }

  async function checkProfileDiskUse() {
    if (!state.unlocked || profileDiskRequest) {
      return;
    }
    const controller = new AbortController();
    profileDiskRequest = controller;
    const button = el("btn-profile-disk-use");
    const result = el("profile-disk-use");
    button.disabled = true;
    result.textContent = "Measuring this profile on the computer running Wobbegong…";
    try {
      const usage = await apiRequest("GET", "/api/v1/storage/usage", undefined, controller.signal);
      if (profileDiskRequest !== controller || !state.unlocked) {
        return;
      }
      const categories = [
        ["Media files", usage.media_bytes],
        ["Vault", usage.vault_bytes],
        ["Mailboxes", usage.mailbox_bytes],
        ["Router directory", usage.directory_bytes],
        ["Other files", usage.other_bytes],
      ];
      const validSize = (bytes) => Number.isSafeInteger(bytes) && bytes >= 0;
      if (!validSize(usage.total_bytes) || !categories.every(([, bytes]) => validSize(bytes)) ||
          typeof usage.allocated !== "boolean" || typeof usage.complete !== "boolean") {
        throw new Error("invalid_storage_usage");
      }
      const breakdown = makeEl("dl", "kv-list");
      for (const [label, bytes] of categories) {
        breakdown.appendChild(makeEl("dt", "", label));
        breakdown.appendChild(makeEl("dd", "", formatByteSize(bytes)));
      }
      result.textContent = (usage.complete ? "Profile total · " : "Partial profile total · ") +
        formatByteSize(usage.total_bytes) + ". " +
        (usage.allocated ? "Allocated disk space includes folder overhead." : "File sizes only. Disk space used may differ.") +
        (usage.complete ? "" : " Some items could not be counted.");
      result.appendChild(breakdown);
    } catch (_err) {
      if (profileDiskRequest === controller) {
        result.textContent = "Couldn’t measure this profile. Try again.";
      }
    } finally {
      if (profileDiskRequest === controller) {
        profileDiskRequest = null;
        button.disabled = false;
      }
    }
  }

  const OFFLINE_SAVE_LABELS = new Map([
    ["queued", "Queued"],
    ["saving", "Saving"],
    ["waiting", "Waiting for a copy. Retrying automatically."],
    ["quota", "Media limit reached. Free space in Manage local copies, then retry."],
    ["disk_full", "Device full. Free disk space, then retry."],
    ["failed", "Save failed. Retry when a copy is available."],
    ["complete", "Saved offline"],
  ]);

  function clearOfflineSaveSubmissions() {
    for (const controller of offlineSaveSubmissions.values()) controller.abort();
    offlineSaveSubmissions.clear();
  }

  function clearOfflineSaves() {
    if (!offlineSaveView) return;
    window.clearTimeout(offlineSaveView.timer);
    offlineSaveView.request?.abort();
    offlineSaveView = null;
    el("btn-offline-saves").setAttribute("aria-expanded", "false");
    el("offline-save-queue").classList.add("hidden");
    el("offline-mobile-paused").classList.add("hidden");
    el("offline-save-status").textContent = "";
    el("offline-save-jobs").replaceChildren();
  }

  function toggleOfflineSaves() {
    if (offlineSaveView) return clearOfflineSaves();
    if (!state.unlocked || el("modal-vault").classList.contains("hidden")) return;
    offlineSaveView = { session: state.mediaSession, rows: new Map(), pending: 0 };
    el("btn-offline-saves").setAttribute("aria-expanded", "true");
    el("offline-save-queue").classList.remove("hidden");
    el("offline-save-status").textContent = "Checking offline saves…";
    return updateOfflineSaves(offlineSaveView);
  }

  function offlineSaveRow(view, id) {
    const row = makeEl("li");
    const name = makeEl("strong");
    const progress = makeEl("progress");
    const detail = makeEl("span", "muted-note");
    const actions = makeEl("div", "inline-row");
    const action = (verb) => {
      const button = makeEl("button", "btn btn-secondary btn-xs");
      button.type = "button";
      button.addEventListener("click", () => updateOfflineSaves(view, id + "/" + verb));
      actions.appendChild(button);
      return button;
    };
    for (const node of [name, detail, progress, actions]) row.appendChild(node);
    el("offline-save-jobs").appendChild(row);
    return { row, name, detail, progress, retry: action("retry"), cancel: action("cancel") };
  }

  function renderOfflineSaves(view, jobs) {
    if (!Array.isArray(jobs) || jobs.length > 32 || jobs.some(job =>
      !Number.isSafeInteger(job?.id) || job.id < 0 || !OFFLINE_SAVE_LABELS.has(job.status) ||
      !Number.isSafeInteger(job.saved_bytes) || !Number.isSafeInteger(job.total_bytes) ||
      job.saved_bytes < 0 || job.total_bytes < job.saved_bytes)) {
      throw new Error("invalid_offline_saves");
    }
    // Keep the same buttons in place while progress updates, including when
    // a keyboard user is about to cancel a transfer.
    for (const [id, item] of view.rows) {
      if (jobs.some(job => job.id === id)) continue;
      if (item.row.contains(document.activeElement)) el("btn-refresh-offline-saves").focus();
      item.row.remove();
      view.rows.delete(id);
    }
    let pending = 0;
    for (const job of jobs) {
      const item = view.rows.get(job.id) || offlineSaveRow(view, job.id);
      view.rows.set(job.id, item);
      const filename = job.filename || "Attachment";
      const complete = job.status === "complete";
      if (["saving", "queued", "waiting"].includes(job.status)) pending++;
      item.name.textContent = filename;
      item.detail.textContent = OFFLINE_SAVE_LABELS.get(job.status) + " · " +
        formatByteSize(job.saved_bytes) + " of " + formatByteSize(job.total_bytes);
      item.progress.max = Math.max(1, job.total_bytes);
      item.progress.value = complete ? item.progress.max : job.saved_bytes;
      item.progress.setAttribute("aria-label", "Offline save progress for " + filename);
      item.cancel.textContent = complete ? "Dismiss" : "Cancel save";
      item.retry.textContent = job.status === "waiting" ? "Retry now" : "Retry";
      for (const button of [item.retry, item.cancel]) {
        button.setAttribute("aria-label", button.textContent + " for " + filename);
      }
      const retry = ["waiting", "quota", "disk_full", "failed"].includes(job.status);
      if (!retry && document.activeElement === item.retry) el("btn-refresh-offline-saves").focus();
      item.retry.classList.toggle("hidden", !retry);
    }
    const status = el("offline-save-status");
    const text = jobs.length ? jobs.length + " of 32 entries · " + pending + " pending" : "No offline saves queued.";
    if (status.textContent !== text) status.textContent = text;
    if (pending < view.pending) void refreshMediaStorageUsage();
    view.pending = pending;
  }

  async function updateOfflineSaves(view, action) {
    if (!view || view !== offlineSaveView || !state.unlocked || view.session !== state.mediaSession ||
        document.hidden || view.changing || (view.request && !action)) return;
    window.clearTimeout(view.timer);
    view.request?.abort();
    const request = new AbortController();
    view.request = request;
    view.changing = Boolean(action);
    const current = () => view === offlineSaveView && view.request === request &&
      state.unlocked && state.mediaSession === view.session && !document.hidden;
    const status = el("offline-save-status");
    try {
      if (action) {
        status.textContent = "Updating offline saves…";
        await apiRequest("POST", "/api/v1/offline-saves/" + action, {}, request.signal);
        view.changing = false;
        if (!current()) return;
      }
      const { jobs, mobile_transfers } = await apiRequest("GET", "/api/v1/offline-saves", undefined, request.signal);
      if (!current()) return;
      renderOfflineSaves(view, jobs);
      if (mobileTransfers !== null) showMobileTransfers(mobile_transfers);
      if (view.pending) view.timer = window.setTimeout(() => updateOfflineSaves(view), 3000);
    } catch (error) {
      if (!current()) return;
      if (error.code === "vault_locked") return clearBrowserVault();
      status.textContent = "Couldn’t confirm offline saves. Refresh to check again.";
      if (view.pending && (!error.status || error.status >= 500)) {
        view.timer = window.setTimeout(() => updateOfflineSaves(view), 10000);
      }
    } finally {
      if (view.request === request) {
        view.request = null;
        view.changing = false;
      }
    }
  }

  function clearLocalMediaInventory() {
    if (!localMediaInventory) {
      return;
    }
    localMediaInventory = null;
    el("btn-manage-local-media").setAttribute("aria-expanded", "false");
    el("local-media-inventory").classList.add("hidden");
    el("local-media-filename").value = "";
    el("local-media-inventory-results").replaceChildren();
    el("local-media-inventory-status").textContent = "";
    el("unused-media-status").textContent = "";
    el("btn-review-unused-media").disabled = false;
    el("btn-remove-unused-media").classList.add("hidden");
  }

  function toggleLocalMediaInventory() {
    if (localMediaInventory) {
      clearLocalMediaInventory();
      return;
    }
    el("btn-manage-local-media").setAttribute("aria-expanded", "true");
    el("local-media-inventory").classList.remove("hidden");
    localMediaInventory = { busy: false, next: null, filename: "" };
    return loadLocalMediaPage(null);
  }

  async function loadLocalMediaPage(after) {
    const view = localMediaInventory;
    if (!view || view.busy) {
      return;
    }
    view.busy = true;
    view.next = null;
    const status = el("local-media-inventory-status");
    const results = el("local-media-inventory-results");
    const newest = el("btn-local-media-newest");
    const older = el("btn-local-media-older");
    const search = el("btn-search-local-media");
    newest.disabled = true;
    older.disabled = true;
    search.disabled = true;
    status.textContent = "Checking encrypted local copies…";
    results.replaceChildren();
    try {
      const page = await apiRequest("POST", "/api/v1/media/list-local", { after, filename: view.filename || null });
      if (view !== localMediaInventory) {
        return;
      }
      view.next = page.next;
      view.messageIds = page.entries.map(copy => copy.message_id);
      const emptyMessage = page.next ? "No local copies matched in these messages. Choose Older messages to keep looking." :
        view.filename ? "No matching local copies." : "No local copies.";
      for (const copy of page.entries) {
        const card = makeEl("div", "attachment-card");
        card.appendChild(makeEl("div", "attachment-filename", copy.filename || "Attachment"));
        card.appendChild(makeEl("div", "muted-note", copy.conversation + " · " +
          formatByteSize(copy.stored_bytes) + " encrypted" + (copy.damaged ? " · Damaged copy" : "")));
        if (copy.can_verify_relay === true) {
          card.appendChild(renderRelayCopyActions({
            messageId: copy.message_id, attachmentIndex: copy.attachment_index, totalBytes: copy.total_bytes,
            isCurrent: () => view === localMediaInventory && results.contains(card),
          }));
        }
        card.appendChild(renderLocalCopyRemoval(copy.message_id, copy.attachment_index, copy.blob_cid, () => {
          if (view === localMediaInventory) {
            card.remove();
            if (!results.children.length) {
              status.textContent = emptyMessage;
            }
            return refreshMediaStorageUsage();
          }
        }));
        results.appendChild(card);
      }
      status.textContent = page.entries.length ? "" : emptyMessage;
    } catch (err) {
      if (view === localMediaInventory) {
        status.textContent = err.status === 403
          ? "Unlock the vault to see your saved copies."
          : "Could not load local copies.";
      }
    } finally {
      if (view === localMediaInventory) {
        view.busy = false;
        newest.disabled = false;
        older.disabled = !view.next;
        search.disabled = false;
      }
    }
  }

  async function reviewUnusedLocalMedia(remove = false) {
    const view = localMediaInventory;
    if (!view || view.cleaning || (remove && !view.cleanupPreview?.copies)) {
      return;
    }
    const input = remove ? { preview_id: view.cleanupPreview.preview_id, user_consented: true } : {};
    view.cleanupPreview = null;
    view.cleaning = true;
    const review = el("btn-review-unused-media");
    const confirm = el("btn-remove-unused-media");
    const status = el("unused-media-status");
    review.disabled = true;
    confirm.classList.add("hidden");
    status.textContent = remove ? "Removing reviewed copies…" : "Checking for unused copies…";
    try {
      const path = remove ? "/api/v1/media/cleanup" : "/api/v1/media/cleanup-preview";
      const result = await apiRequest("POST", path, input);
      if (view !== localMediaInventory) {
        return;
      }
      const copies = result.copies + (result.copies === 1 ? " copy" : " copies");
      const size = formatByteSize(result.ciphertext_bytes);
      if (remove) {
        status.textContent = "Freed " + size + " from " + copies + ".";
        await refreshMediaStorageUsage();
      } else if (result.copies) {
        view.cleanupPreview = result;
        status.textContent = copies + " without a saved message " +
          (result.copies === 1 ? "uses " : "use ") + size +
          ". This can include older drafts and standalone uploads.";
        confirm.classList.remove("hidden");
      } else {
        status.textContent = "No unused copies are ready to remove. Drafts from this unlock session are protected.";
      }
    } catch (err) {
      if (view === localMediaInventory) {
        status.textContent = err.status === 409 ? "Available copies changed. Review again." :
          err.status === 403 ? "Unlock the vault to review unused copies." : "Could not manage unused copies.";
      }
    } finally {
      if (view === localMediaInventory) {
        view.cleaning = false;
        review.disabled = false;
      }
    }
  }

  function closeModals() {
    clearUnreadInbox();
    clearSpaceDialogs();
    if (activeModal === el("modal-mesh")) clearMeshInputs();
    clearRecoveryWarning();
    clearWifiScan();
    const opener = modalOpener;
    modalOpener = null;
    activeModal = null;
    const imageOpener = lightboxOpener;
    const wasScreen = Boolean(state.call.screenLightbox);
    const mediaPickerButton = el("modal-gifs").classList.contains("hidden") ? null : {
      gif: "btn-open-gifs", video: "btn-open-commons-videos", image: "btn-open-images",
    }[composerMediaKind];
    const voiceNoteWasOpen = !el("modal-voice-note").classList.contains("hidden");
    const pendingDmsOpener = pendingDmsView?.opener;
    const dmOpener = dmReport?.opener || dmDeletion?.opener;
    clearDmReport();
    clearDmDeletion();
    clearOfflineDm();
    clearTimelineSearch();
    clearPendingDms();
    clearComposerMediaPicker();
    clearVoiceNote();
    clearVaultPanel();
    clearYouTubeReview();
    clearAttachmentShare();
    clearRelayRepairView();
    clearImageLightbox();
    clearContactVerification();
    clearManualCodeCopy(el("btn-copy-invite-code"));
    clearDiscordExcerptCopy();
    clearWatchSession();
    el("modal-backdrop").classList.add("hidden");
    renderScreenSharingControl();
    for (const id of MODAL_IDS) {
      el(id).classList.add("hidden");
    }
    setModalBackground(false);
    if (opener?.isConnected && !opener.disabled) opener.focus();
    if (mediaPickerButton && state.unlocked) {
      el(mediaPickerButton).focus();
    }
    if (voiceNoteWasOpen && state.unlocked && currentScope()?.kind === "dm") {
      el("btn-open-voice-note").focus();
    }
    if (pendingDmsOpener && state.unlocked) {
      (pendingDmsOpener.classList.contains("hidden") ? el("compose-input") : pendingDmsOpener).focus();
    }
    if (imageOpener && state.unlocked) {
      const fallback = wasScreen ? el("btn-toggle-call-deck") : el("compose-input");
      (imageOpener.isConnected && !imageOpener.classList.contains("hidden") ? imageOpener : fallback).focus();
    }
    if (dmOpener && state.unlocked) {
      (dmOpener.isConnected ? dmOpener : el("compose-input")).focus();
    }
    resumeCoveredConversation();
  }

  let lightboxOpener = null;
  let lightboxMessageId = null;

  function clearImageLightbox() {
    lightboxOpener = null;
    lightboxMessageId = null;
    el("lightbox-title").textContent = "";
    const image = el("lightbox-img");
    image.removeAttribute("src");
    image.alt = "Decrypted full-size preview";
    const download = el("lightbox-download");
    download.removeAttribute("href");
    download.removeAttribute("download");
    download.onclick = null;
    if (state.call.screenLightbox) {
      state.call.screenLightbox = null;
      const zoom = el("lightbox-screen");
      zoom.getContext("2d")?.clearRect(0, 0, zoom.width, zoom.height);
      zoom.classList.add("hidden");
      image.classList.remove("hidden");
      download.classList.remove("hidden");
      el("btn-close-lightbox").setAttribute("aria-label", "Close image");
    }
  }

  function openImageLightbox(imgUrl, filename, description, opener, messageId, androidExport) {
    if (!imgUrl) {
      return;
    }
    clearImageLightbox();
    el("lightbox-title").textContent = filename;
    el("lightbox-img").alt = description || "Decrypted full-size preview";
    el("lightbox-img").src = imgUrl;
    const download = el("lightbox-download");
    if (androidWebView) {
      if (androidExport) {
        const button = androidImageExportButton(androidExport, el("modal-lightbox"));
        button.id = download.id;
        download.replaceWith(button);
      } else {
        download.classList.add("hidden");
      }
    } else {
      download.href = imgUrl;
      download.download = filename;
    }
    openModal("modal-lightbox");
    lightboxOpener = opener;
    lightboxMessageId = messageId;
    el("btn-close-lightbox").focus();
  }

  /* Vault Lock & Full Ephemeral Cleanup */
  let returningToBrowserPairing = false;
  let disconnectBrowserPending = false;
  const DISCONNECT_BROWSER_BUTTONS = ["btn-gate-disconnect-browser", "btn-vault-disconnect-browser"];

  function renderBrowserSessionControls() {
    for (const id of DISCONNECT_BROWSER_BUTTONS) {
      const button = el(id);
      button.classList.toggle("hidden", !state.pairedBrowser);
      button.disabled = disconnectBrowserPending;
    }
    for (const id of ["gate-browser-session", "vault-browser-session"]) {
      const label = el(id);
      label.classList.toggle("hidden", !state.browserSessionId);
      label.textContent = state.browserSessionId ? "Browser session " + state.browserSessionId : "";
    }
    el("btn-open-cap-modal").classList.toggle("hidden", state.pairedBrowser);
  }

  async function disconnectBrowser() {
    if (!state.pairedBrowser || disconnectBrowserPending) {
      return;
    }
    disconnectBrowserPending = true;
    renderBrowserSessionControls();
    try {
      await apiRequest("DELETE", "/api/v1/ui/disconnect-browser");
      returnToBrowserPairing();
    } catch (_err) {
      if (!returningToBrowserPairing) {
        showToast("Could not disconnect this browser. Try again.", "error");
      }
    } finally {
      disconnectBrowserPending = false;
      renderBrowserSessionControls();
    }
  }

  function returnToBrowserPairing(path = "/") {
    if (returningToBrowserPairing) {
      return;
    }
    returningToBrowserPairing = true;
    originProof = "";
    try {
      window.sessionStorage?.removeItem(proofKey);
    } catch (_err) {
      // Revocation also invalidates the proof on the server.
    }
    state.pairedBrowser = false;
    state.browserSessionId = "";
    state.unlocked = false;
    state.account = null;
    closeModals();
    purgeUnlockedClientState();
    renderAll();
    window.location.replace(path);
  }

  function purgeUnlockedClientState() {
    coveredScope = null;
    clearUnreadInbox();
    resetSignupForm?.();
    clearMeshInputs();
    clearSpaceDialogs();
    setSpaceInvitations([]);
    clearRecoveryWarning();
    cancelVideoExport();
    showPhonePane("list");
    state.mediaSession += 1;
    androidShareTarget = null;
    syncDmVideoPreference(null);
    state.offlineDmCodes = false;
    state.mobileMailWarningShown = false;
    if (offlineDm) closeModals();
    clearOfflineSaveSubmissions();
    state.networkRequest += 1;
    window.clearTimeout(state.networkTimer);
    state.networkBusy = false;
    state.network = null;
    state.networkSaving = false;
    renderNetwork();
    closeMessageNotifications();
    state.requireVerifiedContacts = null;
    state.verificationSaving = false;
    document.getElementById("relay-trust-dialog")?.close();
    mediaFileSelection = null;
    clearManualCodeCopy();
    clearTimelineSearch();
    clearPendingDms();
    dismissMediaQuotaNotice();
    clearVaultPanel();
    if (!el("modal-voice-note").classList.contains("hidden")) {
      closeModals();
    }
    commonsLinkPreview = null;
    clearYouTubeReview();
    clearAttachmentShare();
    clearGeneratedInvite();
    el("btn-generate-invite").disabled = false;
    el("active-invites-list").replaceChildren();
    el("active-invites-status").textContent = "";
    el("accept-invite-code").value = "";
    el("accept-invite-alias").value = "";
    el("accept-invite-status").textContent = "";
    setInviteAcceptanceBusy(false);
    clearContactVerification();
    clearDmReport();
    clearDmDeletion();
    clearWatchSession(false);
    clearSpaceInviteForm();
    clearComposerMediaPicker();
    clearDiscordArchive();
    setSavedDiscordChannels([]);
    state.call.transmitSettings.clear();
    state.call.activeRooms = [];
    state.call.joining = null;
    stopAllCallMedia();
    stopEventStream();
    clearAllTypingTimers();
    clearImageLightbox();
    revokeAllObjectUrls();
    state.contacts = [];
    sameNameIds.clear();
    contactLabelsById.clear();
    state.dmAlerts = null;
    state.dmAlertUpdate = null;
    clearDmRetention();
    state.dmBlocks = null;
    state.dmBlockPrompt = null;
    state.dmBlockUpdate = null;
    renderDmBlockControls();
    renderRemovedContacts();
    state.relayCopyGoals = null;
    state.relayGoalUpdate = null;
    renderRelayCopyGoal();
    state.relayPlacements = null;
    state.routerGroupUpdate = null;
    state.placementUpdate = null;
    renderRelayPlacement();
    state.spaces = [];
    renderInspectorMembersPane();
    state.channelKindsCache.clear();
    state.channelRemovalRevisions.clear();
    clearDmSeedHints();
    dmSeedNotes.clear();
    state.messagesByScope.clear();
    for (const changes of state.pendingHistoryReads) changes.clear();
    state.pendingHistoryReads.clear();
    state.dmHistory = null;
    state.pendingReceipts.clear();
    state.unreadScopes.clear();
    state.unreadCounts.clear();
    state.dmUnreadCounts.clear();
    state.dmUnreadRefresh = null;
    state.readAckSent.clear();
    state.consentedMessageEmbeds.clear();
    state.activeContactId = null;
    state.activeSpaceId = null;
    state.activeChannelId = null;
    state.activeThreadRootId = null;
    state.messageEdit = null;
    state.openEmojiPickerMsgId = null;
    state.deferredReactions.clear();
    state.deferredChannel = null;
    state.highlightedMessageId = null;
    state.composeDrafts.clear();
    state.composeDraftKey = null;
    state.threadDrafts.clear();
    state.visibleThreadDraft = null;
    renderThreadDrawer();
    state.stagedAttachments = [];
    el("compose-input").value = "";
    el("thread-compose-input").value = "";
    renderCommonsLinkPreview();
    updateDocumentTitleBadge();
    renderTypingIndicatorBar();
  }

  function applyStatusFields(status) {
    if (!status || typeof status !== "object") {
      return false;
    }
    if (!observeVaultLock(status.vault_lock_generation)) {
      return false;
    }
    if (state.unlocked && !status.unlocked) {
      clearBrowserVault();
    }
    if (typeof status.paired_browser === "boolean") {
      state.pairedBrowser = status.paired_browser;
      const id = status.browser_session_id;
      state.browserSessionId = state.pairedBrowser && typeof id === "string" && /^[0-9a-f]{16}$/.test(id) ? id : "";
    }
    state.unlocked = Boolean(status.unlocked) && !state.vaultViewRequiresUnlock;
    state.offlineDmCodes = state.unlocked && !state.pairedBrowser && status.offline_dm_codes === true;
    const version = typeof status.build_version === "string" ? status.build_version : "";
    const commit = typeof status.build_source_commit === "string" &&
      /^[0-9a-f]{40}$/.test(status.build_source_commit) ? status.build_source_commit : "";
    el("vault-build-info").classList.toggle("hidden", !version);
    el("vault-build-version").textContent = version ?
      "Version " + version + (commit ? "" : " · Source commit unavailable") : "";
    const copyBuild = el("vault-build-copy");
    copyBuild.classList.toggle("hidden", !commit);
    copyBuild.dataset.commit = commit;
    copyBuild.textContent = commit ? "Build " + commit.slice(0, 12) : "";
    state.youtubeCheckConfigured = status.youtube_check_configured === true;
    if (typeof status.offline_launch === "boolean") {
      state.offlineLaunch = status.offline_launch;
    }
    if (typeof status.require_verified_contacts === "boolean" && !state.verificationSaving) {
      state.requireVerifiedContacts = status.require_verified_contacts;
    }
    if (typeof status.dm_calls_enabled === "boolean") {
      state.dmCallsEnabled = status.dm_calls_enabled;
    }
    if (typeof status.public_handle_publication_enabled === "boolean") {
      state.publicHandlePublicationEnabled = status.public_handle_publication_enabled;
    }
    el("mesh-home-publication").classList.toggle("hidden", !state.publicHandlePublicationEnabled);
    if (typeof status.relay_preview_enabled === "boolean") {
      state.relayPreviewEnabled = status.relay_preview_enabled;
      for (const hint of document.querySelectorAll(".relay-setup-hint")) {
        hint.classList.toggle("hidden", !state.relayPreviewEnabled);
      }
      if (androidWebView) {
        for (const id of ["gate-create-domain-label", "gate-create-domain"]) {
          el(id).classList.toggle("hidden", !state.relayPreviewEnabled);
        }
        el("android-account-network").classList.toggle("hidden", state.relayPreviewEnabled);
      }
    }
    if (typeof status.dm_send_deduplication === "boolean") {
      state.dmSendDeduplication = status.dm_send_deduplication;
    }
    if (typeof status.dm_share_deduplication === "boolean") {
      state.dmShareDeduplication = status.dm_share_deduplication;
    }
    const vaultStatus = status.vault_status ??
      (status.vault_exists === undefined ? state.vaultStatus : status.vault_exists ? "found" : "missing");
    if (vaultStatus !== state.vaultStatus || state.unlocked) {
      state.vaultUnlockError = null;
    }
    state.vaultStatus = vaultStatus;
    if (vaultStatus !== "missing" || state.unlocked) cancelSignupPreview?.();
    if (status.listen_addr) {
      state.listenAddr = String(status.listen_addr);
    }
    if (status.peer_count !== undefined) {
      state.peerCount = Number(status.peer_count || 0);
    }
    if (Array.isArray(status.peers)) {
      state.connectedPeers = status.peers.map(String);
    }
    if (status.home_domain !== undefined) {
      state.homeDomain = String(status.home_domain ?? "").trim();
    }
    if (status.relay_addr !== undefined) {
      state.relayAddr = String(status.relay_addr ?? "").trim();
    }
    if (status.relay_connections !== undefined) {
      state.relayConnections = status.relay_connections;
    }
    if (status.account !== undefined) {
      if (state.account?.account_id !== status.account?.account_id) {
        clearDmRetention();
        if (relayRepairView || offlineDm || activeModal === el("modal-spaces") ||
            activeModal === el("modal-space-rules")) closeModals();
        setSpaceInvitations([]);
        resetDmStorageEstimate();
        clearDmSeedHints();
        dmSeedNotes.clear();
        clearOfflineSaveSubmissions();
        clearVaultPanel();
      }
      state.account = state.unlocked ? status.account || null : null;
      syncDmVideoPreference(state.account);
    }
    const hasQolStatus =
      Object.prototype.hasOwnProperty.call(status, "home_domain") ||
      Object.prototype.hasOwnProperty.call(status, "relay_addr") ||
      Boolean(status.account && Object.prototype.hasOwnProperty.call(status.account, "address"));
    if (hasQolStatus) {
      state.typingEndpointUnsupported = false;
    } else if (status.unlocked) {
      state.typingEndpointUnsupported = true;
    }
    renderOfflineDmControls();
    return true;
  }

  /* Daemon State Refresh */
  async function refreshDaemonStatus() {
    try {
      const status = await apiRequest("GET", "/api/v1/status");
      const previousVaultStatus = state.vaultStatus;
      if (!applyStatusFields(status)) {
        return;
      }

      if (!state.unlocked && state.vaultStatus !== "checking" &&
          state.vaultStatus !== previousVaultStatus) {
        setGateTab(state.vaultStatus === "missing" ? "create" : "unlock");
      }

      renderTopRibbon();
      renderMeshModalList();
      renderLocalAccountFooter();
      renderVaultStageVisibility();
      updateSecurityInspector();
      updateGateHandlePreview();

      if (state.unlocked) {
        if (state.gateRelayPollTimer) {
          window.clearTimeout(state.gateRelayPollTimer);
          state.gateRelayPollTimer = null;
        }
        ensureEventStream();
        void refreshNetwork();
        await Promise.all([refreshContacts(), refreshSpaces(), refreshDmUnreadCounts()]);
      } else {
        if (state.peerCount === 0 && !state.gateRelayPollTimer) {
          const tries = state.gateRelayPollCount || 0;
          if (tries < 10) {
            state.gateRelayPollCount = tries + 1;
            state.gateRelayPollTimer = window.setTimeout(() => {
              state.gateRelayPollTimer = null;
              if (!state.unlocked && state.peerCount === 0) {
                refreshDaemonStatus();
              }
            }, 750);
          }
        }
      }
    } catch (err) {
      if (["browser_access_required", "vault_session_changed"].includes(err?.message)) {
        return;
      }
      if (err && err.status === 401) {
        showToast("Loopback IPC requires capability authentication.", "error");
        openModal("modal-capability");
      } else {
        showToast("Unable to reach local wbgd daemon: " + err.message, "error");
      }
    }
  }

  function applyDmAlerts(snapshot) {
    if (!state.unlocked || !Number.isSafeInteger(snapshot?.revision) || snapshot.revision < 0 ||
        snapshot.revision <= (state.dmAlerts?.revision ?? -1) || !Array.isArray(snapshot.muted_contacts)) {
      return;
    }
    state.dmAlerts = {
      revision: snapshot.revision,
      mutedContacts: new Set(snapshot.muted_contacts),
    };
    for (const id of state.dmAlerts.mutedContacts) closeDmNotification(id);
  }

  async function toggleDmAlerts() {
    const scope = currentScope();
    if (!state.unlocked || scope?.kind !== "dm" || !state.dmAlerts || state.dmAlertUpdate) {
      return;
    }
    const update = {
      contact_id: scope.id,
      muted: !state.dmAlerts.mutedContacts.has(scope.id),
    };
    state.dmAlertUpdate = update;
    renderConversationHeader();
    try {
      const snapshot = await apiRequest("POST", "/api/v1/contacts/dm-alerts", update);
      if (state.dmAlertUpdate === update) {
        applyDmAlerts(snapshot);
      }
    } catch (_err) {
      if (state.dmAlertUpdate === update) {
        showToast("Could not change alerts for this conversation. Try again.", "error");
      }
    } finally {
      if (state.dmAlertUpdate === update) {
        state.dmAlertUpdate = null;
        renderConversationHeader();
      }
    }
  }

  let dmRetentionView = null;
  let dmRetentionUpdate = null;

  function clearDmRetention() {
    state.dmRetention = null;
    dmRetentionUpdate = null;
    renderDmRetention();
  }

  function dmExpiry(raw, contactId) {
    const at = raw.local_expires_at_ms;
    const revision = raw.local_expiry_revision;
    if (!Number.isSafeInteger(at) || at <= 0 || !Number.isFinite(new Date(at).getTime()) ||
        !Number.isSafeInteger(revision) || revision < 0) return null;
    const settings = state.dmRetention;
    // Late history or send responses must not revive an old timer after Off → On.
    if (settings && revision < (settings.since.get(contactId) ?? settings.revision)) return null;
    if (settings && !settings.days.has(contactId) && revision <= settings.revision && at > settings.asOf) return null;
    return { at, revision };
  }

  function applyDmRetention(snapshot) {
    if (!state.unlocked || !Number.isSafeInteger(snapshot?.revision) ||
        snapshot.revision <= (state.dmRetention?.revision ?? -1) ||
        !snapshot.days || typeof snapshot.days !== "object" || Array.isArray(snapshot.days) ||
        !Object.values(snapshot.days).every(days => [1, 7, 30].includes(days))) return;
    const { revision } = snapshot;
    const asOf = Number.isSafeInteger(snapshot.as_of_ms) && snapshot.as_of_ms > 0 ? snapshot.as_of_ms : 0;
    const days = new Map(Object.entries(snapshot.days));
    const since = new Map();
    const previous = state.dmRetention;
    for (const id of days.keys()) {
      // Changing duration keeps timers. A reconnect that skipped updates
      // may hide an Off/On cycle, so rely on the fresh history page then.
      const continuous = previous?.days.has(id) &&
        (!state.missedEvents || revision === previous.revision + 1);
      since.set(id, continuous ? previous.since.get(id) : revision);
    }
    state.dmRetention = { revision, days, since, asOf };
    const removed = new Set();
    const cancel = msg => {
      const expiry = msg?.localExpiry;
      if (!expiry || expiry.revision > revision || expiry.at <= asOf) return;
      if (!days.has(msg.scope_id) || expiry.revision < since.get(msg.scope_id)) {
        msg.localExpiry = null;
        removed.add(msg.message_id);
      }
    };
    for (const [key, messages] of state.messagesByScope) {
      if (key.startsWith("dm:")) messages.forEach(cancel);
    }
    for (const draft of state.composeDrafts.values()) cancel(draft.reply);
    // Avoid rebuilding cards and interrupting playback or an active editor.
    if (removed.size) for (const card of el("message-timeline").children) {
      if (removed.has(card.dataset.messageId)) card.querySelector(".msg-local-expiry")?.remove();
    }
    renderDmRetention();
  }

  function dmDuration(days) {
    return days === 1 ? "1 day" : days + " days";
  }

  function renderDmRetention() {
    const scope = currentScope();
    const account = state.account?.account_id;
    const settings = state.dmRetention;
    const contact = state.unlocked && account && settings && scope?.kind === "dm" && !dmRemoved(scope.id)
      ? contactLabelsById.get(scope.id) : null;
    const panel = el("dm-retention");
    const input = el("dm-retention-days");
    const status = el("dm-retention-status");
    const id = contact?.contact_id;
    const saved = settings?.days.get(id) ?? 0;
    const changedChat = !contact || dmRetentionView?.id !== id || dmRetentionView.account !== account;
    if (changedChat || dmRetentionView.settings !== settings || dmRetentionView.alias !== contact.alias) {
      if (changedChat) panel.open = false;
      status.textContent = !changedChat && dmRetentionView.review
        ? "The conversation or settings changed. Review the new settings before confirming." : "";
      dmRetentionView = contact ? { id, account, settings, alias: contact.alias, review: null } : null;
      input.value = String(saved);
    }
    panel.classList.toggle("hidden", !contact);
    el("dm-retention-summary").textContent = "Auto-delete in this vault · " + (saved ? dmDuration(saved) : "Off");
    const badge = el("conv-dm-retention");
    badge.classList.toggle("hidden", !saved);
    badge.textContent = saved ? "Auto-delete here · " + dmDuration(saved) : "";
    input.disabled = !contact || Boolean(dmRetentionUpdate);
    const view = dmRetentionView;
    if (view?.review && (!panel.open || String(view.review.days) !== input.value)) view.review = null;
    const review = view?.review;
    const button = el("dm-retention-review");
    button.disabled = input.disabled || Boolean(review) || input.value === String(saved) ||
      !["0", "1", "7", "30"].includes(input.value);
    button.setAttribute("aria-expanded", String(Boolean(review)));
    el("dm-retention-confirmation").classList.toggle("hidden", !review);
    el("dm-retention-confirm").disabled = !review;
    const warning = el("dm-retention-warning");
    warning.textContent = "";
    if (!review) return;
    const name = contact.alias + " (" + shortId(id) + ")";
    warning.textContent = review.days
      ? "Auto-delete new messages with " + name + " after " + dmDuration(review.days) + "? " +
        "This permanently deletes them across browsers using this vault, including unread messages, unsent messages and queued edits. " +
        "Deletion runs while unlocked or at the next unlock. No retraction is sent. Other people’s copies, router copies, backups and exports can remain."
      : "Keep new messages with " + name + " and cancel all remaining timers for this DM in this vault? Expired messages will still be removed. Deleted messages cannot be restored.";
    el("dm-retention-confirm").textContent = review.days ? "Confirm auto-delete" : "Turn off";
  }

  function reviewDmRetention() {
    renderDmRetention();
    const view = dmRetentionView;
    if (!view || !el("dm-retention").open || el("dm-retention-review").disabled) return;
    view.review = { account_id: view.account, contact_id: view.id, revision: view.settings.revision,
      days: Number(el("dm-retention-days").value), confirm: true };
    el("dm-retention-status").textContent = "";
    renderDmRetention();
    el("dm-retention-cancel").focus();
  }

  function cancelDmRetentionReview() {
    if (!dmRetentionView) return;
    dmRetentionView.review = null;
    el("dm-retention-days").value = String(dmRetentionView.settings.days.get(dmRetentionView.id) ?? 0);
    renderDmRetention();
  }

  async function confirmDmRetention() {
    renderDmRetention();
    const request = dmRetentionView?.review;
    if (!request || dmRetentionUpdate || activeModal || document.hidden) return;
    dmRetentionUpdate = request;
    cancelDmRetentionReview();
    const status = el("dm-retention-status");
    status.textContent = "Saving…";
    let feedback = "Could not confirm the change. Recheck this DM before trying again.";
    try {
      const result = await apiRequest("POST", "/api/v1/contacts/dm-retention", request);
      if (dmRetentionUpdate !== request) return;
      applyDmRetention(result);
      const latest = state.dmRetention;
      if (latest.revision > request.revision) {
        feedback = (latest.days.get(request.contact_id) ?? 0) !== request.days
          ? "Settings changed elsewhere. Review the current setting."
          : request.days ? "Auto-delete saved for new messages." : "Auto-delete is off. Remaining timers were cancelled.";
      }
    } catch (err) {
      if (dmRetentionUpdate === request && err.status === 409) {
        feedback = "Settings changed elsewhere. Review the current setting.";
        await refreshContacts(false).catch(() => { feedback = "Settings changed. Reconnect to refresh them."; });
      }
    } finally {
      if (dmRetentionUpdate === request) {
        dmRetentionUpdate = null;
        renderDmRetention();
        if (dmRetentionView?.id === request.contact_id) status.textContent = feedback;
      }
    }
  }

  function dmBlocked(contactId) {
    return state.dmBlocks?.blockedContacts.has(contactId) === true || dmRemoved(contactId);
  }

  function dmRemoved(contactId) {
    return state.dmBlocks?.removedContacts.has(contactId) === true;
  }

  function hideRemovedContacts() {
    state.contacts = state.contacts.filter(contact => !dmRemoved(contact.contact_id));
    refreshContactNames();
    const evicted = new Set();
    for (const [key, entry] of state.decryptedMediaCache) {
      for (const [messageId, contactId] of entry.pagedSources || []) {
        if (dmRemoved(contactId)) {
          entry.pagedSources.delete(messageId);
          evicted.add(key);
        }
      }
    }
    for (const id of state.dmBlocks.removedContacts.keys()) {
      const key = scopeKey("dm", id);
      for (const msg of state.messagesByScope.get(key) || []) {
        for (const attachment of msg.attachments) evicted.add(attachmentKey(attachment));
      }
      state.messagesByScope.delete(key);
      state.dmUnreadCounts.delete(id);
      closeDmNotification(id);
    }
    evictUnreferencedMedia(evicted);
    updateDocumentTitleBadge();
    renderSpaceRail();
    renderSidebar();
    renderInspectorMembersPane();
    if (dmRemoved(state.activeContactId)) {
      state.activeContactId = null;
      state.dmHistory = null;
      if (state.navMode === "dm") {
        state.messageEdit = null;
        state.openEmojiPickerMsgId = null;
        if (el("modal-vault").classList.contains("hidden")) closeModals();
        renderComposeStaging();
        renderTimeline();
        renderConversationHeader();
        renderTypingIndicatorBar();
        updateSecurityInspector();
        if (phoneLayout?.matches) showPhonePane("list");
      }
    }
    if (attachmentShare || dmRemoved(el("verify-contact-form").dataset.contactId)) closeModals();
    if (!el("modal-search").classList.contains("hidden")) openSearchModal();
  }

  function applyDmBlocks(snapshot) {
    if (!state.unlocked || !Number.isSafeInteger(snapshot?.revision) ||
        snapshot.revision <= (state.dmBlocks?.revision ?? -1) ||
        !Array.isArray(snapshot.blocked_contacts) ||
        !snapshot.blocked_contacts.every(id => typeof id === "string" && id)) return;
    const scope = currentScope();
    const previous = state.dmBlocks;
    const changed = id => dmBlocked(id) !== Boolean(previous?.blockedContacts.has(id));
    const removedContacts = new Map(Object.entries(snapshot.removed_contacts ?? {}));
    const restored = previous && [...previous.removedContacts.keys()].some(id => !removedContacts.has(id));
    const removed = [...removedContacts.keys()].some(id => !previous?.removedContacts.has(id));
    state.dmBlocks = { revision: snapshot.revision, blockedContacts: new Set(snapshot.blocked_contacts), removedContacts };
    if ((removed || restored) && el("dm-storage-scope").value !== "current") clearDmStorageEstimate();
    if (removed) hideRemovedContacts();
    refreshWarningContacts();
    if (removed || restored) renderRemovedContacts();
    for (const id of state.dmBlocks.blockedContacts) {
      closeDmNotification(id);
      clearSenderTyping("dm", id, id);
    }
    renderDmBlockControls();
    renderVerificationPolicy();
    if (scope?.kind === "dm" && changed(scope.id)) {
      // Keep local players and unsent edits intact when the block list changes.
      for (const retry of el("message-timeline").querySelectorAll("[data-dm-retry]")) {
        retry.classList.toggle("hidden", dmBlocked(scope.id));
      }
    }
    if (dmBlocked(state.sharedVideoActivity?.contactId)) clearSharedVideoActivity();
    const watch = state.watchSession;
    if (watch?.allowSync && changed(watch.contactId)) {
      if (dmBlocked(watch.contactId)) stopWatchSync(watch, false);
      setWatchControls("Playback controls are local.");
    }
    if (youtubeReview?.watch && changed(youtubeReview.watch.contactId)) {
      if (dmBlocked(youtubeReview.watch.contactId)) stopYouTubeWatch(youtubeReview, false);
      updateYouTubeWatchControls(youtubeReview, "Playback controls are local.");
    }
    if (pendingDmsView) refreshPendingDms();
    return restored;
  }

  function dmBlockContact() {
    const scope = currentScope();
    return state.unlocked && state.dmBlocks && scope?.kind === "dm"
      ? state.contacts.find(contact => contact.contact_id === scope.id) : null;
  }

  function renderDmBlockControls() {
    const contact = dmBlockContact();
    renderOfflineDmControls();
    const id = contact?.contact_id;
    const blocked = dmBlocked(id);
    const panel = el("dm-block-panel");
    panel.classList.toggle("hidden", !contact);
    if (!contact || state.dmBlockPrompt?.contact_id !== id ||
        (state.dmBlockPrompt.removed ? !blocked : state.dmBlockPrompt.blocked === blocked)) {
      state.dmBlockPrompt = null;
    }
    const removing = state.dmBlockPrompt?.removed === true;
    const prompt = state.dmBlockPrompt && !removing;
    const toggle = el("btn-toggle-dm-block");
    toggle.disabled = !contact || Boolean(state.dmBlockUpdate);
    toggle.textContent = blocked ? "Unblock DMs" : "Block DMs";
    toggle.className = "btn btn-sm " + (blocked ? "btn-secondary" : "btn-danger-outline");
    toggle.setAttribute("aria-expanded", String(Boolean(prompt)));
    el("dm-block-confirmation").classList.toggle("hidden", !prompt);
    const confirm = el("dm-block-confirm");
    confirm.disabled = !prompt;
    confirm.textContent = blocked ? "Confirm unblock" : "Confirm block";
    confirm.className = "btn btn-sm " + (blocked ? "btn-primary" : "btn-danger");
    const warning = el("dm-block-warning");
    warning.textContent = "";
    if (prompt) {
      const name = contact.alias + " (" + shortId(id) + ")";
      warning.textContent = (blocked
        ? `Resume DMs and direct calls with ${name}? Queued sends will resume. Discarded messages cannot be recovered. `
        : `Block DMs and direct calls with ${name}? Incoming DMs processed while blocked are permanently discarded. Queued sends pause until you unblock. `) +
        "Delayed messages or messages already in transit may still arrive. History and shared spaces are unchanged.";
    }
    el("dm-block-status").textContent = !contact ? "" : state.dmBlockUpdate?.contact_id === id ?
      "Saving…" : blocked ? "DMs and direct calls are blocked. Queued sends are paused." : "";
    const remove = el("btn-remove-contact");
    remove.classList.toggle("hidden", !blocked || Boolean(prompt));
    remove.disabled = !blocked || Boolean(state.dmBlockUpdate);
    remove.setAttribute("aria-expanded", String(removing));
    el("dm-remove-confirmation").classList.toggle("hidden", !removing);
    el("dm-remove-confirm").disabled = !removing;
    el("dm-remove-warning").textContent = removing ?
      `Remove ${contact.alias} (${shortId(id)}) from contacts? Your saved history, keys, pending messages and shared spaces stay intact. Restore in Account and Vault → Removed contacts. DMs stay blocked until you unblock them.` : "";
  }

  function cancelDmBlockPrompt() {
    state.dmBlockPrompt = null;
    renderDmBlockControls();
  }

  function toggleDmBlockPrompt(removing = false) {
    const contact = dmBlockContact();
    if (!contact || state.dmBlockUpdate) return;
    const id = contact.contact_id;
    if (removing && !dmBlocked(id)) return;
    state.dmBlockPrompt = state.dmBlockPrompt && Boolean(state.dmBlockPrompt.removed) === removing
      ? null : removing ? { contact_id: id, removed: true } : { contact_id: id, blocked: !dmBlocked(id) };
    renderDmBlockControls();
    const target = removing ? "btn-remove-contact" : "btn-toggle-dm-block";
    const cancel = removing ? "dm-remove-cancel" : "dm-block-cancel";
    el(state.dmBlockPrompt ? cancel : target).focus();
  }

  async function confirmDmBlock() {
    const update = state.dmBlockPrompt;
    if (!update || update.removed || state.dmBlockUpdate || dmBlockContact()?.contact_id !== update.contact_id ||
        dmBlocked(update.contact_id) === update.blocked) return;
    state.dmBlockUpdate = update;
    cancelDmBlockPrompt();
    let failed = false;
    try {
      const snapshot = await apiRequest("POST", "/api/v1/contacts/dm-blocks", update);
      if (state.dmBlockUpdate === update) applyDmBlocks(snapshot);
    } catch (_err) {
      failed = true;
    } finally {
      if (state.dmBlockUpdate === update) {
        state.dmBlockUpdate = null;
        renderDmBlockControls();
        renderRemovedContacts();
        if (dmBlockContact()?.contact_id === update.contact_id) {
          if (failed && dmBlocked(update.contact_id) !== update.blocked) {
            el("dm-block-status").textContent = "Could not confirm the change. Check your connection and try again.";
          } else if (!dmBlocked(update.contact_id) && !update.blocked) {
            el("dm-block-status").textContent = "DMs unblocked. Queued sends can resume.";
          }
        }
      }
    }
  }

  function renderRemovedContacts() {
    const panel = el("removed-contacts");
    const list = el("removed-contacts-list");
    const contacts = state.dmBlocks?.removedContacts;
    panel.classList.toggle("hidden", !contacts?.size);
    if (!contacts?.size) panel.open = false;
    list.replaceChildren();
    el("removed-contacts-status").textContent = "";
    if (!contacts?.size || el("modal-vault").classList.contains("hidden")) return;
    for (const [id, alias] of contacts) {
      const row = makeEl("li");
      const identity = makeEl("details");
      const summary = makeEl("summary");
      summary.appendChild(makeEl("bdi", "", alias));
      summary.appendChild(makeEl("code", "", " · " + shortId(id)));
      identity.appendChild(summary);
      identity.appendChild(makeEl("code", "code-break", id));
      row.appendChild(identity);
      const restore = makeEl("button", "btn btn-xs btn-secondary", "Restore");
      restore.type = "button";
      restore.disabled = Boolean(state.dmBlockUpdate);
      restore.setAttribute("aria-label", "Restore " + alias + " " + shortId(id));
      restore.addEventListener("click", () => {
        if (list.contains(restore)) return changeContactRemoval({ contact_id: id, removed: false });
      });
      row.appendChild(restore);
      list.appendChild(row);
    }
  }

  async function changeContactRemoval(update) {
    if (!state.unlocked || state.dmBlockUpdate || !update) return;
    const { contact_id: id, removed } = update;
    if (removed ? update !== state.dmBlockPrompt || dmBlockContact()?.contact_id !== id || !dmBlocked(id)
      : !dmRemoved(id)) return;
    state.dmBlockUpdate = update;
    cancelDmBlockPrompt();
    renderRemovedContacts();
    let error = "";
    try {
      const snapshot = await apiRequest("POST", "/api/v1/contacts/removal", update);
      if (state.dmBlockUpdate !== update) return;
      const restored = applyDmBlocks(snapshot);
      if (restored || (!removed && !dmRemoved(id) && !state.contacts.some(c => c.contact_id === id))) {
        await refreshContacts(false);
      }
      if (state.dmBlockUpdate !== update) return;
      if (dmRemoved(id) === removed) {
        showToast(removed ? "Contact removed. Restore in Account and Vault." :
          "Contact restored. DMs are still blocked.", "success");
      }
    } catch (_err) {
      error = removed ? "Could not confirm removal. Check the contact list before retrying." :
        "Could not confirm restoration. Check the contact list before retrying.";
    } finally {
      if (state.dmBlockUpdate === update) {
        state.dmBlockUpdate = null;
        renderDmBlockControls();
        renderRemovedContacts();
        if (error && removed && dmBlockContact()?.contact_id === id) el("dm-block-status").textContent = error;
        if (error && !removed) {
          if (dmRemoved(id)) el("removed-contacts-status").textContent = error;
          else showToast("Contact restored. Reopen the app to refresh the list.", "info");
        }
      }
    }
  }

  function applyRelayCopyGoals(snapshot) {
    if (!state.unlocked || !Number.isSafeInteger(snapshot?.revision) ||
        snapshot.revision <= (state.relayCopyGoals?.revision ?? -1) ||
        !snapshot.goals || typeof snapshot.goals !== "object") return;
    const previous = state.relayCopyGoals;
    state.relayCopyGoals = { revision: snapshot.revision, goals: new Map(Object.entries(snapshot.goals)) };
    if (el("dm-storage-scope").value === "goals") clearDmStorageEstimate();
    renderRelayCopyGoal();
    if (previous && state.relayCopyReports.size) {
      renderTimeline();
      renderThreadDrawer();
    }
  }

  function renderRelayCopyGoal() {
    const form = el("dm-relay-copy-form");
    const input = el("dm-relay-copy-goal");
    const scope = currentScope();
    const id = state.unlocked && scope?.kind === "dm" && state.relayCopyGoals ? scope.id : "";
    el("dm-relay-copy-controls").classList.toggle("hidden", !id);
    const value = id ? String(state.relayCopyGoals.goals.get(id) || 0) : "";
    if (form.dataset.contactId !== id || form.dataset.savedCopies !== value) {
      if (form.dataset.contactId !== id) resetDmStorageEstimate();
      else clearDmStorageEstimate();
      form.dataset.contactId = id;
      form.dataset.savedCopies = value;
      input.value = value;
      el("dm-relay-copy-feedback").textContent = "";
    }
    input.disabled = !id || Boolean(state.relayGoalUpdate);
    el("dm-relay-copy-save").disabled = input.disabled;
    el("dm-storage-estimate").disabled = input.disabled || Boolean(dmEstimateRequest);
    el("dm-storage-reserve").disabled = input.disabled;
    el("dm-storage-scope").disabled = input.disabled;
    el("dm-storage-fallback").disabled = input.disabled || el("dm-storage-scope").value !== "goals";
  }

  let dmEstimateRequest = null;

  function dmEstimateIncludes(contactId) {
    return contactId === state.activeContactId || (el("dm-storage-scope").value !== "current" && !dmRemoved(contactId));
  }

  function resetDmStorageEstimate() {
    el("dm-storage-scope").value = "current";
    el("dm-storage-reserve").value = "10";
    el("dm-storage-fallback").value = "1";
    clearDmStorageEstimate();
  }

  function clearDmStorageEstimate() {
    dmEstimateRequest = null;
    el("dm-storage-result").replaceChildren();
    const scope = el("dm-storage-scope").value;
    const all = scope !== "current";
    const byGoals = scope === "goals";
    el("dm-storage-fallback-row").classList.toggle("hidden", !byGoals);
    el("dm-storage-fallback").disabled = !byGoals || el("dm-relay-copy-goal").disabled;
    el("dm-storage-count-help").classList.toggle("hidden", byGoals);
    el("dm-storage-goals-help").classList.toggle("hidden", !byGoals);
    el("dm-storage-all-help").classList.toggle("hidden", !all);
    const button = el("dm-storage-estimate");
    button.textContent = all ? "Estimate all DMs" : "Estimate this DM";
    button.disabled = el("dm-relay-copy-goal").disabled;
  }

  function validDmDiskEstimate(disk, replicas, copies, percent) {
    if (!disk) return false;
    const { page_bytes: page, chunk_rows: rows, database_bytes: db, overhead_bytes: overhead,
      reserve_bytes: reserve, total_bytes: total, local_store: local } = disk;
    const bytes = n => Number.isSafeInteger(n) && n >= 0;
    if (![page, rows, db, overhead, reserve, total].every(bytes) ||
        page < 512 || page > 65536 || (page & (page - 1)) !== 0 ||
        rows < copies || rows > copies * 1024 || (db === 0) !== (copies === 0) ||
        db % page !== 0 || db !== replicas + overhead || !Number.isSafeInteger(db * percent) ||
        Math.ceil(db * percent / 100) !== reserve || total !== db + reserve) return false;
    if (local === null) return true;
    return local && [local.database_bytes, local.reusable_bytes, local.payload_bytes].every(bytes) &&
      local.database_bytes % page === 0 && local.reusable_bytes % page === 0 &&
      local.payload_bytes <= local.database_bytes - local.reusable_bytes;
  }

  function estimateSize(bytes) {
    if (bytes >= 1024 ** 4) return (bytes / 1024 ** 4).toFixed(2) + " TiB";
    if (bytes >= 1024 ** 3) return (bytes / 1024 ** 3).toFixed(2) + " GiB";
    return formatByteSize(bytes);
  }

  function renderDmDiskEstimate(result, disk, replicas, percent) {
    const breakdown = makeEl("dl", "estimate-breakdown");
    for (const [label, bytes] of [
      ["Encrypted copies", replicas],
      ["Database overhead", disk.overhead_bytes],
      ["Reserve (" + percent + "%)", disk.reserve_bytes],
    ]) {
      breakdown.appendChild(makeEl("dt", "", label));
      breakdown.appendChild(makeEl("dd", "", estimateSize(bytes)));
    }
    result.appendChild(breakdown);
    result.appendChild(makeEl("div", "", "Assumes compact storage on each router. Actual disk use can vary."));
  }

  async function estimateDmStorage(event) {
    event.preventDefault();
    const scope = currentScope();
    const selection = el("dm-storage-scope").value;
    if (!["current", "all", "goals"].includes(selection)) return;
    const all = selection !== "current";
    const byGoals = selection === "goals";
    const goal = el(byGoals ? "dm-storage-fallback" : "dm-relay-copy-goal");
    const reserve = el("dm-storage-reserve");
    if (dmEstimateRequest || !state.unlocked || !state.relayCopyGoals || state.relayGoalUpdate ||
        scope?.kind !== "dm" || scope.id !== el("dm-relay-copy-form").dataset.contactId) return;
    const result = el("dm-storage-result");
    const status = text => result.replaceChildren(makeEl("span", "", text));
    const copies = Number(goal.value);
    const percent = Number(reserve.value);
    if (!/^\d{1,2}$/.test(goal.value) || copies < 1 || copies > 32) {
      return status(byGoals ? "Choose 1 to 32 copies for DMs without a saved goal." :
        "Enter a goal from 1 to 32 above. You can estimate without saving.");
    }
    if (!/^\d{1,3}$/.test(reserve.value) || percent > 100) {
      return status("Choose a whole reserve percentage from 0 to 100.");
    }
    const request = dmEstimateRequest = { copies, reserve_percent: percent, include_disk: true };
    if (byGoals) request.use_saved_goals = true;
    const session = state.mediaSession;
    const current = () => dmEstimateRequest === request && state.unlocked && state.mediaSession === session &&
      state.navMode === "dm" && state.activeContactId === scope.id && el("dm-storage-scope").value === selection &&
      Number(goal.value) === copies && Number(reserve.value) === percent;
    el("dm-storage-estimate").disabled = true;
    status("Estimating from local attachments…");
    try {
      const path = all ? "/api/v1/dms/storage-estimate" : "/api/v1/dms/" + encodeURIComponent(scope.id) + "/storage-estimate";
      const data = await apiRequest("POST", path, request);
      if (!current()) return;
      const { references, unique_files: files, plaintext_bytes: plain, encryption_bytes: tags,
        ciphertext_bytes: encrypted, replica_bytes: replicas, reserve_bytes: extra, total_bytes: total } = data;
      const { saved_goal_references: withGoal, planned_copies: planned, disk } = data;
      const maxCopyBytes = 64 * 1024 * 1024;
      const validCopies = byGoals
        ? data.copies === undefined && data.fallback_copies === copies &&
          Number.isSafeInteger(withGoal) && withGoal >= 0 && withGoal <= references &&
          Number.isSafeInteger(planned) && planned >= files && planned <= files * 32 &&
          replicas >= encrypted && replicas <= encrypted * 32 && replicas <= planned * maxCopyBytes &&
          (files !== 1 || replicas === encrypted * planned) &&
          (withGoal > 0 || (planned === files * copies && replicas === encrypted * copies))
        : data.copies === copies && encrypted * copies === replicas;
      if (!validCopies || data.reserve_percent !== percent || typeof data.truncated !== "boolean" ||
          ![references, files, plain, tags, encrypted, replicas, extra, total].every(n => Number.isSafeInteger(n) && n >= 0) ||
          files > references || references > 4096 || (data.truncated && references !== 4096) ||
          (!files && references) || encrypted > files * maxCopyBytes || plain + tags !== encrypted ||
          Math.ceil(replicas * percent / 100) !== extra || replicas + extra !== total ||
          (disk !== undefined && !validDmDiskEstimate(disk, replicas, byGoals ? planned : copies * files, percent))) {
        return status("Incomplete estimate. Try again.");
      }
      result.replaceChildren();
      if (data.truncated) result.appendChild(makeEl("strong", "estimate-warning",
        "Partial estimate · Only the newest 4,096 attachment references are included."));
      const count = byGoals ? planned : copies;
      const scopeName = !all ? "This DM" : data.truncated ? "Latest DM attachments" : "All saved DMs";
      result.appendChild(makeEl("strong", "", scopeName + " · " +
        (disk ? estimateSize(disk.total_bytes) + " estimated on disk" : "Disk estimate unavailable")));
      if (disk) renderDmDiskEstimate(result, disk, replicas, percent);
      result.appendChild(makeEl("div", "estimate-copy-budget",
        "Without database overhead · " + estimateSize(total) + " total for " + count +
        (byGoals ? " planned" : "") + (count === 1 ? " copy" : " copies") +
        (byGoals ? "" : " per file") + (disk ? " at the same reserve rate." : " with " + percent + "% reserve.")));
      result.appendChild(makeEl("div", "", files + (files === 1 ? " distinct file" : " distinct files") +
        " across " + references + (references === 1 ? " attachment." : " attachments.")));
      if (byGoals) result.appendChild(makeEl("div", "", "Saved goals apply to " + withGoal +
        " of " + references + (references === 1 ? " attachment." : " attachments.") +
        (withGoal < references ? " The rest use " + copies + (copies === 1 ? " copy." : " copies.") : "")));
      result.appendChild(makeEl("div", "", estimateSize(plain) + " of files + " + estimateSize(tags) +
        " of encryption tags before replication."));
      if (disk) {
        const local = disk.local_store;
        result.appendChild(makeEl("strong", "estimate-local", "Local media database · whole profile"));
        result.appendChild(makeEl("div", "", local
          ? estimateSize(local.database_bytes) + " currently allocated, including " +
            estimateSize(local.payload_bytes) + " of media and " + estimateSize(local.reusable_bytes) +
            " reusable inside the database."
          : "Local measurements unavailable."));
      }
    } catch (err) {
      if (current()) status(err.status === 400 && byGoals ? "Cannot estimate saved goals. Check for updates or use one count for all saved DMs." :
        err.status === 400 ? "Could not estimate attachment sizes. Check for updates." :
        "Estimate unavailable. Check that Wobbegong is up to date and try again.");
    } finally {
      if (dmEstimateRequest === request) {
        dmEstimateRequest = null;
        el("dm-storage-estimate").disabled = goal.disabled;
      }
    }
  }

  async function saveRelayCopyGoal(event) {
    event.preventDefault();
    const scope = currentScope();
    const form = el("dm-relay-copy-form");
    if (!state.unlocked || scope?.kind !== "dm" || scope.id !== form.dataset.contactId ||
        !state.relayCopyGoals || state.relayGoalUpdate) return;
    const feedback = el("dm-relay-copy-feedback");
    const value = el("dm-relay-copy-goal").value.trim();
    if (!/^\d{1,2}$/.test(value) || Number(value) > 32) {
      feedback.textContent = "Choose a whole number from 0 to 32.";
      return;
    }
    const update = { contact_id: scope.id, copies: Number(value) };
    clearDmStorageEstimate();
    state.relayGoalUpdate = update;
    renderRelayCopyGoal();
    feedback.textContent = "Saving…";
    try {
      const result = await apiRequest("POST", "/api/v1/contacts/relay-copy-goal", update);
      if (state.relayGoalUpdate !== update) return;
      applyRelayCopyGoals(result);
      if (form.dataset.contactId === scope.id) {
        feedback.textContent = update.copies ? "Saved. Check a file to see its reported copies." : "Copy goal turned off.";
      }
    } catch (_err) {
      if (state.relayGoalUpdate === update && form.dataset.contactId === scope.id) {
        feedback.textContent = "Could not save this goal. Try again.";
      }
    } finally {
      if (state.relayGoalUpdate === update) {
        state.relayGoalUpdate = null;
        renderRelayCopyGoal();
      }
    }
  }

  function applyRelayPlacements(snapshot) {
    if (!state.unlocked || !Number.isSafeInteger(snapshot?.revision) ||
        snapshot.revision <= (state.relayPlacements?.revision ?? -1) ||
        !snapshot.placements || typeof snapshot.placements !== "object") return;
    const groups = snapshot.storage_groups;
    state.relayPlacements = {
      revision: snapshot.revision,
      placements: new Map(Object.entries(snapshot.placements)),
      separate: Array.isArray(snapshot.separate_contacts) && snapshot.separate_contacts.every(id => typeof id === "string")
        ? new Set(snapshot.separate_contacts) : null,
      groups: groups && typeof groups === "object" && !Array.isArray(groups)
        ? new Map(Object.entries(groups).filter(([key, id]) =>
          /^[A-Za-z0-9_-]{43}$/.test(key) && Number.isInteger(id) && id >= 1 && id <= 32))
        : null,
    };
    renderRelayPlacement();
    if (relayRepairView) renderRelayRepairControls(relayRepairView);
    refreshRelayReportNotes();
  }

  function refreshRelayReportNotes() {
    // Leave open copy pickers, storage estimates and playback intact. The
    // selection and live router set can both change after a check.
    for (const note of document.querySelectorAll(".relay-placement-report")) {
      const report = relayPlacementReports.get(note);
      if (report) {
        renderPlacementReport(note, report.contactId, report.relays);
        report.refreshCoverage?.();
      }
    }
    if (state.watchSession?.relayDetails) renderWatchCopyStatus(state.watchSession);
  }

  function renderRouterGroups(reset = false) {
    const groups = state.relayPlacements?.groups;
    const panel = el("router-groups");
    const picker = el("router-group-key");
    const number = el("router-group-number");
    const feedback = el("router-group-status");
    const button = el("router-group-save");
    panel.classList.toggle("hidden", !groups);
    if (!groups) {
      panel.open = false;
      state.routerGroupView = null;
      picker.replaceChildren();
      picker.value = number.value = feedback.textContent = "";
      button.disabled = true;
      return;
    }
    const choices = new Map();
    for (const spec of state.relayConnections?.restore_targets || []) {
      const key = spec.split("#")[1];
      if (/^[A-Za-z0-9_-]{43}$/.test(key) && !choices.has(key)) choices.set(key, relayDisplayName(spec));
    }
    for (const key of groups.keys()) {
      if (!choices.has(key)) choices.set(key, "Offline · " + shortId(key));
    }
    const view = state.routerGroupView;
    const signature = JSON.stringify([Array.from(choices), Array.from(groups)]);
    if (view?.signature !== signature) {
      const previous = picker.value;
      picker.replaceChildren();
      for (const [key, label] of choices) {
        const suffix = groups.has(key) ? " · Group " + groups.get(key) : " · Ungrouped";
        const option = makeEl("option", "", label + suffix);
        option.value = key;
        picker.appendChild(option);
      }
      picker.value = choices.has(previous) ? previous : choices.keys().next().value || "";
    }
    const key = picker.value;
    const saved = groups.get(key) ?? 0;
    if (reset || view?.key !== key || view?.saved !== saved) {
      number.value = key ? String(saved) : "";
      feedback.textContent = key ? "" : "Connect a router to mark it here.";
    }
    state.routerGroupView = { signature, key, saved };
    picker.disabled = number.disabled = Boolean(state.routerGroupUpdate) || !key;
    button.disabled = picker.disabled || !/^\d{1,2}$/.test(number.value) ||
      Number(number.value) > 32 || Number(number.value) === saved;
  }

  async function saveRouterGroup(event) {
    event.preventDefault();
    renderRouterGroups();
    const groups = state.relayPlacements?.groups;
    if (!groups || !state.unlocked || activeModal !== el("modal-mesh") || el("router-group-save").disabled) return;
    const key = el("router-group-key").value;
    const group = Number(el("router-group-number").value);
    const feedback = el("router-group-status");
    if (group && !groups.has(key) && groups.size >= 128) {
      feedback.textContent = "Clear a group from one of the 128 saved routers first.";
      return;
    }
    const request = { mode: "storage_group", key, group };
    state.routerGroupUpdate = request;
    renderRouterGroups();
    feedback.textContent = "Saving…";
    try {
      const snapshot = await apiRequest("POST", "/api/v1/contacts/relay-placement", request);
      if (state.routerGroupUpdate !== request) return;
      applyRelayPlacements(snapshot);
      feedback.textContent = (state.relayPlacements?.groups?.get(key) ?? 0) === group
        ? (group ? "Storage group saved." : "Storage group cleared.")
        : "Settings changed elsewhere. Review the current groups.";
    } catch (_err) {
      if (state.routerGroupUpdate === request) feedback.textContent = "Could not save. Check the router and try again.";
    } finally {
      if (state.routerGroupUpdate === request) {
        state.routerGroupUpdate = null;
        renderRouterGroups();
      }
    }
  }

  function placementTargets() {
    const targets = new Map();
    for (const spec of relayUploadTargets()) {
      const key = spec.split("#")[1];
      if (/^[A-Za-z0-9_-]{43}$/.test(key) && !targets.has(key)) targets.set(key, spec);
    }
    return targets;
  }

  function placementRequest(draft, targets) {
    const contact_id = draft.id;
    if (draft.mode === "default") return { contact_id, mode: "default" };
    if (draft.mode === "local") return { contact_id, mode: "selected", keys: [] };
    if (draft.mode !== "selected" || !draft.keys.length || draft.keys.length > 32 ||
        draft.keys.some(key => !targets.has(key) && !draft.saved?.includes(key))) return null;
    return { contact_id, mode: "selected", keys: draft.keys.slice() };
  }

  function renderRelayPlacement() {
    renderRouterGroups();
    const scope = currentScope();
    const id = state.unlocked && scope?.kind === "dm" && state.relayPlacements ? scope.id : "";
    const panel = el("dm-placement");
    const mode = el("dm-placement-mode");
    const choices = el("dm-placement-routers");
    const feedback = el("dm-placement-feedback");
    panel.classList.toggle("hidden", !id);
    let draft = state.placementDraft;
    if (draft?.id !== id) {
      panel.open = false;
      el("dm-separation-status").textContent = "";
    }
    const separation = state.relayPlacements?.separate;
    const toggle = el("dm-separation-toggle");
    const enabled = Boolean(id && separation?.has(id));
    el("dm-separation").classList.toggle("hidden", !id || !separation);
    toggle.disabled = !id || !separation || Boolean(state.placementUpdate);
    toggle.setAttribute("aria-pressed", String(enabled));
    toggle.textContent = enabled ? "Separate copies · On" : "Separate copies · Off";
    if (!id) {
      state.placementDraft = null;
      choices.replaceChildren();
      mode.value = "default";
      feedback.textContent = "";
      return;
    }
    const saved = state.relayPlacements.placements.get(id);
    // Preserve unsaved ordering across routine status updates and changes in other DMs.
    if (draft?.id !== id || JSON.stringify(saved) !== JSON.stringify(draft.saved)) {
      draft = state.placementDraft = {
        id, saved, keys: saved?.slice() || [], mode: !saved ? "default" : saved.length ? "selected" : "local",
      };
      feedback.textContent = "";
    }
    mode.value = draft.mode;
    mode.disabled = Boolean(state.placementUpdate);
    el("dm-placement-options").classList.toggle("hidden", draft.mode !== "selected");
    el("dm-placement-local").classList.toggle("hidden", draft.mode !== "local");
    const targets = placementTargets();
    const request = placementRequest(draft, targets);
    el("dm-placement-save").disabled = mode.disabled || !request || JSON.stringify(request.keys) === JSON.stringify(saved);
    const groups = state.relayPlacements.groups;
    const view = JSON.stringify([draft.mode, draft.keys, Array.from(targets), mode.disabled, Array.from(groups || [])]);
    if (draft.view === view) return;
    draft.view = view;
    const focused = choices.contains(document.activeElement) && document.activeElement?.value;
    choices.replaceChildren();
    const keys = new Set([...(saved || []), ...targets.keys(), ...draft.keys]);
    if (!keys.size) choices.appendChild(makeEl("p", "muted-note", "Connect a router that allows media uploads to choose it here."));
    for (const key of keys) {
      const rank = draft.keys.indexOf(key);
      const name = targets.has(key) ? relayDisplayName(targets.get(key)) : "Unavailable · " + shortId(key);
      const row = makeEl("label", "checkbox-row");
      const box = makeEl("input");
      box.type = "checkbox";
      box.value = key;
      box.checked = rank !== -1;
      box.disabled = mode.disabled || (!box.checked && draft.keys.length >= 32);
      box.addEventListener("change", () => {
        if (state.placementDraft !== draft || state.placementUpdate || !choices.contains(box)) return;
        if (!box.checked) draft.keys = draft.keys.filter(k => k !== key);
        else if (draft.keys.length < 32 && !draft.keys.includes(key) &&
            (saved?.includes(key) || placementTargets().has(key))) draft.keys.push(key);
        feedback.textContent = "";
        renderRelayPlacement();
      });
      row.appendChild(box);
      const group = groups?.get(key);
      row.appendChild(makeEl("span", "", (box.checked ? (rank + 1) + ". " : "") + name + (group ? " · Group " + group : "")));
      choices.appendChild(row);
      if (focused === key) box.focus({ preventScroll: true });
    }
    if (!request && draft.keys.length) {
      choices.appendChild(makeEl("p", "muted-note", "A new selection is unavailable. Remove it or reconnect before saving."));
    }
    if (draft.mode === "selected" && sharedStorageGroup(draft.keys)) {
      const warning = makeEl("p", "muted-note", "Two or more selected routers are in the same storage group. Their copies could go offline together.");
      warning.setAttribute("role", "status");
      choices.appendChild(warning);
    }
    if (draft.mode === "selected" && sharedRelayHost(draft.keys.map(key => targets.get(key)))) {
      const warning = makeEl("p", "muted-note", SHARED_RELAY_WARNING);
      warning.setAttribute("role", "status");
      choices.appendChild(warning);
    }
  }

  async function toggleRelaySeparation() {
    const scope = currentScope();
    const placement = state.relayPlacements;
    if (!state.unlocked || state.placementUpdate || !placement?.separate ||
        scope?.kind !== "dm" || state.placementDraft?.id !== scope.id) return;
    const request = { mode: "separate", contact_id: scope.id, enabled: !placement.separate.has(scope.id),
      revision: placement.revision };
    const feedback = el("dm-separation-status");
    const current = () => state.placementUpdate === request && state.placementDraft?.id === scope.id;
    state.placementUpdate = request;
    feedback.textContent = "Saving…";
    renderRelayPlacement();
    try {
      const result = await apiRequest("POST", "/api/v1/contacts/relay-placement", request);
      if (state.placementUpdate !== request) return;
      applyRelayPlacements(result);
      if (current()) feedback.textContent = state.relayPlacements?.separate?.has(scope.id) === request.enabled
        ? "Saved for new files. Existing copies stay where they are."
        : "Settings changed elsewhere. Review the current choice.";
    } catch (err) {
      if (err.status === 409 && state.placementUpdate === request) {
        await refreshContacts(false).catch(() => {});
      }
      if (current()) feedback.textContent = err.status === 409
        ? "Settings changed elsewhere. Review the current choice and try again."
        : "Could not save this choice. Check your connection and try again.";
    } finally {
      if (state.placementUpdate === request) {
        state.placementUpdate = null;
        renderRelayPlacement();
      }
    }
  }

  async function saveRelayPlacement(event) {
    event.preventDefault();
    const draft = state.placementDraft;
    const scope = currentScope();
    if (!draft || !state.unlocked || scope?.kind !== "dm" || scope.id !== draft.id || state.placementUpdate) return;
    const request = placementRequest(draft, placementTargets());
    if (!request || JSON.stringify(request.keys) === JSON.stringify(draft.saved)) return;
    const feedback = el("dm-placement-feedback");
    state.placementUpdate = request;
    renderRelayPlacement();
    feedback.textContent = "Saving…";
    try {
      const result = await apiRequest("POST", "/api/v1/contacts/relay-placement", request);
      if (state.placementUpdate !== request) return;
      applyRelayPlacements(result);
      if (state.placementDraft?.id === draft.id) {
        feedback.textContent = JSON.stringify(state.placementDraft.saved) === JSON.stringify(request.keys)
          ? "Saved for new attachments." : "Settings changed elsewhere. Review the current choices.";
      }
    } catch (_err) {
      if (state.placementUpdate === request && state.placementDraft?.id === draft.id) {
        feedback.textContent = "Could not save. Check router availability and try again.";
      }
    } finally {
      if (state.placementUpdate === request) {
        state.placementUpdate = null;
        renderRelayPlacement();
      }
    }
  }

  async function refreshContacts(selectFirst = true) {
    const session = state.mediaSession;
    const res = await apiRequest("GET", "/api/v1/contacts");
    if (!state.unlocked || state.mediaSession !== session ||
        (state.dmBlocks && (res.dm_blocks?.revision ?? -1) < state.dmBlocks.revision)) {
      return;
    }
    const rawList = choose(Array.isArray(res.contacts), res.contacts, []);
    const previousId = state.activeContactId;
    applyDmAlerts(res.dm_alerts);
    applyDmBlocks(res.dm_blocks);
    state.contacts = rawList.map(normalizeContact).filter(contact => contact && !dmRemoved(contact.contact_id));
    refreshContactNames();
    refreshWarningContacts();
    applyDmRetention(res.dm_retention);
    applyRelayCopyGoals(res.relay_copy_goals);
    applyRelayPlacements(res.relay_placements);
    if (selectFirst && state.navMode === "dm" && !previousId && state.contacts.length > 0) {
      await selectDmContact(state.contacts[0].contact_id, false);
      return;
    }
    renderSidebar();
    renderConversationHeader();
    renderInspectorMembersPane();
    updateSecurityInspector();
  }

  // Keep invitation codes and the daemon's review token in this dialog only.
  let spaceReview = null;
  let spaceRulesView = null;

  function nonemptyText(value) {
    return typeof value === "string" && value.trim().length > 0;
  }

  function setSpaceInvitations(offers) {
    const pending = spaceReview?.offer;
    if (pending && !spaceReview.saving && !offers.some(item => item.space_id === pending.space_id &&
        item.owner_id === pending.owner_id && item.space_name === pending.space_name)) {
      clearSpaceReview("This invitation changed or is no longer available. Review the current list.");
    }
    state.spaceInvitations = offers;
    const count = offers.length;
    const badge = el("space-invitation-count");
    badge.textContent = count ? String(count) : "";
    badge.classList.toggle("hidden", !count);
    const button = el("btn-open-space-modal");
    button.title = "Create or join a Space" + (count ? " · Pending invitations (" + count + ")" : "");
    button.setAttribute("aria-label", button.title);
    el("btn-space-invitations").textContent = count ? "Space invitations (" + count + ")" : "";
    el("btn-space-invitations").classList.toggle("hidden", !count);
    el("space-invitations").classList.toggle("hidden", !count);
    const list = el("space-invitations-list");
    list.replaceChildren();
    for (const offer of offers) {
      const row = makeEl("div", "inline-row space-offer-row");
      const label = makeEl("span");
      const name = makeEl("bdi", "", offer.space_name);
      label.appendChild(name);
      label.appendChild(makeEl("code", "", "Owner · " + shortId(offer.owner_id)));
      const review = makeEl("button", "btn btn-secondary btn-sm", "Review");
      review.type = "button";
      review.setAttribute("aria-label", "Review invitation to " + offer.space_name + " from " + shortId(offer.owner_id));
      review.addEventListener("click", () => {
        if (list.contains(review)) return reviewSpaceJoin(offer);
      });
      row.appendChild(label);
      row.appendChild(review);
      list.appendChild(row);
    }
  }

  function spaceRecordWarning(legacy, owner, conflict = false) {
    if (!legacy && !conflict) return "";
    const risk = conflict
      ? "Joining is blocked, even offline. Another active Space uses this network record. Keep your current Space."
      : "This older Space may share a network record with another Space from the same owner.";
    return risk + " Members could miss updates, including removals. " +
      (owner ? "Create" : "Ask the owner to create") + " a replacement Space with an updated version of Wobbegong.";
  }

  function clearSpaceReview(message = "") {
    spaceReview = null;
    el("join-space-review").classList.add("hidden");
    for (const id of ["join-space-name", "join-space-owner", "join-space-summary"]) el(id).textContent = "";
    el("join-space-rules").replaceChildren();
    displayHouseRules("join-space-house");
    el("join-space-house-agree").checked = false;
    el("join-space-record-warning").textContent = "";
    el("join-space-agree").checked = false;
    el("join-space-accept").disabled = true;
    el("join-space-dismiss").classList.add("hidden");
    el("join-space-code").readOnly = false;
    el("join-space-preview").disabled = false;
    el("join-space-status").textContent = message;
  }

  function clearSpaceDialogs() {
    clearSpaceReview();
    el("create-space-house-text").value = "";
    el("create-space-house").open = false;
    el("create-space-name").value = "";
    displayHouseRules("space-house");
    el("join-space-code").value = "";
    clearSpacePostExport();
    spaceRulesView = null;
    clearSpaceRemoval();
    el("space-rules-name").textContent = "";
    el("space-rules-status").textContent = "";
    el("space-rules-record-warning").textContent = "";
    el("space-rules-list").replaceChildren();
  }

  function displaySpaceRules(list, version, rules) {
    if (!Number.isSafeInteger(version) || version < 1 || !Array.isArray(rules) ||
        !rules.length || !rules.every(nonemptyText)) return false;
    list.replaceChildren(...rules.map(text => makeEl("li", "", text)));
    return true;
  }

  function validHouseRules(text) {
    return nonemptyText(text) && text.trim() === text && new TextEncoder().encode(text).length <= 2048 &&
      !/[\x00-\x09\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/u.test(text);
  }

  function displayHouseRules(id, text) {
    const show = text !== undefined && validHouseRules(text);
    el(id).classList.toggle("hidden", !show);
    el(id + "-text").textContent = show ? text : "";
    return show || text === undefined;
  }

  function agreedToSpaceRules(view) {
    return currentSpaceReview(view) && view.review && !view.conflict && !view.saving &&
      el("join-space-agree").checked && (!view.hasHouseRules || el("join-space-house-agree").checked);
  }

  function currentSpaceReview(view) {
    return view && view === spaceReview && activeModal === el("modal-spaces") && state.unlocked &&
      state.account?.account_id === view.account && state.mediaSession === view.session &&
      el("join-space-code").value.trim() === (view.input.space_invite_code || "");
  }

  async function reviewSpaceJoin(offer) {
    const account = state.account?.account_id;
    if (!state.unlocked || !account || activeModal !== el("modal-spaces") || spaceReview?.saving) return;
    const field = el("join-space-code");
    if (offer) field.value = "";
    clearSpaceReview();
    if (!offer && !field.value.trim()) return;
    const input = offer ? { pending_space_id: offer.space_id } : { space_invite_code: field.value.trim() };
    const view = spaceReview = { input, offer, account, session: state.mediaSession };
    el("join-space-status").textContent = "Checking invitation…";
    el("join-space-preview").disabled = true;
    try {
      const { review, space_name: name, member_count: members, rules, legacy_record, record_conflict,
        house_rules_v1: house, channel_directory_verified: verifiedDirectory } =
        await apiRequest("POST", "/api/v1/spaces/join-review", input);
      if (!currentSpaceReview(view)) return;
      if (review?.account_id !== account || !nonemptyText(review.owner_id) || !nonemptyText(review.space_id) ||
          !nonemptyText(review.package_id) || !Number.isSafeInteger(review.epoch) || review.epoch < 1 ||
          !nonemptyText(name) || !Number.isSafeInteger(members) || members < 1 ||
          (offer && (review.space_id !== offer.space_id || review.owner_id !== offer.owner_id || name !== offer.space_name)) ||
          !displaySpaceRules(el("join-space-rules"), review.rules_version, rules) ||
          !displayHouseRules("join-space-house", house)) {
        return clearSpaceReview("Could not verify this invitation and its rules. Request a fresh invitation.");
      }
      view.review = review;
      view.hasHouseRules = house !== undefined;
      view.conflict = record_conflict === true;
      el("join-space-status").textContent = "";
      el("join-space-name").textContent = name;
      el("join-space-owner").textContent = review.owner_id;
      el("join-space-summary").textContent = members + (members === 1 ? " member" : " members") +
        " · Rules version " + review.rules_version;
      el("join-space-record-warning").textContent = [
        spaceRecordWarning(legacy_record === true, false, view.conflict),
        verifiedDirectory === false ? "Channels will appear after this device receives the owner’s signed directory." : "",
      ].filter(Boolean).join(" ");
      el("join-space-agree").disabled = view.conflict;
      el("join-space-house-agree").disabled = view.conflict || !view.hasHouseRules;
      el("join-space-dismiss").disabled = false;
      el("join-space-dismiss").classList.toggle("hidden", !offer);
      el("join-space-review").classList.remove("hidden");
      el("join-space-title").focus();
    } catch (err) {
      if (currentSpaceReview(view)) clearSpaceReview(spaceJoinError(err));
    }
  }

  function spaceJoinError(err) {
    if (err.code === "member_not_authorized") return "This account is not on the signed member list. Ask the owner to check your access.";
    if (err.code === "space_membership_unavailable") return "Could not read this Space’s membership record. Older Spaces from the same owner can conflict. Ask the owner to check the Space before trying again.";
    if (["request_sender_blocked", "request_limit_reached", "disk_full"].includes(err.code)) return err.message;
    if (err.status === 409) return "The invitation has changed. Review again before joining.";
    if (err.status === 404) return "This invitation is unavailable. Check that Wobbegong is up to date or ask for a new invitation.";
    return "Could not confirm this invitation. Check the code and account, then review again.";
  }

  async function finishSpaceReview(dismiss) {
    const view = spaceReview;
    if (!currentSpaceReview(view) || !view.review || view.saving ||
        (dismiss ? !view.offer : !agreedToSpaceRules(view))) return;
    view.saving = true;
    el("join-space-code").readOnly = true;
    for (const id of ["join-space-agree", "join-space-house-agree", "join-space-accept", "join-space-dismiss"]) el(id).disabled = true;
    const status = el("join-space-status");
    status.textContent = dismiss ? "Dismissing invitation…" : "Joining Space…";
    try {
      const result = await apiRequest("POST", "/api/v1/spaces/" + (dismiss ? "dismiss" : "join"),
        dismiss ? { ...view.input, review: view.review } : { ...view.input, accept: view.review,
          ...(view.hasHouseRules ? { accept_house_rules_v1: true } : {}) });
      if (!state.unlocked || state.account?.account_id !== view.account || state.mediaSession !== view.session) return;
      if (dismiss ? result.dismissed !== true : normalizeSpace(result.space || result)?.space_id !== view.review.space_id) {
        throw new Error("unexpected_space_response");
      }
      await refreshSpaces().catch(() => {});
      if (!currentSpaceReview(view)) return;
      if (dismiss) {
        clearSpaceReview("Invitation dismissed.");
        status.focus();
      } else {
        closeModals();
        if (state.spaces.some(space => space.space_id === view.review.space_id)) {
          await selectSpace(view.review.space_id);
        } else {
          showToast("Joined. Reconnect to refresh your Spaces.", "info");
        }
      }
    } catch (err) {
      if (!currentSpaceReview(view)) return;
      clearSpaceReview(spaceJoinError(err));
      status.focus();
      void refreshSpaces().catch(() => {});
    }
  }

  function clearSpaceRemoval(message = "") {
    if (spaceRulesView) spaceRulesView.review = null;
    el("space-local-removal").classList.add("hidden");
    el("space-remove-target").textContent = "";
    el("space-remove-understood").checked = false;
    el("space-remove-understood").disabled = false;
    el("space-remove-confirm").disabled = true;
    el("space-remove-status").textContent = message;
  }

  function currentSpaceRules(view) {
    return view && view === spaceRulesView && activeModal === el("modal-space-rules") &&
      state.unlocked && state.mediaSession === view.session && state.account?.account_id === view.account &&
      activeSearchSpace()?.space_id === view.id;
  }

  function clearSpacePostExport() {
    spaceRulesView?.exportRequest?.abort();
    if (spaceRulesView) spaceRulesView.exportSelection = null;
    el("space-post-export").classList.add("hidden");
    el("space-export-plain").checked = false;
    el("space-export-plain").disabled = false;
    el("space-export-mine").disabled = true;
    el("space-export-status").textContent = "";
  }

  function canExportSpacePosts(view) {
    if (!currentSpaceRules(view) || view.removing) return false;
    const space = activeSearchSpace();
    if (androidWebView && (!/^space-[0-9a-f]{8}$/.test(view.id) ||
        typeof view.exportSelection !== "string" || !/^[0-9a-f]{64}$/.test(view.exportSelection) ||
        space.owner_id !== view.owner || space.name !== view.name)) return false;
    return view.rulesLoaded && space.epoch === view.epoch && space.members.includes(view.account);
  }

  function spacePostFile({ format, version, posts, omitted_unconfirmed }) {
    const validNumber = n => Number.isSafeInteger(n) && n >= 0;
    if (format !== "wobbegong-space-posts" || version !== 1 || !validNumber(omitted_unconfirmed) ||
        !Array.isArray(posts) || posts.length > 10000) throw new Error("invalid_post_export");
    const encoder = new TextEncoder();
    let remaining = 8 * 1024 * 1024;
    // Build a fresh file so new response fields never silently become public.
    const rows = posts.map(({ created_at_ms, edited_at_ms, text }) => {
      if (!validNumber(created_at_ms) || !(edited_at_ms === null || validNumber(edited_at_ms)) ||
          typeof text !== "string" || text.length > remaining) throw new Error("invalid_post_export");
      remaining -= encoder.encode(text).byteLength;
      if (remaining < 0) throw new Error("invalid_post_export");
      return { created_at_ms, edited_at_ms, text };
    });
    return { format, version, posts: rows, omitted_unconfirmed };
  }

  async function exportSpacePosts(event) {
    const view = spaceRulesView;
    const consent = el("space-export-plain");
    const button = el("space-export-mine");
    if (!canExportSpacePosts(view) || view.exportRequest || !consent.checked || button.disabled) return;
    const status = el("space-export-status");
    if (androidWebView) {
      if (event?.currentTarget !== button || !visibleAndroidTap(event) ||
          !activeModal.contains(button) || consent.disabled) return;
      // Keep this navigation on the user gesture. The native picker locks
      // the vault and requires a fresh review before it can write any text.
      consent.checked = false;
      consent.disabled = button.disabled = true;
      status.textContent = "After choosing a file, unlock Wobbegong and repeat these steps in this Space. If Android asks for confirmation, check the destination before saving.";
      try {
        window.location.assign("/android/space-post-export/" + view.id + "/" + view.exportSelection);
      } catch {
        status.textContent = "Could not open Android’s save dialog. Reopen Space rules and try again.";
      }
      return;
    }
    const request = view.exportRequest = new AbortController();
    consent.disabled = button.disabled = true;
    status.textContent = "Preparing your posts…";
    try {
      const result = await apiRequest("POST", "/api/v1/spaces/" + encodeURIComponent(view.id) + "/export-mine",
        { user_consented: true }, request.signal);
      if (request.signal.aborted || !canExportSpacePosts(view)) return;
      const file = spacePostFile(result);
      const count = file.posts.length;
      if (count) downloadJsonFile(file, "wobbegong-space-posts.json");
      const omitted = file.omitted_unconfirmed;
      status.textContent = (count ? "Download requested for " + count + (count === 1 ? " post." : " posts.") :
        "No eligible posts to download.") + " " + omitted +
        (omitted === 1 ? " unconfirmed post omitted." : " unconfirmed posts omitted.") +
        (count && view.review ? " Check the file before removing this Space." : "");
    } catch (err) {
      if (request.signal.aborted || !canExportSpacePosts(view)) return;
      status.textContent = err.status === 409 ? "Too large to download. The limit is 10,000 posts or 8 MiB of text." :
        [403, 404].includes(err.status) ? "Export unavailable. Check your access to this Space." :
        "Could not prepare your posts. Try again.";
    } finally {
      view.exportRequest = null;
      if (!request.signal.aborted && currentSpaceRules(view)) {
        consent.disabled = false;
        consent.checked = false;
      }
    }
  }

  function matchesSpaceRemoval(view) {
    if (!currentSpaceRules(view) || !view.review) return false;
    const space = activeSearchSpace();
    const review = view.review;
    return nonemptyText(space.owner_id) && space.owner_id !== view.account && space.members.includes(view.account) &&
      review.account_id === view.account && review.owner_id === space.owner_id && review.space_id === view.id &&
      review.space_name === space.name && Number.isSafeInteger(review.epoch) && review.epoch > 0 &&
      review.epoch === space.epoch && review.channel_count === space.channels.length &&
      review.accepted_at_ms === view.accepted;
  }

  async function removeLocalSpace() {
    const view = spaceRulesView;
    if (!matchesSpaceRemoval(view) || view.removing || !el("space-remove-understood").checked ||
        el("space-remove-confirm").disabled) return;
    view.removing = true;
    clearSpacePostExport();
    const revision = state.spaceRemovalRevision;
    el("space-remove-understood").disabled = true;
    el("space-remove-confirm").disabled = true;
    el("space-remove-status").textContent = "Removing from this vault…";
    try {
      const result = await apiRequest("POST", "/api/v1/spaces/" + encodeURIComponent(view.id) + "/remove-local",
        { confirm: true, review: view.review });
      if (!state.unlocked || state.mediaSession !== view.session || state.account?.account_id !== view.account) return;
      if (result.removed !== true || result.space_id !== view.id || !Array.isArray(result.channel_ids) ||
          !result.channel_ids.every(nonemptyText)) throw new Error("invalid_removal");
      // Another browser or the event stream may have already removed this membership.
      if (state.spaceRemovalRevision === revision) applySpaceRemoval(result);
      else if (state.spaces.some(space => space.space_id === view.id)) await refreshSpaces();
    } catch (err) {
      if (!currentSpaceRules(view)) return;
      clearSpaceRemoval(err.status === 409 ? "This Space changed. Reopen Space rules to review it again." :
        "Removal was not confirmed. Check your Spaces before trying again.");
      el("space-remove-status").focus();
      void refreshSpaces().catch(() => {});
    }
  }

  async function openSpaceRules() {
    const space = activeSearchSpace();
    if (!state.unlocked || !space) return;
    openModal("modal-space-rules");
    const view = spaceRulesView = {
      id: space.space_id, epoch: space.epoch, account: state.account?.account_id, session: state.mediaSession,
      owner: space.owner_id, name: space.name,
    };
    el("space-rules-name").textContent = space.name;
    const recordWarning = el("space-rules-record-warning");
    const owner = space.owner_id === view.account;
    recordWarning.textContent = spaceRecordWarning(space.legacy_record, owner);
    const status = el("space-rules-status");
    status.textContent = "Loading rules…";
    try {
      const { rules_version: version, rules, accepted_at_ms: accepted, local_removal: review, legacy_record, export_selection, house_rules_v1: house } =
        await apiRequest("GET", "/api/v1/spaces/" + encodeURIComponent(view.id) + "/rules");
      if (!currentSpaceRules(view)) return;
      if (legacy_record === true && !space.legacy_record) recordWarning.textContent = spaceRecordWarning(true, owner);
      if (!displaySpaceRules(el("space-rules-list"), version, rules) ||
          !displayHouseRules("space-house", house)) throw new Error("invalid_rules");
      const recorded = Number.isSafeInteger(accepted) && accepted > 0 && Number.isFinite(new Date(accepted).getTime());
      status.textContent = "Rules version " + version + (recorded
        ? " · Accepted on " + new Date(accepted).toLocaleString() : " · No acceptance recorded for this version.");
      view.rulesLoaded = true;
      if (androidWebView) view.exportSelection = export_selection;
      if (canExportSpacePosts(view)) {
        if (androidWebView) {
          el("space-export-mine").textContent = "Save my posts in Android";
          el("space-export-status").textContent = "Choose a file first. Wobbegong will lock. Unlock it, reopen this Space’s rules, check the box and tap Save my posts in Android again. Confirm to save a readable copy outside the vault.";
        }
        el("space-post-export").classList.remove("hidden");
      }
      if (!review || (!recorded && accepted !== null)) return;
      view.accepted = accepted;
      view.review = review;
      if (!matchesSpaceRemoval(view)) return clearSpaceRemoval();
      el("space-remove-target").textContent = review.space_name + " · " + review.channel_count +
        (review.channel_count === 1 ? " channel" : " channels");
      el("space-local-removal").classList.remove("hidden");
    } catch {
      if (currentSpaceRules(view)) status.textContent = "Rules unavailable. Check your Space access and try again.";
    }
  }

  async function refreshSpaces(signal) {
    const session = state.mediaSession;
    const account = state.account?.account_id;
    const request = ++state.spaceSnapshotRequest;
    const revision = state.spaceRemovalRevision;
    const res = await apiRequest("GET", "/api/v1/spaces", null, signal);
    if (!state.unlocked || state.mediaSession !== session || state.spaceRemovalRevision !== revision ||
        state.account?.account_id !== account || request !== state.spaceSnapshotRequest) {
      return;
    }
    let rawSpaces = [];
    if (Array.isArray(res.spaces)) {
      rawSpaces = res.spaces;
    } else if (res.space) {
      rawSpaces = [res.space];
    }
    const spaces = rawSpaces.map(normalizeSpace).filter(Boolean);
    const visibleSpaceIds = new Set(spaces.map((space) => space.space_id));
    for (const space of state.spaces) {
      if (!visibleSpaceIds.has(space.space_id)) {
        evictRemovedSpace(space.space_id);
      }
    }
    const previousRole = broadcastRole(state.call.joinedRoomId);
    state.spaces = spaces;
    if (previousRole && previousRole !== broadcastRole(state.call.joinedRoomId)) {
      // A new role requires a fresh join, with all capture stopped.
      void leaveCallRoom();
    } else if (state.call.deckOpen) {
      renderCallDeck();
    }
    setSpaceInvitations(Array.isArray(res.invitations) ? res.invitations.filter(offer =>
      nonemptyText(offer?.space_id) && nonemptyText(offer.space_name) && nonemptyText(offer.owner_id) &&
      !visibleSpaceIds.has(offer.space_id)) : []);
    renderSpaceRail();
    renderSidebar();
    renderConversationHeader();
    renderInspectorMembersPane();
    updateSecurityInspector();
  }

  function applySpaceRemoval(data) {
    if (typeof data.space_id !== "string") return;
    const channelIds = Array.isArray(data.channel_ids) ? data.channel_ids : [];
    if (evictRemovedSpace(data.space_id, channelIds)) showToast("Space removed from this vault.", "info");
    renderSpaceRail();
    renderSidebar();
    renderConversationHeader();
    renderInspectorMembersPane();
    updateSecurityInspector();
  }

  function evictRemovedSpace(spaceId, channelIds = []) {
    if (spaceReview?.review?.space_id === spaceId || spaceReview?.input.pending_space_id === spaceId) {
      clearSpaceReview("This invitation has changed. Ask the owner for a new invitation.");
    }
    const space = state.spaces.find((item) => item.space_id === spaceId);
    const removedChannelIds = new Set([
      ...channelIds,
      ...(space?.channels || []).map((channel) => channel.channel_id),
    ]);
    const evictedAttachmentKeys = new Set();
    state.spaceRemovalRevision += 1;
    state.spaces = state.spaces.filter((item) => item.space_id !== spaceId);
    for (const [key, draft] of state.threadDrafts) {
      if (draft.spaceId === spaceId || removedChannelIds.has(draft.channelId)) {
        state.threadDrafts.delete(key);
      }
    }
    for (const channelId of removedChannelIds) {
      const key = scopeKey("channel", channelId);
      state.channelRemovalRevisions.set(channelId, state.spaceRemovalRevision);
      for (const message of state.messagesByScope.get(key) || []) {
        state.consentedMessageEmbeds.delete(message.message_id);
        for (const attachment of message.attachments) {
          evictedAttachmentKeys.add(attachmentKey(attachment));
        }
      }
      state.messagesByScope.delete(key);
      state.composeDrafts.delete(key);
      state.channelKindsCache.delete(channelId);
      for (const entry of state.typingByScope.get(key)?.values() || []) {
        window.clearTimeout(entry.timer);
      }
      state.typingByScope.delete(key);
      clearUnreadForScope(key);
    }
    state.stagedAttachments = state.stagedAttachments.filter(({ draftScope }) =>
      draftScope?.kind !== "channel" || !removedChannelIds.has(draftScope.id));
    evictUnreferencedMedia(evictedAttachmentKeys);
    const isRemovedRoom = (room) => room === spaceId || removedChannelIds.has(callChannelId(room)) ||
      (typeof room === "string" && room.startsWith("channel-") && removedChannelIds.has(room.slice(8)));
    state.call.activeRooms = state.call.activeRooms.filter((room) => !isRemovedRoom(room.room_id));
    for (const id of state.call.transmitSettings.keys()) {
      if (isRemovedRoom(id)) state.call.transmitSettings.delete(id);
    }
    if (isRemovedRoom(state.call.joinedRoomId)) {
      stopAllCallMedia();
      renderCallDeck();
    }
    const roomInput = el("call-custom-room-input");
    if (isRemovedRoom(roomInput.value.trim())) {
      roomInput.value = "";
    }
    const wasViewing = state.navMode === "space" && state.activeSpaceId === spaceId;
    if (state.activeSpaceId === spaceId) {
      state.activeSpaceId = null;
      state.activeChannelId = null;
      el("space-header-title").textContent = "";
      el("space-epoch-badge").textContent = "";
      el("channels-list").replaceChildren();
    }
    if (wasViewing) {
      closeModals();
      state.navMode = "dm";
      state.activeThreadRootId = null;
      state.messageEdit = null;
      state.openEmojiPickerMsgId = null;
      el("thread-compose-input").value = "";
      if (currentScope()?.kind === "dm" && state.dmHistory?.contactId !== state.activeContactId) {
        void refreshDmHistory(state.activeContactId);
      }
      renderComposeStaging();
      renderTimeline();
      renderThreadDrawer();
      renderTypingIndicatorBar();
    } else if (!el("modal-search").classList.contains("hidden")) {
      const matches = timelineSearchMatches.filter((item) => item.spaceId !== spaceId &&
        !removedChannelIds.has(item.channelId) &&
        (item.scopeKind !== "channel" || !removedChannelIds.has(item.scopeId)));
      if (matches.length !== timelineSearchMatches.length) {
        renderSearchResults(matches);
      }
    }
    return Boolean(space || wasViewing);
  }

  function hasSpaceChannel(channelId) {
    return state.spaces.some((space) => space.channels.some((channel) =>
      channel.channel_id === channelId));
  }

  async function selectDmContact(contactId, showOnPhone = true, anchor = null) {
    if (!state.unlocked || dmRemoved(contactId)) return;
    if ((savedImagePreview && savedImagePreview.search.contactId !== contactId) ||
        [state.watchSession, youtubeReview?.watch].some((watch) => watch && watch.contactId !== contactId)) {
      closeModals();
    }
    state.navMode = "dm";
    state.activeContactId = contactId;
    state.dmHistory = null;
    state.activeThreadRootId = null;
    renderComposeStaging();
    renderSpaceRail();
    renderSidebar();
    renderConversationHeader();
    renderInspectorMembersPane();
    renderThreadDrawer();
    renderTypingIndicatorBar();
    updateSecurityInspector();

    const loading = refreshDmHistory(contactId, { anchor });
    if (showOnPhone) {
      showPhonePane("conversation");
    }
    await loading;
  }

  async function openFirstUnreadDm() {
    const history = state.dmHistory;
    const session = state.mediaSession;
    const isCurrent = () => state.unlocked && state.mediaSession === session &&
      state.dmHistory === history && currentScope()?.kind === "dm";
    if (!isCurrent() || !history || history.loading || history.firstUnreadLoading) {
      return;
    }
    history.firstUnreadLoading = true;
    renderDmHistoryControls(history);
    try {
      const page = await readHistoryPage("GET", "/api/v1/dms/" + encodeURIComponent(history.contactId) + "/first-unread");
      if (!isCurrent()) {
        return;
      }
      if (page.start_message_id === null) {
        showToast("You’re caught up in this conversation.", "info");
        void refreshDmUnreadCounts();
        return;
      }
      const opened = await refreshDmHistory(history.contactId, {
        anchor: page.start_message_id, startAt: true, page,
      });
      if (state.unlocked && state.mediaSession === session && opened &&
          opened === state.dmHistory && viewedScope()?.kind === "dm") {
        focusTimelineMessage(page.start_message_id);
      }
    } catch (_err) {
      if (isCurrent()) {
        showToast("Could not open the first unread message. Try again.", "error");
      }
    } finally {
      history.firstUnreadLoading = false;
      if (isCurrent()) {
        renderDmHistoryControls(history);
      }
    }
  }

  async function refreshDmHistory(contactId, {
    anchor = state.dmHistory?.anchor ?? null,
    startAt = anchor !== null && anchor === state.dmHistory?.anchor && state.dmHistory?.startAt === true,
    before = null,
    page = null,
    preserveScroll = false,
  } = {}) {
    const scope = currentScope();
    if (!state.unlocked || scope?.kind !== "dm" || scope.id !== contactId) {
      return;
    }
    const history = before === null
      ? { contactId, anchor, startAt, messageIds: new Set(), next: null, loading: false, failed: false }
      : state.dmHistory;
    if (!history || history.contactId !== contactId || history.loading ||
        (before !== null && history.next !== before)) {
      return;
    }
    state.dmHistory = history;
    const session = state.mediaSession;
    const isCurrent = () => state.unlocked && state.mediaSession === session && state.dmHistory === history;
    const inConversation = () => state.navMode === "dm" && state.activeContactId === contactId;
    const timeline = el("message-timeline");
    const top = timeline.scrollTop;
    const first = preserveScroll && timeline.scrollHeight - top - timeline.clientHeight > 32
      ? timeline.firstElementChild?.dataset.messageId : null;
    history.loading = true;
    if (before === null) {
      // Pages are replaceable. Keep just the sources of cached URLs so a
      // later explicit deletion can revoke them even while the row is absent.
      const key = scopeKey("dm", contactId);
      for (const message of state.messagesByScope.get(key) || []) {
        for (const attachment of message.attachments) {
          const entry = state.decryptedMediaCache.get(attachmentKey(attachment));
          if (entry) (entry.pagedSources ??= new Map()).set(message.message_id, contactId);
        }
      }
      state.messagesByScope.delete(key);
      renderTimeline();
    } else {
      renderDmHistoryControls(history);
    }
    try {
      const res = page ?? await readHistoryPage(
        "POST",
        "/api/v1/dms/" + encodeURIComponent(contactId) + "/messages",
        before === null && startAt ? { start_at: anchor } : { before, message_id: before === null ? anchor : null }
      );
      if (!isCurrent()) {
        return;
      }
      const messages = choose(Array.isArray(res.messages), res.messages, [])
        .map((m) => normalizeMessage(m, "dm", contactId))
        .filter(Boolean);
      for (const message of messages) history.messageIds.add(message.message_id);
      mergeHistoryPage(messages);
      history.next = res.next_before ?? null;
      history.failed = false;
      history.loading = false;
      if (!inConversation()) {
        return;
      }
      renderCommonsLinkPreview();
      renderTimeline(before !== null);
      if (first && timeline.firstElementChild?.dataset.messageId === first) {
        timeline.scrollTop = top;
      } else if (before === null && startAt) {
        timeline.scrollTop = 0;
      }
      if (before === null && !anchor) {
        await markVisibleConversationRead();
      } else {
        await acknowledgeUnreadDmMessages(contactId, messages);
      }
      return history;
    } catch (err) {
      if (isCurrent()) {
        history.loading = false;
        history.failed = before === null;
        if (inConversation()) {
          renderTimeline();
          showToast(err.status === 404 ? "This saved message could not be opened." :
            "Could not load DM history. Try again.", "error");
        }
      }
    }
  }

  async function acknowledgeUnreadDmMessages(contactId, messages) {
    const myId = state.account && state.account.account_id;
    const history = state.dmHistory;
    const session = state.mediaSession;
    let updated = false;
    for (const msg of messages) {
      const scope = viewedScope();
      if (scope?.kind !== "dm" || scope.id !== contactId || dmBlocked(contactId) ||
          state.dmHistory !== history || state.mediaSession !== session) {
        break;
      }
      const fromPeer = !myId || msg.sender_id !== myId;
      if (
        history?.messageIds.has(msg.message_id) && fromPeer &&
        !msg.deleted &&
        msg.receipt_state !== "ReadByRecipient" &&
        !state.readAckSent.has(msg.message_id)
      ) {
        state.readAckSent.add(msg.message_id);
        try {
          await apiRequest(
            "POST",
            "/api/v1/dms/" + encodeURIComponent(contactId) + "/read",
            { message_id: msg.message_id }
          );
          if (state.mediaSession === session) {
            updated = true;
            const saved = findMessageById(msg.message_id);
            if (saved && saved.receipt_state !== "ReadByRecipient") {
              saved.receipt_state = "ReadByRecipient";
              refreshDmReceipt(saved);
            }
          }
        } catch (_err) {
          if (state.mediaSession === session) {
            state.readAckSent.delete(msg.message_id);
          }
        }
      }
    }
    if (updated && state.mediaSession === session) {
      void refreshDmUnreadCounts();
    }
  }

  async function selectSpace(spaceId) {
    if (state.watchSession || youtubeReview?.watch || savedImagePreview) {
      closeModals();
    }
    state.navMode = "space";
    state.activeSpaceId = spaceId;
    state.activeThreadRootId = null;
    const space = state.spaces.find((s) => s.space_id === spaceId);
    if (space && space.channels.length > 0) {
      const hasCurrent = space.channels.some((c) => c.channel_id === state.activeChannelId);
      if (!hasCurrent) {
        state.activeChannelId = space.channels[0].channel_id;
      }
    } else {
      state.activeChannelId = null;
    }
    renderSpaceRail();
    renderSidebar();
    if (state.activeChannelId) {
      await selectChannel(state.activeChannelId, false);
    } else {
      renderComposeStaging();
      renderThreadDrawer();
      renderInspectorMembersPane();
      renderConversationHeader();
      renderTimeline();
      renderTypingIndicatorBar();
      updateSecurityInspector();
    }
  }

  async function selectChannel(channelId, showOnPhone = true) {
    if (!hasSpaceChannel(channelId)) {
      return;
    }
    if (state.watchSession || youtubeReview?.watch) {
      closeModals();
    }
    state.navMode = "space";
    state.activeChannelId = channelId;
    state.activeThreadRootId = null;
    renderComposeStaging();
    if (viewedScope()) {
      clearUnreadForScope(scopeKey("channel", channelId));
    }

    const space = state.spaces.find((s) => s.space_id === state.activeSpaceId);
    const channel = space && space.channels.find((c) => c.channel_id === channelId);
    if (channel && channel.kind === "voice") {
      if (state.call.joinedRoomId && callChannelId(state.call.joinedRoomId) !== channelId) {
        // Release every capture synchronously. Joining the next channel needs
        // its own action and must never carry a live microphone across.
        void leaveCallRoom();
      }
      state.call.deckOpen = true;
      el("call-custom-room-input").value = state.call.joinedRoomId || channelId;
      renderCallDeck();
    }

    renderSpaceRail();
    renderSidebar();
    renderConversationHeader();
    renderInspectorMembersPane();
    renderThreadDrawer();
    renderTypingIndicatorBar();
    updateSecurityInspector();

    if (showOnPhone) {
      showPhonePane("conversation");
    }

    await refreshChannelHistory(channelId).catch((err) => {
      showToast("Failed loading channel messages: " + err.message, "error");
    });
  }

  async function refreshChannelHistory(channelId, signal) {
    const session = state.mediaSession;
    const revision = state.channelRemovalRevisions.get(channelId);
    const isCurrent = () => state.unlocked && state.mediaSession === session && !signal?.aborted &&
      state.channelRemovalRevisions.get(channelId) === revision && hasSpaceChannel(channelId);
    if (!isCurrent()) {
      return;
    }
    let res;
    try {
      const path = "/api/v1/channels/" + encodeURIComponent(channelId) + "/messages";
      res = await readHistoryPage("GET", path, null, signal);
    } catch (err) {
      if (isCurrent()) {
        throw err;
      }
      return;
    }
    if (!isCurrent()) {
      return;
    }
    mergeHistoryPage((Array.isArray(res.messages) ? res.messages : [])
      .map(item => normalizeMessage(item, "channel", channelId)));
    if (state.navMode === "space" && state.activeChannelId === channelId) {
      renderTimeline();
      renderThreadDrawer();
    }
  }

  /* Real-Time Streaming NDJSON (/api/v1/events) */
  function stopEventStream() {
    if (state.eventReconnectTimer) {
      window.clearTimeout(state.eventReconnectTimer);
      state.eventReconnectTimer = null;
    }
    if (state.eventAbortController) {
      state.eventAbortController.abort();
      state.eventAbortController = null;
    }
    state.streamConnected = false;
    state.missedEvents = false;
    clearRouterInvitationCopy();
    clearSharedVideoActivity();
    refreshRelayReportNotes();
    renderTopRibbon();
  }

  function scheduleEventReconnect() {
    if (!state.unlocked || state.eventReconnectTimer) {
      return;
    }
    const waitMs = state.eventBackoffMs;
    state.eventBackoffMs = Math.min(state.eventBackoffMs * 2, 10000);
    state.eventReconnectTimer = window.setTimeout(() => {
      state.eventReconnectTimer = null;
      if (state.unlocked) {
        ensureEventStream();
      }
    }, waitMs);
  }

  // Resubscription refreshes only the visible DM page. Discard cached
  // matches from other pages and recheck open views against the new page
  // before resuming playback. Keep draft text and independent file grants.
  function resetDmSnapshots() {
    clearLocalMediaInventory();
    invalidateMessageSearch(new Set(timelineSearchMatches
      .filter(item => item.scopeKind === "dm").map(item => item.messageId)));
    const stale = new Set();
    const keys = new Set();
    for (const [key, messages] of state.messagesByScope) {
      if (!key.startsWith("dm:")) continue;
      for (const message of messages) {
        stale.add(message.message_id);
        for (const att of message.attachments) keys.add(attachmentKey(att));
      }
      state.messagesByScope.delete(key);
    }
    if (currentScope()?.kind !== "dm") state.dmHistory = null;
    for (const [key, entry] of state.decryptedMediaCache) {
      if (!entry.pagedSources?.size) continue;
      for (const id of entry.pagedSources.keys()) stale.add(id);
      entry.pagedSources.clear();
      keys.add(key);
    }
    for (const [key, draft] of state.composeDrafts) {
      if (key.startsWith("dm:") && draft.reply) stale.add(draft.reply.message_id);
    }
    for (const entry of state.stagedAttachments) {
      if (entry.source) stale.add(entry.source.messageId);
      if (entry.reusedAttachment) stale.add(entry.reusedAttachment.message_id);
    }
    if (state.watchSession?.allowSync) stale.add(state.watchSession.messageId);
    if (youtubeReview?.watch) stale.add(youtubeReview.watch.messageId);
    if (savedMediaSearch) searchSavedMedia();
    return () => {
      for (const [key, messages] of state.messagesByScope) {
        if (!key.startsWith("dm:")) continue;
        for (const message of messages) {
          if (!message.deleted) stale.delete(message.message_id);
        }
      }
      if (stale.size) clearMessageViews(stale);
      evictUnreferencedMedia(keys);
    };
  }

  function ensureEventStream() {
    if (!state.unlocked || state.eventAbortController) {
      return;
    }
    const controller = new AbortController();
    state.eventAbortController = controller;
    const session = state.mediaSession;
    const current = () => state.eventAbortController === controller && state.unlocked && state.mediaSession === session;

    (async () => {
      try {
        assertCleanApiPath("/api/v1/events");
        const headers = buildApiHeaders(true);
        headers["Content-Type"] = "application/json";
        const resp = await window.fetch("/api/v1/events", {
          method: "POST",
          headers,
          body: "{}",
          credentials: "same-origin",
          mode: "same-origin",
          referrerPolicy: "same-origin",
          redirect: "error",
          signal: controller.signal,
        });
        if (resp.status === 401 || resp.status === 403) {
          const error = await resp.json().catch(() => null);
          if (!current()) return;
          if (resp.status === 401 && error?.error === "browser_access_required") {
            returnToBrowserPairing("/pair");
            return;
          }
          // A lock during the connection gap has no live event to deliver.
          if (resp.status === 403 && error?.error === "vault_locked") {
            clearBrowserVault();
            return;
          }
        }
        if (!resp.ok || !resp.body) {
          throw new Error("Events HTTP " + resp.status);
        }
        // The daemon has subscribed by now. Reload local snapshots before
        // applying queued messages, while reading vault lock notices immediately.
        if (!current()) return;
        // An estimate made during reconnection can miss changes in other DMs.
        clearDmStorageEstimate();
        const pendingEvents = [];
        const scope = currentScope();
        const reconcile = state.missedEvents && resetDmSnapshots();
        const snapshots = [refreshContacts(), refreshDmUnreadCounts()];
        const spaceSnapshot = refreshSpaces(controller.signal).then(() => {
          if (current() && scope?.kind === "channel" &&
              currentScope()?.kind === "channel" && currentScope().id === scope.id) {
            return refreshChannelHistory(scope.id, controller.signal);
          }
        });
        if (state.call.joinedRoomId) {
          snapshots.push(refreshActiveCalls());
        }
        if (!el("modal-discord-archive").classList.contains("hidden")) {
          snapshots.push(refreshSavedDiscordChannels());
        }
        const dmPage = scope?.kind === "dm" ? refreshDmHistory(scope.id, { preserveScroll: true }) : null;
        if (reconcile) {
          const finish = () => {
            controller.signal.removeEventListener("abort", finish);
            if (state.unlocked && state.mediaSession === session) reconcile();
          };
          controller.signal.addEventListener("abort", finish, { once: true });
          snapshots.push(Promise.resolve(dmPage).finally(() => {
            if (!controller.signal.aborted) finish();
          }));
        } else if (dmPage) snapshots.push(dmPage);
        void Promise.all([spaceSnapshot, Promise.allSettled(snapshots)]).then(() => {
          if (current()) {
            state.streamConnected = true;
            state.missedEvents = false;
            state.eventBackoffMs = 500;
            refreshRelayReportNotes();
            renderInspectorMembersPane();
            renderTopRibbon();
            renderCallDeck();
            refreshFollowingPlayback();
            for (const event of pendingEvents) {
              handleNdjsonEvent(event);
            }
            refreshPendingDms();
          }
          pendingEvents.length = 0;
        }).catch(() => controller.abort());

        const reader = resp.body.getReader();
        const decoder = new TextDecoder("utf-8");
        let lineBuffer = "";

        while (true) {
          const chunk = await reader.read();
          if (chunk.done || !current()) {
            break;
          }
          lineBuffer += decoder.decode(chunk.value, { stream: true });
          let newlineIdx = lineBuffer.indexOf("\n");
          while (newlineIdx !== -1) {
            const rawLine = lineBuffer.slice(0, newlineIdx).trim();
            lineBuffer = lineBuffer.slice(newlineIdx + 1);
            if (rawLine) {
              const event = parseNdjsonEvent(rawLine);
              if (event) {
                if (event.event === "vault_locked" || event.event === "peer_status") {
                  observeVaultLock(event.data?.vault_lock_generation);
                  if (!current()) {
                    return;
                  }
                }
                if (event.event !== "vault_locked") {
                  if (state.streamConnected) {
                    handleNdjsonEvent(event);
                  } else if (!["call_frame", "watch_sync", "dm_seed_notice"].includes(event.event)) {
                    // Call media, playback and availability hints apply only to the live view.
                    if (pendingEvents.length >= 128) {
                      throw new Error("Too many events while loading the conversation");
                    }
                    pendingEvents.push(event);
                  }
                }
              }
            }
            newlineIdx = lineBuffer.indexOf("\n");
          }
        }
      } catch (_err) {
        // Expected on lock abort or transient reconnect
      } finally {
        controller.abort();
        if (state.eventAbortController === controller) {
          state.eventAbortController = null;
          state.streamConnected = false;
          state.call.rosterConfirmed = false;
          state.missedEvents = true;
          clearRouterInvitationCopy();
          clearRecommendationReview();
          refreshRelayReportNotes();
          clearDmStorageEstimate();
          renderInspectorMembersPane();
          clearStaleSavedDiscordView();
          clearSharedVideoActivity();
          clearDmSeedHints();
          for (const watch of [state.watchSession, youtubeReview?.watch]) {
            if (watch?.mode === "share") cancelWatchSignals(watch);
            if (holdWatchFollower(watch)) {
              setWatchSyncStatus(watch, WATCH_DISCONNECTED_NOTE);
            }
          }
          // The roster can change while updates are unavailable. Stop both
          // continuous and held capture, including outstanding device grants.
          const wasSending = state.call.audioActive || state.call.micCapture;
          if (wasSending) {
            stopMicCaptureNodes();
            showToast("Call audio stopped. Unmute when you reconnect.", "info");
          }
          stopScreenSharingOnDisconnect();
          void stopCallCamera();
          clearCallCameraView();
          renderCallDeck();
          renderTopRibbon();
          scheduleEventReconnect();
        }
      }
    })();
  }

  function parseNdjsonEvent(line) {
    try {
      const parsed = JSON.parse(line);
      return typeof parsed?.event === "string" ? parsed : null;
    } catch (_err) {
      return null;
    }
  }

  function handleNdjsonEvent(parsed) {
    const eventName = parsed.event;
    const data = parsed.data || {};

    if (eventName === "discord_archive_changed" || eventName === "discord_archive_removed") {
      const guildId = discordSourceId(data.guild_id);
      const channelId = discordSourceId(data.channel_id);
      if (state.unlocked && guildId && channelId) {
        const key = guildId + "/" + channelId;
        if (eventName === "discord_archive_changed") handleSavedDiscordChange(key, data.change_id);
        else void handleSavedDiscordRemoval(key);
      }
    } else if (eventName === "discord_archive_message_erased") {
      const guildId = discordSourceId(data.guild_id);
      const channelId = discordSourceId(data.channel_id);
      const messageId = discordSourceId(data.message_id);
      if (state.unlocked && guildId && channelId && messageId) {
        discardErasedDiscordMessage(guildId + "/" + channelId, messageId);
      }
    } else if (eventName === "dm_message") {
      const peerId = data.contact_id || data.scope_id || data.sender_id;
      const msg = normalizeMessage(data.message || data, "dm", peerId);
      if (msg) {
        clearSenderTyping("dm", msg.scope_id, msg.sender_id);
        const isBrandNew = upsertMessageInState(msg);
        const scope = viewedScope();
        const isActiveScope = scope?.kind === "dm" && scope.id === msg.scope_id &&
          state.dmHistory?.messageIds.has(msg.message_id);
        if (isActiveScope) {
          renderCommonsLinkPreview();
          renderTimeline();
          acknowledgeUnreadDmMessages(msg.scope_id, [msg]);
        } else if (state.dmHistory?.contactId === msg.scope_id && state.dmHistory.messageIds.has(msg.message_id)) {
          state.dmHistory.deferredMessages = true;
        }
        if (isBrandNew) {
          if (msg.sender_id !== state.account?.account_id && !msg.deleted) {
            void refreshDmUnreadCounts();
          } else if (!msg.deleted && pendingDmsView?.before === null) {
            refreshPendingDms();
          }
          maybeNotifyIncomingMessage(msg, isActiveScope);
        }
      }
    } else if (eventName === "dm_receipt") {
      if (data.local_read === true) {
        void refreshDmUnreadCounts();
      }
      const rawReceipt = data.state || data.receipt_state;
      if (data.message_id && rawReceipt) {
        const msgIdStr = String(data.message_id);
        const receipt = recordDmReceipt(msgIdStr, rawReceipt);
        if (data.local_read !== true && receipt !== "QueuedLocal") {
          refreshPendingDms(msgIdStr, receipt);
        }
      }
    } else if (eventName === "channel_message") {
      const chId = data.channel_id || data.scope_id;
      const msg = normalizeMessage(data.message || data, "channel", chId);
      if (msg && hasSpaceChannel(msg.scope_id)) {
        clearSenderTyping("channel", msg.scope_id, msg.sender_id);
        const isBrandNew = upsertMessageInState(msg);
        const scope = viewedScope();
        const isActiveScope = scope?.kind === "channel" && scope.id === msg.scope_id;
        if (isActiveScope) {
          renderTimeline();
          renderThreadDrawer();
        } else {
          if (state.navMode === "space" && state.activeChannelId === msg.scope_id) state.deferredChannel = msg.scope_id;
          if (isBrandNew && msg.sender_id !== state.account?.account_id) {
            incrementUnreadForScope(scopeKey("channel", msg.scope_id));
            renderSpaceRail();
            renderSidebar();
          }
        }
        if (isBrandNew) {
          maybeNotifyIncomingMessage(msg, isActiveScope);
        }
      }
    } else if (eventName === "dm_seed_notice") {
      receiveDmSeedNotice(data);
    } else if (eventName === "message_edited") {
      applyMessageChange(data, false);
    } else if (eventName === "watch_sync") {
      recordSharedVideoActivity(data);
      handleWatchSignal(data);
    } else if (eventName === "typing") {
      recordIncomingTyping(data);
    } else if (eventName === "reaction_update") {
      const target = findMessageById(data.message_id);
      if (state.unlocked && target && !target.deleted) {
        target.reactions = data.reactions || {};
        refreshReactionCards(target);
      }
    } else if (eventName === "message_deleted") {
      applyMessageChange(data, true);
    } else if (eventName === "verification_policy" && state.unlocked &&
        typeof data.require_verified_contacts === "boolean") {
      state.requireVerifiedContacts = data.require_verified_contacts;
      renderVerificationPolicy();
    } else if (eventName === "relay_copy_goals_updated") {
      applyRelayCopyGoals(data);
    } else if (eventName === "relay_placements_updated") {
      applyRelayPlacements(data);
    } else if (eventName === "dm_retention_updated") {
      applyDmRetention(data);
    } else if (eventName === "dm_alerts_updated") {
      applyDmAlerts(data);
      renderConversationHeader();
    } else if (eventName === "dm_blocks_updated") {
      const session = state.mediaSession;
      if (applyDmBlocks(data)) void refreshContacts(false).catch(() => {
        if (state.unlocked && session === state.mediaSession) showToast("Could not refresh restored contacts. Reopen the app to try again.", "error");
      });
    } else if (eventName === "contact_updated") {
      const updated = normalizeContact(data.contact || data);
      if (updated) {
        upsertContact(updated);
        if (activeModal === el("modal-invites") && !el("invite-section-create").classList.contains("hidden")) {
          void loadActiveContactInvites();
        }
        if (state.spaceInviteScope?.revoke || state.spaceInviteScope?.review) renderInspectorMembersPane();
        renderSidebar();
        renderConversationHeader();
        updateSecurityInspector();
      }
    } else if (eventName === "space_invitations_changed" && state.unlocked) {
      if (spaceReview && !spaceReview.saving) clearSpaceReview("Invitations changed. Review again before joining.");
      void refreshSpaces().catch(() => showToast("Could not refresh Space invitations. Reconnect to try again.", "error"));
    } else if (eventName === "space_removed") {
      applySpaceRemoval(data);
    } else if (eventName === "space_updated") {
      const updatedSpace = normalizeSpace(data.space || data);
      if (updatedSpace) {
        if (state.spaceInvitations.some(offer => offer.space_id === updatedSpace.space_id)) {
          setSpaceInvitations(state.spaceInvitations.filter(offer => offer.space_id !== updatedSpace.space_id));
        }
        const idx = state.spaces.findIndex((s) => s.space_id === updatedSpace.space_id);
        if (idx >= 0) {
          state.spaces[idx] = updatedSpace;
        } else {
          state.spaces.push(updatedSpace);
        }
        renderSpaceRail();
        renderSidebar();
        renderConversationHeader();
        renderInspectorMembersPane();
        updateSecurityInspector();
      } else {
        refreshSpaces();
      }
    } else if (eventName === "peer_status") {
      if (androidWebView && state.unlocked && data.mobile_mail_disk_full === true && !state.mobileMailWarningShown) {
        state.mobileMailWarningShown = true;
        showMediaQuotaNotice("mobile_mail", "Phone storage is full. Some sealed mail could not open. Free space without clearing Wobbegong data, then lock and unlock again. The copy expires eight hours after it was saved.");
      }
      const previousCount = state.peerCount;
      const previousRelay = state.relayAddr;
      if (data.peer_count !== undefined) {
        state.peerCount = Number(data.peer_count);
      }
      if (Array.isArray(data.peers)) {
        state.connectedPeers = data.peers.map(String);
      }
      if (data.listen_addr) {
        state.listenAddr = String(data.listen_addr);
      }
      if (data.home_domain !== undefined) {
        state.homeDomain = String(data.home_domain ?? "").trim();
      }
      if (data.relay_addr !== undefined) {
        state.relayAddr = String(data.relay_addr ?? "");
      }
      if (data.relay_connections !== undefined) {
        state.relayConnections = data.relay_connections;
      }
      renderTopRibbon();
      renderMeshModalList();
      updateSecurityInspector();
      if (state.peerCount !== previousCount || state.relayAddr !== previousRelay) {
        void refreshNetwork();
      }
      if (previousCount > 0 && state.peerCount === 0) {
        stopScreenSharingOnDisconnect();
        void stopCallCamera();
        clearCallCameraView();
      }
      if (state.peerCount > 0 && (previousCount === 0 || state.relayAddr !== previousRelay)) {
        refreshFollowingPlayback();
      }
    } else if (eventName === "call_state") {
      if (state.call.joinedRoomId && callSettingId(data.room_id) === state.call.joinedRoomId &&
          Array.isArray(data.participants)) {
        if (Array.isArray(data.calls)) state.call.activeRooms = data.calls;
        applyCallRoster(data.participants);
      } else if (Array.isArray(data.calls)) {
        applyActiveCalls(data.calls);
      } else {
        return;
      }
      renderCallDeck();
    } else if (eventName === "call_frame") {
      handleIncomingCallFrame(data);
    }
  }

  /* Media Upload & Blob Decryption */
  function evictUnreferencedMedia(keys) {
    if (!keys.size) return;
    for (const messages of state.messagesByScope.values()) {
      for (const { attachments } of messages) {
        for (const attachment of attachments) {
          keys.delete(attachmentKey(attachment));
        }
      }
    }
    for (const key of keys) {
      const entry = state.decryptedMediaCache.get(key);
      if (entry && !entry.pagedSources?.size) {
        if (el("lightbox-img").src === entry.url) {
          closeModals();
        }
        URL.revokeObjectURL(entry.url);
        state.activeObjectUrls.delete(entry.url);
        state.decryptedMediaCache.delete(key);
      }
    }
  }

  function attachmentKey(att) {
    if (!att || typeof att !== "object") {
      return "";
    }
    if (att.blob_cid && att.media_key) {
      return JSON.stringify([att.blob_cid, att.media_key]);
    }
    return String(att.blob_cid || att.cid || att.sha256_or_b3 || att.filename || JSON.stringify(att));
  }

  function dmAttachmentIsCurrent(scope, source, attachment) {
    if (scope?.kind !== "dm" || scope.id !== source.contactId) {
      return false;
    }
    const messages = state.messagesByScope.get(scopeKey(scope.kind, scope.id)) || [];
    const message = messages.find((item) => item.message_id === source.messageId && !item.deleted);
    return Boolean(message?.attachments.some((item) =>
      item.blob_cid === attachment.blob_cid && item.media_key === attachment.media_key));
  }

  function stagedAttachmentsForScope(scope) {
    return state.stagedAttachments.filter(({ attachment, source, draftScope }) => {
      if (draftScope && (scope?.kind !== draftScope.kind || scope.id !== draftScope.id)) {
        return false;
      }
      return !source || dmAttachmentIsCurrent(scope, source, attachment);
    });
  }

  function stageDmAttachment(attachment, source) {
    const scope = currentScope();
    if (!state.unlocked || !dmAttachmentIsCurrent(scope, source, attachment)) {
      return false;
    }
    if (!stagedAttachmentsForScope(scope).some((entry) =>
      attachmentKey(entry.attachment) === attachmentKey(attachment))) {
      state.stagedAttachments.push({ attachment, source });
      renderComposeStaging();
    }
    return true;
  }

  function stageUploadedAttachment(response, scope, attachment = response.attachment) {
    state.stagedAttachments.push({
      attachment,
      draftScope: scope,
      draftReleaseToken: response.draft_release_token,
      relayNotice: relayCopyNotice(response),
    });
  }

  function stageSavedDmReference(entry, scope, commonsLink) {
    if (!stagedAttachmentsForScope(scope).some(({ attachment }) =>
      canonicalMediaCid(attachment.blob_cid) === entry.blob_cid)) {
      const kind = commonsLink ? "commons" : entry.uploaded_video ? "video" : entry.mime ? "image" : "gif";
      state.stagedAttachments.push({
        attachment: {
          blob_cid: entry.blob_cid, filename: entry.filename || COMMONS_PICKER_FORMATS[kind]?.name || "Attachment",
          total_bytes: entry.total_bytes,
          mime: commonsLink?.mime || entry.mime || (kind === "gif" ? "image/gif" : undefined),
          alt_text: entry.alt_text,
          ...(commonsLink && { commons_source: entry.commons_source }),
        },
        draftScope: scope,
        reusedAttachmentKind: kind,
        reusedAttachment: {
          message_id: entry.message_id, attachment_index: entry.attachment_index, blob_cid: entry.blob_cid,
          ...(commonsLink && { url: commonsLink.url }),
        },
      });
    }
  }

  async function removeDraftAttachment(entry) {
    if (entry.sending || !state.stagedAttachments.includes(entry)) {
      return;
    }
    state.stagedAttachments = state.stagedAttachments.filter((item) => item !== entry);
    renderComposeStaging();
    await releaseDraftCopy(entry.attachment.blob_cid, entry.draftReleaseToken);
  }

  async function releaseDraftCopy(blobCid, token) {
    if (!token) {
      return;
    }
    const session = state.mediaSession;
    try {
      await apiRequest("POST", "/api/v1/media/release-draft", {
        blob_cid: blobCid,
        draft_release_token: token,
      });
    } catch (_err) {
      if (session === state.mediaSession) {
        showToast("Lock and unlock the vault to review the unused attachment copy.", "info");
      }
    }
  }

  function clearAttachmentShare() {
    if (!attachmentShare) {
      return;
    }
    attachmentShare = null;
    el("attachment-share-contact").disabled = false;
    el("attachment-share-consent").disabled = false;
    el("attachment-share-consent").checked = false;
    el("attachment-share-contact").replaceChildren();
    el("attachment-share-contact").value = "";
    el("attachment-share-filename").textContent = "";
    el("attachment-share-policy").textContent = "";
    el("attachment-share-status").textContent = "";
  }

  function updateAttachmentShareButton() {
    const id = el("attachment-share-contact").value;
    el("attachment-share-policy").textContent = id ? contactPolicyLabel(id) : "";
    el("btn-attachment-share").disabled = !attachmentShare || attachmentShare.sending ||
      !id || dmSendRestricted(id) || !el("attachment-share-consent").checked;
  }

  function openAttachmentShare(message, index, filename) {
    if (!state.unlocked || message.scope_kind !== "dm" || message.deleted) {
      return;
    }
    clearAttachmentShare();
    attachmentShare = { messageId: message.message_id, index, session: state.mediaSession, operationIds: new Map() };
    const select = el("attachment-share-contact");
    const prompt = makeEl("option", "", "Choose a contact");
    prompt.value = "";
    select.replaceChildren(prompt);
    for (const contact of state.contacts) {
      if (contact.contact_id !== message.scope_id) {
        select.appendChild(recipientOption(contact, true));
      }
    }
    select.value = "";
    el("attachment-share-consent").checked = false;
    el("attachment-share-filename").textContent = filename;
    updateAttachmentShareButton();
    openModal("modal-attachment-share");
  }

  async function sendAttachmentShare(event) {
    event.preventDefault();
    const share = attachmentShare;
    const select = el("attachment-share-contact");
    const consent = el("attachment-share-consent");
    const contactId = select.value;
    if (!share || share.sending || !state.unlocked || !contactId || !consent.checked ||
        dmSendRestricted(contactId)) {
      return;
    }
    share.sending = true;
    select.disabled = true;
    consent.disabled = true;
    updateAttachmentShareButton();
    const status = el("attachment-share-status");
    status.textContent = "Encrypting and sending a new copy…";
    try {
      const retryable = state.dmShareDeduplication || share.operationIds.has(contactId);
      const request = { contact_id: contactId, user_consented: true };
      if (retryable) {
        if (!share.operationIds.has(contactId)) {
          share.operationIds.set(contactId, randomHexId());
        }
        request.operation_id = share.operationIds.get(contactId);
      }
      const path = "/api/v1/messages/" + encodeURIComponent(share.messageId) +
        "/attachments/" + share.index + (retryable ? "/share-to-dm-once" : "/share-to-dm");
      const res = await apiRequest("POST", path, request);
      if (!res.message?.message_id) {
        throw new Error("attachment_share_result_unknown");
      }
      if (!state.unlocked || share.session !== state.mediaSession) {
        return;
      }
      const message = normalizeMessage(res.message, "dm", contactId);
      upsertMessageInState(message);
      renderTimeline();
      if (attachmentShare === share) {
        closeModals();
      }
      const availability = res.replayed ? "" : relayCopyUnavailable(res);
      const expiry = res.replayed ? "" : relayExpiryNotice(res);
      const pause = res.replayed || availability ? "" : relayUploadPauseNotice(res);
      const delivered = RECEIPT_RANK[message?.receipt_state] >= RECEIPT_RANK.DeliveredToRecipient;
      const delivery = delivered ? "Encrypted copy delivered." : "Encrypted copy queued in the selected DM.";
      showToast([delivery, availability ? availability + "." : "", pause && pause + ".", expiry]
        .filter(Boolean).join(" "),
        delivered && !availability ? "success" : "info");
    } catch (err) {
      if (attachmentShare === share) {
        if (mediaReadBusy(err)) {
          status.textContent = err.message;
        } else if (sendResultUnknown(err)) {
          status.textContent = share.operationIds.has(contactId)
            ? "The share result is unknown. Retry here with the same recipient to avoid a duplicate. If you close this dialog, check that DM first."
            : "The share result is unknown. Check the destination DM before sharing again.";
        } else {
          status.textContent = err.status === 507 ? showMediaQuotaNotice(err.code) :
            ["relay_tunnel_required", "mesh_access_denied", "dm_contact_blocked"].includes(err.code) ? err.message :
            err.status === 403 ? "Check the contact’s safety code and your verification settings before forwarding." :
            err.status === 404 ? "A complete attachment copy or the destination DM is unavailable." :
            err.status === 409 ? "Another attachment transfer is running or the source changed." :
            "Could not share the attachment.";
        }
      }
    } finally {
      if (!attachmentShare || attachmentShare === share) {
        share.sending = false;
        select.disabled = false;
        consent.disabled = false;
        updateAttachmentShareButton();
      }
    }
  }

  async function encryptAndStageFiles(fileList, expectedScope = currentScope(), draftIsCurrent = null) {
    if (!fileList?.length || !expectedScope) {
      return false;
    }
    let staged = false;
    const mediaSession = state.mediaSession;
    const canStage = () => {
      const scope = currentScope();
      return state.unlocked && state.mediaSession === mediaSession &&
        scope?.kind === expectedScope.kind && scope.id === expectedScope.id && (!draftIsCurrent || draftIsCurrent());
    };
    for (const file of Array.from(fileList)) {
      if (!canStage()) {
        return staged;
      }
      try {
        const buf = await file.arrayBuffer();
        if (!canStage()) {
          return staged;
        }
        const bytes = new Uint8Array(buf);
        const dataB64 = bytesToBase64(bytes);
        const mime = file.type || "application/octet-stream";
        let fileName = file.name;
        if (!fileName) {
          const slashIdx = mime.indexOf("/");
          const ext = choose(slashIdx >= 0, mime.slice(slashIdx + 1), "bin");
          fileName = "clipboard-" + Date.now() + "." + ext;
        }
        const res = await apiRequest("POST", "/api/v1/media/upload", {
          ...(expectedScope.kind === "dm" ? { contact_id: expectedScope.id } : { channel_id: expectedScope.id }),
          filename: fileName,
          mime,
          data_b64: dataB64,
        });
        const att = res.attachment || res;
        if (!canStage()) {
          if (state.mediaSession === mediaSession) {
            await releaseDraftCopy(att.blob_cid, res.draft_release_token);
          }
          return staged;
        }
        if (!att.filename) {
          att.filename = fileName;
        }
        if (!att.mime) {
          att.mime = mime;
        }
        if (att.total_bytes === undefined) {
          att.total_bytes = bytes.length;
        }
        stageUploadedAttachment(res, expectedScope, att);
        staged = true;
        renderComposeStaging();
        showToast("Encrypted " + fileName + " into 64 KiB XChaCha20-Poly1305 chunks.", "success");
      } catch (err) {
        if (canStage()) {
          if (err.status === 507) {
            showMediaQuotaNotice(err.code);
          } else {
            showToast("Media encryption upload failed: " + err.message, "error");
          }
        }
      }
    }
    return staged;
  }

  function voiceNoteIsCurrent(note) {
    const scope = currentScope();
    return voiceNote === note && state.unlocked && scope?.kind === "dm" && scope.id === note.scope.id;
  }

  function renderVoiceNote(status) {
    el("voice-note-status").textContent = status;
    el("btn-stop-voice-note").classList.toggle("hidden", voiceNote?.phase !== "recording");
    el("voice-note-preview").classList.toggle("hidden", !voiceNote?.file);
    const attach = el("btn-attach-voice-note");
    attach.classList.toggle("hidden", !voiceNote?.file);
    attach.disabled = voiceNote?.phase !== "review";
  }

  function releaseVoiceNoteMic(note) {
    window.clearTimeout(note.timer);
    note.stream?.getTracks().forEach((track) => track.stop());
    note.stream = null;
  }

  function clearVoiceNote() {
    const note = voiceNote;
    if (!note) {
      return;
    }
    voiceNote = null;
    if (note.recorder?.state === "recording") {
      note.recorder.stop();
    }
    releaseVoiceNoteMic(note);
    note.chunks.length = 0;
    note.file = null;
    if (note.previewUrl) {
      const player = el("voice-note-preview");
      player.removeAttribute("src");
      player.load();
      window.URL.revokeObjectURL(note.previewUrl);
    }
    renderVoiceNote("");
  }

  function failVoiceNote(note, message) {
    if (voiceNote === note) {
      clearVoiceNote();
      renderVoiceNote(message);
      el("btn-discard-voice-note").focus();
    }
  }

  function stopVoiceNote(note) {
    if (!voiceNoteIsCurrent(note) || note.phase !== "recording") {
      return;
    }
    note.phase = "finishing";
    renderVoiceNote("Preparing your preview…");
    if (note.recorder.state === "recording") {
      note.recorder.stop();
    }
    releaseVoiceNoteMic(note);
  }

  async function recordVoiceNote() {
    const scope = currentScope();
    if (!state.unlocked || scope?.kind !== "dm" || voiceNote) {
      return;
    }
    openModal("modal-voice-note");
    el("btn-discard-voice-note").focus();
    const Recorder = window.MediaRecorder;
    const format = VOICE_NOTE_FORMATS.find(([mime]) => Recorder?.isTypeSupported?.(mime));
    if (!format || !navigator.mediaDevices?.getUserMedia) {
      renderVoiceNote("Microphone recording is unavailable in this browser. You can attach an audio file.");
      return;
    }

    const [mime, extension] = format;
    const note = { scope, phase: "opening", chunks: [], bytes: 0 };
    voiceNote = note;
    renderVoiceNote("Waiting for microphone permission…");
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
      if (!voiceNoteIsCurrent(note)) {
        stream.getTracks().forEach((track) => track.stop());
        return;
      }
      note.stream = stream;
      const recorder = new Recorder(stream, { mimeType: mime, audioBitsPerSecond: 64_000 });
      note.recorder = recorder;
      recorder.addEventListener("dataavailable", ({ data }) => {
        if (!voiceNoteIsCurrent(note) || !data.size) {
          return;
        }
        note.bytes += data.size;
        if (note.bytes > MAX_VOICE_NOTE_BYTES) {
          failVoiceNote(note, "Voice note exceeded 1 MiB. Try a shorter recording.");
          return;
        }
        note.chunks.push(data);
      });
      recorder.addEventListener("error", () => failVoiceNote(note, "Could not record audio from the microphone."));
      recorder.addEventListener("stop", () => {
        if (!voiceNoteIsCurrent(note)) {
          return;
        }
        releaseVoiceNoteMic(note);
        if (!note.bytes) {
          failVoiceNote(note, "No audio was captured. Try recording again.");
          return;
        }
        note.file = new File(note.chunks, "voice-note." + extension, { type: mime });
        note.chunks.length = 0;
        note.previewUrl = window.URL.createObjectURL(note.file);
        el("voice-note-preview").src = note.previewUrl;
        note.phase = "review";
        renderVoiceNote("Listen to your recording before attaching it.");
        el("voice-note-preview").focus();
      });
      recorder.start(250);
      note.phase = "recording";
      note.timer = window.setTimeout(() => stopVoiceNote(note), VOICE_NOTE_SECONDS * 1000);
      renderVoiceNote("Recording microphone audio. Stops after " + VOICE_NOTE_SECONDS + " seconds.");
      el("btn-stop-voice-note").focus();
    } catch (err) {
      failVoiceNote(note, err.name === "NotAllowedError" ?
        "Microphone access was denied. Allow microphone access to record a voice note." :
        "Could not start recording. Check your microphone and try again.");
    }
  }

  async function attachVoiceNote() {
    const note = voiceNote;
    if (!note || !voiceNoteIsCurrent(note) || note.phase !== "review") {
      return;
    }
    note.phase = "attaching";
    renderVoiceNote("Encrypting voice note…");
    const attached = await encryptAndStageFiles([note.file], note.scope, () => voiceNoteIsCurrent(note));
    if (voiceNoteIsCurrent(note)) {
      if (attached) {
        closeModals();
        el("compose-input").focus();
      } else {
        note.phase = "review";
        renderVoiceNote("Could not attach the recording. Try again or discard it.");
      }
    }
  }

  function canonicalMediaCid(cid) {
    if (/^[0-9a-f]{64}$/i.test(cid || "")) {
      const bytes = Uint8Array.from(cid.match(/../g), (pair) => parseInt(pair, 16));
      return "WBG0:" + bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }
    return cid || "";
  }

  function rememberDecryptedAttachment(att, res) {
    const key = attachmentKey(att);
    const cached = state.decryptedMediaCache.get(key);
    if (cached) {
      cached.availableOffline ||= res.available_offline === true || res.cache_saved === true;
      return cached;
    }
    const mime = String(res.mime || att.mime || "application/octet-stream");
    const filename = String(res.filename || att.filename || "decrypted.bin");
    const bytes = base64ToBytes(res.data_b64 || "");
    const blob = new Blob([bytes], { type: mime });
    const entry = {
      url: registerObjectUrl(URL.createObjectURL(blob)),
      blob,
      blobCid: canonicalMediaCid(att.blob_cid),
      mime,
      filename,
      totalBytes: bytes.length,
      availableOffline: res.available_offline === true || res.cache_saved === true,
    };
    state.decryptedMediaCache.set(key, entry);
    return entry;
  }

  async function fetchDecryptedAttachment(att, {
    keepOffline = false,
    localOnly = false,
    isCurrent = () => true,
    signal,
  } = {}) {
    const key = attachmentKey(att);
    if (!key || !isCurrent()) {
      return null;
    }
    const cached = state.decryptedMediaCache.get(key);
    if (cached && (localOnly || !keepOffline || cached.availableOffline)) {
      return cached;
    }
    if (state.mediaFetchInFlight.has(key)) {
      return null;
    }
    if (!localOnly) {
      state.mediaFetchInFlight.add(key);
    }
    const mediaSession = state.mediaSession;
    try {
      const path = localOnly ? "/api/v1/media/local-preview" : "/api/v1/media/download";
      const res = await apiRequest("POST", path, {
        attachment: att,
        cache_on_disk: !localOnly && keepOffline,
      }, signal);
      if (state.mediaSession !== mediaSession || !isCurrent() || (localOnly && !res.available_offline)) {
        return null;
      }
      const entry = rememberDecryptedAttachment(att, res);
      if (res.cache_failure === "disk_full" || res.cache_failure === "quota") {
        showMediaQuotaNotice(res.cache_failure, "Opened for this session. The offline copy exceeds the available Wobbegong media limit.");
      } else if (res.cache_saved === false) {
        showToast("Opened for this session. The encrypted offline copy could not be saved.", "info");
      }
      renderTimeline();
      renderThreadDrawer();
      return entry;
    } catch (err) {
      if (!localOnly && state.mediaSession === mediaSession && isCurrent()) {
        if (mediaReadBusy(err)) {
          showToast(err.message, "info");
        } else if (err.status === 404 || err.code === "media_provider_unavailable") {
          showToast("No copy of this attachment is available. Check relay copies or ask the sender to share it again.", "error");
        } else {
          showToast("Could not open the attachment. Check your connection and try again.", "error");
        }
      }
      return null;
    } finally {
      if (!localOnly && state.mediaSession === mediaSession) {
        state.mediaFetchInFlight.delete(key);
      }
    }
  }

  /* Consent-Gated Link Unfurling */
  function setLinkPreviewAction(button, url, youtube) {
    if (youtube) {
      button.textContent = "YouTube options";
      button.title = "";
    } else if (/^https:/i.test(url)) {
      button.textContent = "Preview from website";
      button.title = "The website receives the URL and sees this host’s IP address.";
    } else {
      button.textContent = "Add local link card";
      button.title = "Create a card on this device without contacting the website.";
    }
  }

  function youtubeLink(raw) {
    let url;
    try {
      url = new URL(raw);
    } catch (_err) {
      return null;
    }
    const host = url.hostname.replace(/\.+$/, "");
    const recognized = ["youtube.com", "youtu.be", "youtube-nocookie.com"].includes(host) ||
      host.endsWith(".youtube.com") || host.endsWith(".youtube-nocookie.com");
    if (!recognized) {
      return null;
    }
    const safeAuthority = ["http:", "https:"].includes(url.protocol) &&
      !url.username && !url.password && !url.port;
    let videoId;
    if (safeAuthority && host === "youtu.be") {
      videoId = /^\/([A-Za-z0-9_-]{11})\/?$/.exec(url.pathname)?.[1];
    } else if (safeAuthority && ["youtube.com", "www.youtube.com", "m.youtube.com", "www.youtube-nocookie.com"].includes(host)) {
      if (url.pathname === "/watch" && !host.endsWith("youtube-nocookie.com")) {
        const ids = url.searchParams.getAll("v");
        if (ids.length === 1) {
          videoId = ids[0];
        }
      } else {
        videoId = /^\/(?:shorts|live|embed)\/([A-Za-z0-9_-]{11})\/?$/.exec(url.pathname)?.[1];
      }
    }
    return { videoId: /^[A-Za-z0-9_-]{11}$/.test(videoId || "") ? videoId : null };
  }

  function clearYouTubeReview() {
    unloadYouTubePlayer(youtubeReview);
    youtubeReview = null;
    el("youtube-eligibility-status").textContent = "";
  }

  function youtubePlayerConfig() {
    const origin = document.querySelector('meta[name="wbg-youtube-origin"]')?.content;
    const proof = document.querySelector('meta[name="wbg-youtube-proof"]')?.content;
    return /^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(origin || "") &&
      origin !== location.origin && /^[0-9a-f]{64}$/.test(proof || "") ? { origin, proof } : null;
  }

  function updateYouTubeButton(review) {
    const button = el("btn-check-youtube");
    const available = state.youtubeCheckConfigured && !el("youtube-player-disabled").checked;
    el("youtube-eligibility").classList.toggle("hidden", !available);
    button.textContent = review.config ? "Load YouTube player" : "Check player eligibility";
    button.disabled = !available || Boolean(review.busy || review.frame);
  }

  function unloadYouTubePlayer(review) {
    if (!review?.frame) {
      return;
    }
    stopYouTubeWatch(review);
    review.playerReady = false;
    updateYouTubeWatchControls(review);
    clearTimeout(review.timeout);
    window.removeEventListener("message", review.onMessage);
    review.frame.remove();
    review.frame = null;
    el("youtube-player-view").classList.add("hidden");
    el("btn-stop-youtube").classList.add("hidden");
    updateYouTubeButton(review);
  }

  function loadYouTubePlayer(review) {
    const view = el("youtube-player-view");
    const status = el("youtube-eligibility-status");
    if (document.hidden) {
      status.textContent = "Return to this tab and choose Load YouTube player again.";
      return;
    }
    view.classList.remove("hidden");
    if (view.clientWidth < 200) {
      view.classList.add("hidden");
      status.textContent = "Widen the window to load the YouTube player here.";
      return;
    }
    const frame = document.createElement("iframe");
    frame.title = "YouTube player";
    frame.setAttribute("sandbox", "allow-scripts allow-same-origin allow-presentation allow-popups allow-popups-to-escape-sandbox");
    frame.allow = "fullscreen; encrypted-media";
    frame.allowFullscreen = true;
    frame.referrerPolicy = "no-referrer";
    const { origin, proof } = review.config;
    const failed = (code) => {
      unloadYouTubePlayer(review);
      if (code === 101 || code === 150) {
        status.textContent = "The video owner has disabled embedded playback. Open it on YouTube.";
      } else if (code === 153) {
        status.textContent = "YouTube did not accept this player’s referrer. Open the video on YouTube.";
      } else {
        status.textContent = "The player is unavailable here. Open the video on YouTube.";
      }
    };
    review.frame = frame;
    review.onMessage = (event) => {
      if (review !== youtubeReview || event.source !== frame.contentWindow ||
          event.origin !== origin || event.data?.playerProof !== proof) {
        return;
      }
      if (event.data.type === "wbg-youtube-ready") {
        frame.contentWindow.postMessage({ type: "wbg-youtube-load", videoId: review.videoId, playerProof: proof }, origin);
      } else if (event.data.type === "wbg-youtube-loaded") {
        clearTimeout(review.timeout);
        review.playerReady = true;
        updateYouTubeWatchControls(review, "Share or follow playback with your DM contact.");
        status.textContent = "YouTube player loaded. Use its controls to play.";
      } else if (event.data.type === "wbg-youtube-failed") {
        failed(event.data.code);
      } else {
        handleYouTubePlayerWatchEvent(review, event.data);
      }
    };
    window.addEventListener("message", review.onMessage);
    review.timeout = setTimeout(failed, 15000);
    status.textContent = "Loading the YouTube player…";
    el("btn-stop-youtube").classList.remove("hidden");
    frame.src = origin + "/";
    view.appendChild(frame);
  }

  function openYouTubeReview(videoId, messageId) {
    if (!state.unlocked || !videoId) {
      showToast("Copy the link to open this YouTube page in your browser.", "info");
      return;
    }
    clearYouTubeReview();
    const config = state.youtubeCheckConfigured ? youtubePlayerConfig() : null;
    const message = messageId ? findMessageById(messageId) : null;
    const watch = message?.scope_kind === "dm" && !message.deleted
      ? newWatchSession(message, { videoId }) : null;
    youtubeReview = { videoId, url: "https://www.youtube.com/watch?v=" + videoId, config, watch };
    el("youtube-player-preference").classList.toggle("hidden", !state.youtubeCheckConfigured);
    updateYouTubeButton(youtubeReview);
    openModal("modal-youtube");
  }

  async function checkYouTubeReview() {
    const review = youtubeReview;
    const button = el("btn-check-youtube");
    const status = el("youtube-eligibility-status");
    if (!review || !state.unlocked || !state.youtubeCheckConfigured || button.disabled) {
      return;
    }
    const shouldLoad = review.config && !el("youtube-player-disabled").checked;
    review.busy = true;
    updateYouTubeButton(review);
    status.textContent = "Checking with YouTube…";
    try {
      const { eligibility } = await apiRequest("POST", "/api/v1/media/youtube/check", {
        video_id: review.videoId, user_consented: true,
      });
      if (youtubeReview !== review || !state.unlocked) {
        return;
      }
      if (eligibility === "eligible" && shouldLoad && !el("youtube-player-disabled").checked) {
        loadYouTubePlayer(review);
        return;
      }
      const notes = {
        eligible: "YouTube reports that embedding is permitted. You can open the video on YouTube.",
        made_for_kids: "YouTube marks the video Made for Kids. Open it on YouTube.",
        restricted: "YouTube reports playback restrictions. Open the video on YouTube.",
        unconfigured: "The YouTube check is unavailable on this installation.",
      };
      status.textContent = notes[eligibility] || "YouTube did not return enough information to approve embedding.";
    } catch (_err) {
      if (youtubeReview === review && state.unlocked) {
        status.textContent = "YouTube could not verify the playback rules for this video.";
      }
    } finally {
      if (youtubeReview === review) {
        review.busy = false;
        updateYouTubeButton(review);
      }
    }
  }

  async function consentAndUnfurlUrl(original, targetMessageId) {
    if (!state.unlocked) {
      return;
    }
    const url = withoutLinkTracking(original);
    const youtube = youtubeLink(url);
    if (youtube) {
      openYouTubeReview(youtube.videoId, targetMessageId);
      return;
    }
    const draft = targetMessageId ? null : activeComposeDraft();
    if (!targetMessageId && !draft) {
      return;
    }
    const session = state.mediaSession;
    // A pasted Commons file can also be opened via the generic link card.
    const link = draft && commonsComposerLink();
    if (link && !(await savedCommonsReady(link))) return;
    if (draft && (activeComposeDraft() !== draft || extractFirstUrl(el("compose-input").value) !== original)) return;
    try {
      const res = await apiRequest("POST", "/api/v1/embeds/unfurl", {
        url,
        user_consented: true,
      });
      if (state.mediaSession !== session) {
        return;
      }
      const embed = res.embed || res;
      if (targetMessageId) {
        state.consentedMessageEmbeds.set(targetMessageId, embed);
        renderTimeline();
        renderThreadDrawer();
      } else {
        const active = activeComposeDraft() === draft;
        const text = active ? el("compose-input").value : draft.text;
        if (extractFirstUrl(text) !== original || draft.dismissedUrl === original) {
          return;
        }
        draft.embed = embed;
        if (active) {
          renderComposeStaging();
        }
      }
      showToast("Link preview added.", "info");
    } catch (err) {
      if (state.mediaSession === session) {
        showToast("Unfurl failed: " + err.message, "error");
      }
    }
  }

  /* Encrypted Voice (WBGPCM1 Codec + Gapless Speaker Playback) & Screen-Share Calls */
  const WBG_PCM_MAGIC = [0x57, 0x42, 0x47, 0x50, 0x43, 0x4d, 0x31]; // "WBGPCM1"
  const WBG_CODEC_PCM16 = 1;
  const WBG_CODEC_MULAW = 2;
  const MULAW_BIAS = 0x84;
  const MULAW_CLIP = 32635;
  const CALL_TARGET_SAMPLE_RATE = 12000;
  const CALL_PACKET_SAMPLES = 2048; // ~170.6 ms at 12000 Hz

  function encodeMuLawSample(floatSample) {
    let pcm = Math.round(Math.max(-1, Math.min(1, floatSample)) * 32767);
    let sign = 0;
    if (pcm < 0) {
      pcm = -pcm;
      sign = 0x80;
    }
    if (pcm > MULAW_CLIP) {
      pcm = MULAW_CLIP;
    }
    pcm += MULAW_BIAS;
    let exponent = 7;
    for (let expMask = 0x4000; (pcm & expMask) === 0 && exponent > 0; expMask >>= 1) {
      exponent -= 1;
    }
    const mantissa = (pcm >> (exponent + 3)) & 0x0f;
    return ~(sign | (exponent << 4) | mantissa) & 0xff;
  }

  function decodeMuLawByte(ulawByte) {
    const u = (~ulawByte) & 0xff;
    const sign = u & 0x80;
    const exponent = (u >> 4) & 0x07;
    const mantissa = u & 0x0f;
    let sample = ((mantissa << 3) + MULAW_BIAS) << exponent;
    sample -= MULAW_BIAS;
    const signed = choose(sign !== 0, -sample, sample);
    return Math.max(-1, Math.min(1, signed / 32768));
  }

  function resampleFloat32Mono(input, inRate, outRate) {
    if (!input || input.length === 0) {
      return new Float32Array(0);
    }
    if (!inRate || !outRate || inRate === outRate) {
      return input;
    }
    const ratio = inRate / outRate;
    const outLen = Math.max(1, Math.round(input.length / ratio));
    const out = new Float32Array(outLen);
    for (let i = 0; i < outLen; i += 1) {
      const srcPos = i * ratio;
      const idx0 = Math.min(input.length - 1, Math.floor(srcPos));
      const idx1 = Math.min(input.length - 1, idx0 + 1);
      const frac = srcPos - idx0;
      out[i] = input[idx0] * (1 - frac) + input[idx1] * frac;
    }
    return out;
  }

  function encodeWbgPcmPacket(floatSamples, sampleRate, codec) {
    const rate = Math.max(4000, Math.min(48000, Math.round(sampleRate || CALL_TARGET_SAMPLE_RATE)));
    const useMuLaw = codec === WBG_CODEC_MULAW;
    const headerLen = 10;
    const payloadLen = choose(useMuLaw, floatSamples.length, floatSamples.length * 2);
    const out = new Uint8Array(headerLen + payloadLen);
    for (let i = 0; i < 7; i += 1) {
      out[i] = WBG_PCM_MAGIC[i];
    }
    out[7] = rate & 0xff;
    out[8] = (rate >> 8) & 0xff;
    out[9] = choose(useMuLaw, WBG_CODEC_MULAW, WBG_CODEC_PCM16);

    let sumSq = 0;
    if (useMuLaw) {
      for (let i = 0; i < floatSamples.length; i += 1) {
        const s = Math.max(-1, Math.min(1, floatSamples[i] || 0));
        sumSq += s * s;
        out[headerLen + i] = encodeMuLawSample(s);
      }
    } else {
      for (let i = 0; i < floatSamples.length; i += 1) {
        const s = Math.max(-1, Math.min(1, floatSamples[i] || 0));
        sumSq += s * s;
        const pcm16 = Math.round(s * 32767);
        const offset = headerLen + i * 2;
        out[offset] = pcm16 & 0xff;
        out[offset + 1] = (pcm16 >> 8) & 0xff;
      }
    }
    const rmsNorm = Math.sqrt(sumSq / Math.max(1, floatSamples.length));
    const levelPct = Math.min(100, Math.round(rmsNorm * 220));
    return { bytes: out, levelPct };
  }

  function hasWbgPcmMagic(bytes) {
    if (!bytes || bytes.length < 9) {
      return false;
    }
    for (let i = 0; i < 7; i += 1) {
      if (bytes[i] !== WBG_PCM_MAGIC[i]) {
        return false;
      }
    }
    return true;
  }

  function decodeWbgPcmPacket(bytes) {
    if (!bytes || bytes.length === 0) {
      return { samples: new Float32Array(0), sampleRate: 8000, levelPct: 0 };
    }
    let sampleRate = 8000;
    let samples = null;

    if (hasWbgPcmMagic(bytes)) {
      sampleRate = (bytes[7] | (bytes[8] << 8)) || CALL_TARGET_SAMPLE_RATE;
      sampleRate = Math.max(4000, Math.min(48000, sampleRate));
      const codecByte = bytes[9];
      if (bytes.length >= 10 && codecByte === WBG_CODEC_MULAW) {
        const count = bytes.length - 10;
        samples = new Float32Array(count);
        for (let i = 0; i < count; i += 1) {
          samples[i] = decodeMuLawByte(bytes[10 + i]);
        }
      } else if (bytes.length >= 10 && codecByte === WBG_CODEC_PCM16 && (bytes.length - 10) % 2 === 0) {
        const count = Math.floor((bytes.length - 10) / 2);
        samples = new Float32Array(count);
        for (let i = 0; i < count; i += 1) {
          const lo = bytes[10 + i * 2];
          const hi = bytes[10 + i * 2 + 1];
          let val = lo | (hi << 8);
          if (val >= 0x8000) {
            val -= 0x10000;
          }
          samples[i] = Math.max(-1, Math.min(1, val / 32768));
        }
      } else {
        // 9-byte header ("WBGPCM1" + uint16 sampleRate) + raw Int16LE
        const count = Math.floor((bytes.length - 9) / 2);
        samples = new Float32Array(Math.max(0, count));
        for (let i = 0; i < samples.length; i += 1) {
          const lo = bytes[9 + i * 2];
          const hi = bytes[9 + i * 2 + 1];
          let val = lo | (hi << 8);
          if (val >= 0x8000) {
            val -= 0x10000;
          }
          samples[i] = Math.max(-1, Math.min(1, val / 32768));
        }
      }
    } else {
      // Raw Int16LE PCM fallback
      const count = Math.floor(bytes.length / 2);
      samples = new Float32Array(count);
      for (let i = 0; i < count; i += 1) {
        const lo = bytes[i * 2];
        const hi = bytes[i * 2 + 1];
        let val = lo | (hi << 8);
        if (val >= 0x8000) {
          val -= 0x10000;
        }
        samples[i] = Math.max(-1, Math.min(1, val / 32768));
      }
    }

    let sumSq = 0;
    for (let i = 0; i < samples.length; i += 1) {
      sumSq += samples[i] * samples[i];
    }
    const rmsNorm = Math.sqrt(sumSq / Math.max(1, samples.length));
    const levelPct = Math.min(100, Math.round(rmsNorm * 220));
    return { samples, sampleRate, levelPct };
  }

  function ensurePlaybackAudioContext() {
    if (state.call.playbackCtx) {
      if (
        state.call.playbackCtx.state === "suspended" &&
        typeof state.call.playbackCtx.resume === "function"
      ) {
        try {
          state.call.playbackCtx.resume();
        } catch (_err) {
          // Ignore autoplay resume rejection
        }
      }
      return state.call.playbackCtx;
    }
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) {
      return null;
    }
    try {
      const ctx = new AudioCtx();
      const gain = ctx.createGain();
      gain.connect(ctx.destination);
      state.call.playbackCtx = ctx;
      state.call.playbackGain = gain;
      updateCallPlaybackGain();
      ctx.addEventListener?.("error", () => {
        if (state.call.playbackCtx === ctx && state.call.audioOutputId) {
          blockCallAudioOutput();
        }
      });
      if (ctx.state === "suspended" && typeof ctx.resume === "function") {
        try {
          ctx.resume();
        } catch (_err) {
          // Ignore resume rejection
        }
      }
      return ctx;
    } catch (_err) {
      return null;
    }
  }

  function callParticipantPlayback(sender) {
    const participants = state.call.participantAudio;
    if (!participants.has(sender)) {
      participants.set(sender, { volume: 1, muted: false, gainNode: null, nextPlayTime: 0 });
    }
    return participants.get(sender);
  }

  function clearParticipantPlayback(participant) {
    participant.gainNode?.disconnect();
    participant.gainNode = null;
    participant.nextPlayTime = 0;
  }

  function scheduleGaplessPcmPlayback(sender, samples, sampleRate) {
    const call = state.call;
    if (!samples || samples.length === 0 || call.deafened || call.audioOutputSwitch || call.audioOutputBlocked) {
      return;
    }
    const participant = callParticipantPlayback(sender);
    if (participant.muted || participant.volume === 0) {
      return;
    }
    const ctx = ensurePlaybackAudioContext();
    if (
      !ctx ||
      typeof ctx.createBuffer !== "function" ||
      typeof ctx.createBufferSource !== "function"
    ) {
      return;
    }
    try {
      const audioBuffer = ctx.createBuffer(1, samples.length, sampleRate);
      if (typeof audioBuffer.copyToChannel === "function") {
        audioBuffer.copyToChannel(samples, 0);
      } else {
        const ch0 = audioBuffer.getChannelData(0);
        ch0.set(samples);
      }
      const source = ctx.createBufferSource();
      source.buffer = audioBuffer;
      if (!participant.gainNode) {
        participant.gainNode = ctx.createGain();
        participant.gainNode.gain.value = participant.volume;
        participant.gainNode.connect(call.playbackGain);
      }
      source.connect(participant.gainNode);
      const now = Number(ctx.currentTime || 0);
      const startAt = Math.max(now + 0.04, participant.nextPlayTime);
      source.start(startAt);
      const durationSec = audioBuffer.duration || (samples.length / sampleRate);
      participant.nextPlayTime = startAt + durationSec;
    } catch (_err) {
      // Ignore headless WebAudio device absence
    }
  }

  function renderCallParticipantVolume() {
    const sender = el("call-audio-participant").value;
    const participant = state.call.participantAudio.get(sender);
    const volume = el("call-participant-volume");
    volume.value = String(Math.round((participant?.volume ?? 1) * 100));
    volume.setAttribute("aria-valuetext", volume.value + "%");
    const mute = el("btn-mute-call-participant");
    mute.setAttribute("aria-pressed", String(Boolean(participant?.muted)));
    mute.className = "btn btn-xs " + choose(participant?.muted, "btn-amber", "btn-secondary");
  }

  // Only the daemon's roster can end our participation. Never infer this
  // from an audio frame, a local reset or a failed snapshot request.
  function applyCallRoster(participants) {
    const call = state.call;
    const roomId = call.joinedRoomId;
    if (!roomId) return;
    if (!participants.includes(state.account?.account_id)) {
      call.activeRooms = call.activeRooms.filter(room => callSettingId(room?.room_id ?? room) !== roomId);
      // The daemon has already retired the call. Release devices locally
      // without queuing a leave request or sending any more media frames.
      stopAllCallMedia();
      showToast(roomId.startsWith("dm-") ? "This direct call ended. Join again to resume." :
        "You are no longer in this call. Your microphone and screen sharing stopped.", "info");
      return;
    }
    // A media frame can announce a new speaker on older daemons, but only
    // the roster can readmit someone who left during this call.
    for (const id of call.participants) {
      if (!participants.includes(id)) call.departed.add(id);
    }
    for (const id of participants) call.departed.delete(id);
    setCallParticipants(participants, true);
    const sender = call.screenView?.sender;
    if (sender && !call.participants.includes(sender)) clearScreenView();
    for (const id of call.screenTiles.keys()) {
      if (!call.participants.includes(id)) clearScreenTile(id);
    }
  }

  function applyActiveCalls(rooms) {
    const call = state.call;
    if (!Array.isArray(rooms)) {
      call.rosterConfirmed = false;
      return;
    }
    call.activeRooms = rooms;
    if (!call.joinedRoomId) return;
    const room = rooms.find(entry => callSettingId(entry?.room_id ?? entry) === call.joinedRoomId);
    if (Array.isArray(room?.participants)) {
      applyCallRoster(room.participants);
    } else if (!room) {
      applyCallRoster([]);
    } else {
      call.rosterConfirmed = false;
    }
  }

  function setCallParticipants(participants, confirmed = false) {
    const call = state.call;
    call.rosterObservation += 1;
    // A legacy frame or a local join fallback cannot confirm the entire audience.
    call.rosterConfirmed = confirmed;
    call.participants = [...new Set(participants.filter(id => typeof id === "string" && id))];
    if (!canSendCamera()) void stopCallCamera();
    if (!cameraContact()) clearCallCameraView();
    for (const [sender, playback] of call.participantAudio) {
      if (!call.participants.includes(sender)) {
        clearParticipantPlayback(playback);
      }
    }
    const peers = call.participants.filter((sender) => sender && sender !== state.account?.account_id);
    const select = el("call-audio-participant");
    const previous = select.value;
    select.replaceChildren(...peers.map((sender) => {
      const option = makeEl("option", "", callParticipantLabel(sender));
      option.value = sender;
      return option;
    }));
    select.value = peers.includes(previous) ? previous : (peers[0] || "");
    el("call-participant-audio").classList.toggle("hidden", peers.length === 0 || !call.playbackCtx);
    renderCallParticipantVolume();
  }

  function changeCallParticipantAudio(toggleMute) {
    const sender = el("call-audio-participant").value;
    if (!state.call.joinedRoomId || !sender || !state.call.participants.includes(sender)) {
      return;
    }
    const participant = callParticipantPlayback(sender);
    if (toggleMute) {
      participant.muted = !participant.muted;
    } else {
      participant.volume = Number(el("call-participant-volume").value) / 100;
    }
    if (participant.muted || participant.volume === 0) {
      clearParticipantPlayback(participant);
    } else if (participant.gainNode) {
      participant.gainNode.gain.value = participant.volume;
    }
    renderCallParticipantVolume();
  }

  function updateCallPlaybackGain() {
    const call = state.call;
    if (call.playbackGain) {
      call.playbackGain.gain.value = call.deafened || call.audioOutputSwitch || call.audioOutputBlocked ? 0 : 1;
    }
  }

  function blockCallAudioOutput() {
    state.call.audioOutputBlocked = true;
    updateCallPlaybackGain();
    el("call-audio-output").selectedIndex = -1;
    el("call-audio-device-status").textContent = "Speaker unavailable. Choose an output to resume call audio.";
  }

  function setCallDeviceOptions(select, devices, kind, selectedId, deviceName) {
    const fallback = makeEl("option", "", "System default");
    fallback.value = "";
    select.replaceChildren(fallback);
    const ids = new Set(["", "default"]);
    let number = 1;
    for (const device of devices) {
      if (device.kind !== kind || ids.has(device.deviceId)) {
        continue;
      }
      const option = makeEl("option", "", device.label || `${deviceName} ${number}`);
      option.value = device.deviceId;
      select.appendChild(option);
      ids.add(device.deviceId);
      number += 1;
    }
    if (selectedId && !ids.has(selectedId)) {
      const unavailable = makeEl("option", "", `Selected ${deviceName.toLowerCase()} unavailable`);
      unavailable.value = selectedId;
      unavailable.disabled = true;
      select.appendChild(unavailable);
    }
    select.value = selectedId;
    return ids.has(selectedId);
  }

  async function refreshCallDevices() {
    const call = state.call;
    const details = el("call-devices");
    if (!state.unlocked || !call.joinedRoomId ||
        (!details.open && !call.audioInputId && !call.audioOutputId && !call.cameraInputId) ||
        typeof navigator.mediaDevices?.enumerateDevices !== "function") {
      return;
    }
    const query = {};
    call.devicesQuery = query;
    try {
      const devices = await navigator.mediaDevices.enumerateDevices();
      if (call.devicesQuery !== query) {
        return;
      }
      const input = el("call-audio-input");
      if (!setCallDeviceOptions(input, devices, "audioinput", call.audioInputId, "Microphone") && call.micCapture) {
        stopMicCaptureNodes();
        renderCallDeck();
        showToast("Selected microphone unavailable. Audio is off.", "info");
      }
      const output = el("call-audio-output");
      const selected = call.audioOutputSwitch?.deviceId ?? call.audioOutputId;
      const present = setCallDeviceOptions(output, devices, "audiooutput", selected, "Speaker");
      if (!call.audioOutputSwitch && !present) {
        blockCallAudioOutput();
      }
      if (call.audioOutputBlocked && !call.audioOutputSwitch) {
        output.selectedIndex = -1;
      }
      const camera = el("call-camera-input");
      const previouslyAvailable = call.cameraInputAvailable;
      call.cameraInputAvailable = setCallDeviceOptions(camera, devices, "videoinput", call.cameraInputId, "Camera");
      if (!call.cameraInputAvailable && call.cameraCapture) {
        void stopCallCamera();
        showToast("Selected camera unavailable. Camera sharing stopped.", "info");
      } else if (call.cameraInputAvailable !== previouslyAvailable) {
        renderCallCamera();
      }
    } catch (_err) {
      if (call.devicesQuery === query && !call.audioOutputBlocked) {
        el("call-audio-device-status").textContent = "Could not refresh call devices.";
      }
    }
  }

  async function changeCallAudioInput() {
    const call = state.call;
    const selected = el("call-audio-input").value;
    if (!state.unlocked || !call.joinedRoomId || selected === call.audioInputId) {
      return;
    }
    call.audioInputId = selected;
    if (call.micCapture) {
      const restart = call.audioActive && call.pushToTalk === null;
      stopMicCaptureNodes();
      if (restart) {
        await startCallMicrophone();
      } else {
        renderCallDeck();
      }
    }
  }

  async function changeCallAudioOutput() {
    const call = state.call;
    const output = el("call-audio-output");
    const status = el("call-audio-device-status");
    const ctx = call.playbackCtx;
    const deviceId = output.value;
    if (!state.unlocked || !call.joinedRoomId || call.audioOutputSwitch ||
        typeof ctx?.setSinkId !== "function" || (deviceId === call.audioOutputId && !call.audioOutputBlocked)) {
      return;
    }
    const change = { deviceId };
    call.audioOutputSwitch = change;
    output.disabled = true;
    status.textContent = "Switching speaker…";
    updateCallPlaybackGain();
    try {
      await ctx.setSinkId(deviceId);
      if (call.audioOutputSwitch === change) {
        call.audioOutputId = deviceId;
        call.audioOutputBlocked = false;
        status.textContent = "Speaker selected.";
      }
    } catch (_err) {
      if (call.audioOutputSwitch === change) {
        status.textContent = call.audioOutputBlocked ? "Speaker unavailable. Choose an output to resume call audio." :
          "Could not switch speakers. Call audio uses the previous output.";
      }
    } finally {
      if (call.audioOutputSwitch === change) {
        call.audioOutputSwitch = null;
        output.disabled = false;
        output.value = call.audioOutputId;
        if (call.audioOutputBlocked) {
          output.selectedIndex = -1;
        }
        updateCallPlaybackGain();
      }
    }
  }

  const callKeys = { talk: "btn-call-push-to-talk", mute: "btn-call-audio-toggle", deafen: "btn-call-deafen-toggle" };
  const standardTransmit = Object.freeze({ mode: "standard", talk: "", mute: "", deafen: "" });

  function callSettingId(roomId) {
    // Both forms address the same channel in the daemon.
    return typeof roomId === "string" && roomId.startsWith("channel-chan-") ? roomId.slice(8) : roomId;
  }

  // A discussion and a broadcast share membership, never media or settings.
  function callChannelId(room) {
    return room?.startsWith("broadcast-") ? room.slice("broadcast-".length) : callSettingId(room);
  }

  function broadcastRole(room) {
    if (!room?.startsWith("broadcast-")) return "";
    const account = state.account?.account_id;
    const space = callSpace(room);
    if (!space?.owner_id || !space.members.includes(account) ||
        !space.channels.some(ch => ch.channel_id === callChannelId(room))) return "unavailable";
    return space.owner_id === account ? "owner" : "listener";
  }

  function chooseCallFormat() {
    if (!state.unlocked || state.call.joining || state.call.joinedRoomId) return;
    const room = resolvedCallRoomId();
    const channel = callChannelId(room);
    if (!callSpace(room)?.channels.some(ch => ch.channel_id === channel)) return;
    el("call-custom-room-input").value = el("call-format").value === "broadcast"
      ? "broadcast-" + channel : channel;
    renderCallDeck();
  }

  function transmitSettings() {
    const room = state.call.joinedRoomId;
    const settings = state.call.transmitSettings.get(callSettingId(room)) || standardTransmit;
    const role = broadcastRole(room);
    return role && role !== "owner" ? { ...settings, mode: "listen" } : settings;
  }

  function callSpace(roomId) {
    const id = callChannelId(roomId);
    if (!id || id.startsWith("dm-")) return null;
    return state.spaces.find(space => space.space_id === id || space.channels.some(ch => ch.channel_id === id));
  }

  function callAudience(roomId, space = callSpace(roomId)) {
    const id = callSettingId(roomId);
    if (id.startsWith("dm-")) return "Direct call with " + recipientName(id.slice(3));
    if (space) {
      const channel = space.channels.find(item => item.channel_id === callChannelId(id));
      const role = broadcastRole(id);
      if (role && channel) {
        const audience = space.name + " / #" + channel.name + " · Private broadcast · ";
        if (role === "unavailable") return audience + "Check Space membership before joining.";
        return audience + (role === "owner"
          ? "Only you can present. Any Space member can join and receive your audio, camera and screen."
          : "Listen only. Only the Space owner can present. All Space members can see who joins.");
      }
      return space.name + (channel ? " / #" + channel.name : "") +
        " · Any member of this Space can join without approval.";
    }
    // Unknown room IDs could also be real channels missing from a stale local list.
    return "Custom room · An unmatched name is local only. Any Space member can join a Space call.";
  }

  function callActionsForKey(settings, key) {
    return key ? Object.keys(callKeys).filter(action => settings[action] === key) : [];
  }

  function renderChannelControls(roomId) {
    const controls = el("call-transmit-controls");
    controls.classList.toggle("hidden", !roomId);
    if (!roomId) controls.open = false;
    const settings = transmitSettings();
    el("call-transmit-mode").value = settings.mode;
    el("call-transmit-mode").disabled = broadcastRole(roomId) === "listener";
    const conflicts = new Set();
    for (const [action, buttonId] of Object.entries(callKeys)) {
      const key = settings[action];
      const select = el("call-" + action + "-key");
      select.value = key;
      const conflict = callActionsForKey(settings, key).length > 1;
      if (conflict) conflicts.add(key);
      select.setAttribute("aria-invalid", String(conflict));
      const enabled = roomId && state.call.deckOpen && !conflict &&
        (action === "deafen" || settings.mode !== "listen");
      const bindings = action === "talk" ? ["Space", "Enter"] : [];
      if (enabled && key) bindings.push(key);
      if (bindings.length) el(buttonId).setAttribute("aria-keyshortcuts", bindings.join(" "));
      else el(buttonId).removeAttribute("aria-keyshortcuts");
    }
    const status = el("call-key-status");
    const message = conflicts.size ? "Shortcut conflict on " + [...conflicts].join(", ") +
      ". These keys are off until you choose different shortcuts." : "";
    if (status.textContent !== message) status.textContent = message;
  }

  function changeChannelControls() {
    const room = state.call.joinedRoomId;
    if (!state.unlocked || !room) return;
    const mode = broadcastRole(room) === "listener" ? "listen" : el("call-transmit-mode").value;
    if (!["standard", "hold", "listen"].includes(mode)) return;
    const settings = { mode };
    for (const action of Object.keys(callKeys)) {
      const key = el("call-" + action + "-key").value;
      settings[action] = /^[VMDTBGN]$/.test(key) ? key : "";
    }
    const changedMode = mode !== transmitSettings().mode;
    state.call.transmitSettings.set(callSettingId(room), settings);
    if (changedMode) {
      stopMicCaptureNodes();
      if (mode === "listen" || (mode === "hold" && state.call.screenCapture?.tabAudio)) {
        void stopSharingScreen();
      }
      if (mode === "listen") void stopCallCamera();
    } else {
      stopPushToTalk();
    }
    renderCallDeck();
  }

  function composingKey(event) {
    return event.isComposing || event.keyCode === 229;
  }

  function plainCallKey(event) {
    return !event.defaultPrevented && !composingKey(event) &&
      !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey;
  }

  function typingTarget(target) {
    return target?.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target?.tagName) ||
      target?.closest?.('[role="textbox"], [role="combobox"], [contenteditable="true"]');
  }

  function callShortcut(event) {
    const call = state.call;
    if (!plainCallKey(event) || event.repeat || !call.joinedRoomId || !call.deckOpen ||
        !state.unlocked || !state.streamConnected || document.hidden || document.hasFocus?.() === false ||
        activeModal || !el("modal-backdrop").classList.contains("hidden") ||
        document.getElementById("relay-trust-dialog")?.open ||
        typingTarget(event.target) || typingTarget(document.activeElement) ||
        (phoneLayout?.matches && el("workspace-grid").dataset.phonePane !== "conversation")) return;
    const key = String(event.key || "").toUpperCase();
    const actions = callActionsForKey(transmitSettings(), key);
    if (actions.length !== 1) return;
    event.preventDefault();
    if (actions[0] === "talk") return startPushToTalk("shortcut-" + (event.code || key));
    if (actions[0] === "deafen") return toggleCallDeafen();
    // A mute shortcut must never request permission or switch audio back on.
    stopMicCaptureNodes();
    renderCallDeck();
  }

  function resolvedCallRoomId() {
    const custom = el("call-custom-room-input").value.trim();
    if (custom) {
      return custom.startsWith("WBG0:") ? "dm-" + custom : callSettingId(custom);
    }
    const scope = currentScope();
    if (scope) {
      return callSettingId(scope.kind + "-" + scope.id);
    }
    return "lobby";
  }

  async function refreshActiveCalls() {
    const call = state.call;
    const roomId = call.joinedRoomId;
    const session = state.mediaSession;
    const observation = call.rosterObservation;
    const request = ++call.rosterRequest;
    const isCurrent = () => state.unlocked && state.mediaSession === session &&
      call.joinedRoomId === roomId && call.rosterRequest === request &&
      call.rosterObservation === observation;
    try {
      const res = await apiRequest("GET", "/api/v1/calls/active");
      if (!isCurrent()) {
        return;
      }
      applyActiveCalls(res.calls ?? res.rooms);
      renderCallDeck();
    } catch (err) {
      if (isCurrent()) {
        call.rosterConfirmed = false;
        renderCallDeck();
        showToast("Could not query active calls: " + err.message, "error");
      }
    }
  }

  async function joinCallRoom() {
    if (!state.unlocked || state.call.joinedRoomId || state.call.joining) return;
    const roomId = resolvedCallRoomId();
    const session = state.mediaSession;
    const restriction = callRestriction(roomId);
    if (restriction) {
      showToast(restriction, "error");
      return;
    }
    const joining = { roomId };
    state.call.joining = joining;
    renderCallDeck();
    try {
      ensurePlaybackAudioContext();
      const res = await apiRequest("POST", "/api/v1/calls/join", { room_id: roomId });
      if (session !== state.mediaSession || !state.unlocked) return;
      if (resolvedCallRoomId() !== roomId) {
        await apiRequest("POST", "/api/v1/calls/leave", { room_id: roomId });
        return;
      }
      state.call.joinedRoomId = roomId;
      if (endRestrictedCall()) return;
      if (Array.isArray(res.participants)) {
        applyCallRoster(res.participants);
        if (!state.call.joinedRoomId) {
          renderCallDeck();
          return;
        }
      } else if (state.account && state.account.account_id) {
        setCallParticipants([state.account.account_id]);
      }
      await refreshActiveCalls();
      if (session !== state.mediaSession || state.call.joinedRoomId !== roomId) return;
      renderCallDeck();
      showToast("Joined encrypted call room.", "success");
    } catch (err) {
      showToast("Failed joining call room: " + err.message, "error");
    } finally {
      if (state.call.joining === joining) {
        state.call.joining = null;
        renderCallDeck();
      }
    }
  }

  function stopMicCaptureNodes() {
    const call = state.call;
    releaseVoiceSource(call.micCapture);
    call.micCapture = null;
    call.pushToTalk = null;
    call.audioActive = false;
    if (call.audioTimer) {
      window.clearInterval(call.audioTimer);
      call.audioTimer = null;
    }
    const stream = call.mediaStream;
    call.mediaStream = null;
    stream?.getTracks().forEach((track) => track.stop());
    const meter = el("call-audio-meter");
    if (meter) {
      meter.style.width = "0%";
    }
  }

  function releaseVoiceSource(capture) {
    const source = capture?.voice;
    if (!source) return;
    capture.voice = null;
    renderVoicePriority();
    if (source.processor) source.processor.onaudioprocess = null;
    for (const node of [source.processor, source.input, source.silence]) {
      try { node?.disconnect(); } catch (_err) { /* Already disconnected. */ }
    }
    try { void source.ctx.close().catch(() => {}); } catch (_err) { /* Already closed. */ }
  }

  function stopAllCallMedia() {
    state.call.joinedRoomId = null;
    el("call-audience-details").open = false;
    el("call-audience").textContent = "";
    renderChannelControls(null);
    stopMicCaptureNodes();
    stopScreenCapture();
    stopCallCamera(false);
    clearCallCameraView();
    state.call.lastCameraSequence = 0;
    clearScreenView();
    clearRemoteScreenView();
    state.call.screenSequences.clear();
    if (state.call.playbackCtx) {
      try {
        void state.call.playbackCtx.close().catch(() => {});
      } catch (_err) {
        // Ignore close error
      }
      state.call.playbackCtx = null;
    }
    state.call.playbackGain = null;
    setCallParticipants([]);
    state.call.departed.clear();
    state.call.participantAudio.clear();
    el("call-participant-audio").open = false;
    state.call.deafened = false;
    state.call.audioInputId = "";
    state.call.audioOutputId = "";
    state.call.devicesQuery = null;
    state.call.audioOutputSwitch = null;
    state.call.audioOutputBlocked = false;
    state.call.cameraInputId = "";
    state.call.cameraInputAvailable = true;
    el("call-devices").open = false;
    setCallDeviceOptions(el("call-audio-input"), [], "audioinput", "", "Microphone");
    setCallDeviceOptions(el("call-audio-output"), [], "audiooutput", "", "Speaker");
    setCallDeviceOptions(el("call-camera-input"), [], "videoinput", "", "Camera");
    el("call-audio-device-status").textContent = "";
  }

  async function leaveCallRoom() {
    const roomId = state.call.joinedRoomId;
    const screenStopped = stopSharingScreen();
    const cameraStopped = stopCallCamera();
    stopAllCallMedia();
    renderCallDeck();
    if (roomId) {
      try {
        await Promise.all([screenStopped, cameraStopped]);
        await apiRequest("POST", "/api/v1/calls/leave", { room_id: roomId });
      } catch (_err) {
        // Best-effort leave notification
      }
    }
    renderCallDeck();
    showToast("Left encrypted call room.", "info");
  }

  function buildSyntheticWbgPcmTone(phaseSeed) {
    const sampleRate = 8000;
    const count = 1360; // 170 ms at 8000 Hz
    const samples = new Float32Array(count);
    for (let i = 0; i < count; i += 1) {
      const angle = ((phaseSeed + i) * 2 * Math.PI * 440) / sampleRate;
      samples[i] = Math.sin(angle) * 0.28;
    }
    return encodeWbgPcmPacket(samples, sampleRate, WBG_CODEC_MULAW);
  }

  async function transmitAudioPacket(encodedPacket, capture = null) {
    const call = state.call;
    const mode = transmitSettings().mode;
    if (mode === "listen" || (mode === "hold" && call.pushToTalk === null)) return;
    const allowed = capture && capture === call.screenCapture
      ? call.screenActive && capture.tabAudio
      : call.audioActive && capture === call.micCapture;
    if (!state.unlocked || !state.streamConnected || !call.joinedRoomId || !allowed) {
      return;
    }
    el("call-audio-meter").style.width = encodedPacket.levelPct + "%";
    try {
      await apiRequest("POST", "/api/v1/calls/frame", {
        room_id: state.call.joinedRoomId,
        kind: "audio",
        data_b64: bytesToBase64(encodedPacket.bytes),
      });
      state.call.txAudioFrames += 1;
      renderCallTelemetry();
    } catch (_err) {
      // Ignore transient frame drop
    }
  }

  async function toggleCallAudio() {
    const call = state.call;
    if (!state.unlocked || !call.joinedRoomId || call.screenCapture?.tabAudio) {
      return;
    }
    if (call.audioActive || call.micCapture) {
      stopMicCaptureNodes();
      renderCallDeck();
      return;
    }
    if (!state.streamConnected || transmitSettings().mode !== "standard") return;

    if (typeof navigator.mediaDevices?.getUserMedia !== "function") {
      call.audioActive = true;
      let tick = 0;
      call.audioTimer = window.setInterval(() => {
        tick += 1360;
        transmitAudioPacket(buildSyntheticWbgPcmTone(tick));
      }, 170);
      renderCallDeck();
      return;
    }
    await startCallMicrophone();
  }

  async function startPushToTalk(trigger) {
    const call = state.call;
    if (transmitSettings().mode === "listen" || document.getElementById("relay-trust-dialog")?.open ||
        !state.unlocked || !state.streamConnected || !call.joinedRoomId || !call.deckOpen || document.hidden ||
        !el("modal-backdrop").classList.contains("hidden") || call.audioActive || call.micCapture ||
        call.screenCapture?.tabAudio ||
        typeof navigator.mediaDevices?.getUserMedia !== "function") {
      return;
    }
    call.pushToTalk = trigger;
    await startCallMicrophone();
  }

  function stopPushToTalk() {
    if (state.call.pushToTalk !== null) {
      stopMicCaptureNodes();
      renderCallDeck();
    }
  }

  // Limit picture work before drawing or encoding. A slow request from a
  // previous capture must never throttle the next call or delay stop frames.
  function voiceBackedUp() {
    return state.call.micCapture?.voice?.inFlight >= 2 || state.call.screenCapture?.voice?.inFlight >= 2;
  }

  function renderVoicePriority() {
    el("call-voice-priority").classList.toggle("hidden", !voiceBackedUp());
  }

  async function startVoiceSource(capture, stream, current) {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    let ctx;
    try {
      ctx = new AudioCtx({ sampleRate: CALL_TARGET_SAMPLE_RATE });
    } catch (_rateErr) {
      ctx = new AudioCtx();
    }
    const voice = { ctx, inFlight: 0 };
    capture.voice = voice;
    if (ctx.state === "suspended") {
      await ctx.resume();
    }
    if (capture.voice !== voice || !current()) {
      return;
    }

    const src = ctx.createMediaStreamSource(stream);
    const processor = ctx.createScriptProcessor(CALL_PACKET_SAMPLES, 1, 1);
    const zeroGain = ctx.createGain();
    voice.input = src;
    voice.processor = processor;
    voice.silence = zeroGain;
    zeroGain.gain.value = 0;

    let sampleQueue = [];
    processor.onaudioprocess = (ev) => {
      if (capture.voice !== voice || !current()) {
        return;
      }
      const inputData = ev.inputBuffer.getChannelData(0);
      const resampled = resampleFloat32Mono(
        inputData,
        ctx.sampleRate || CALL_TARGET_SAMPLE_RATE,
        CALL_TARGET_SAMPLE_RATE
      );
      for (let i = 0; i < resampled.length; i += 1) {
        sampleQueue.push(resampled[i]);
      }
      while (sampleQueue.length >= CALL_PACKET_SAMPLES) {
        const chunk = Float32Array.from(sampleQueue.slice(0, CALL_PACKET_SAMPLES));
        sampleQueue = sampleQueue.slice(CALL_PACKET_SAMPLES);
        if (voice.inFlight < 2) {
          voice.inFlight += 1;
          if (voice.inFlight === 2) renderVoicePriority();
          const pkt = encodeWbgPcmPacket(chunk, CALL_TARGET_SAMPLE_RATE, WBG_CODEC_MULAW);
          transmitAudioPacket(pkt, capture).finally(() => {
            voice.inFlight -= 1;
            if (voice.inFlight === 1 && capture.voice === voice) renderVoicePriority();
          });
        }
      }
    };

    src.connect(processor);
    processor.connect(zeroGain);
    zeroGain.connect(ctx.destination);
  }

  async function startCallMicrophone() {
    const call = state.call;
    const mode = transmitSettings().mode;
    if (mode === "listen" || (mode === "hold" && call.pushToTalk === null)) return;
    if (!state.unlocked || !state.streamConnected || !call.joinedRoomId || call.screenCapture?.tabAudio) return;
    const capture = {};
    call.micCapture = capture;
    renderCallDeck();
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: {
          echoCancellation: true,
          noiseSuppression: true,
          autoGainControl: true,
          channelCount: 1,
          ...(call.audioInputId ? { deviceId: { exact: call.audioInputId } } : {}),
        },
      });
      // Browser permission can resolve even after the user has canceled or left.
      if (call.micCapture !== capture) {
        stream.getTracks().forEach((track) => track.stop());
        return;
      }
      call.mediaStream = stream;
      const tracks = stream.getAudioTracks();
      if (!tracks.some((track) => track.readyState === "live")) {
        throw new Error("Microphone stream has no live audio");
      }
      for (const track of tracks) {
        track.addEventListener("ended", () => {
          if (call.micCapture === capture) {
            stopMicCaptureNodes();
            renderCallDeck();
          }
        }, { once: true });
      }

      await startVoiceSource(capture, stream, () => call.micCapture === capture);
      if (call.micCapture !== capture) return;
      call.audioActive = true;
      void refreshCallDevices();
    } catch (_err) {
      if (call.micCapture !== capture) {
        return;
      }
      stopMicCaptureNodes();
      showToast("Microphone unavailable. Audio is off.", "info");
    }

    renderCallDeck();
  }

  function toggleCallDeafen() {
    if (!state.call.joinedRoomId) {
      return;
    }
    state.call.deafened = !state.call.deafened;
    updateCallPlaybackGain();
    if (state.call.deafened) {
      for (const participant of state.call.participantAudio.values()) {
        clearParticipantPlayback(participant);
      }
      showToast("Speaker output deafened for this call.", "info");
    } else {
      ensurePlaybackAudioContext();
      showToast("Speaker output restored.", "info");
    }
    renderCallDeck();
  }

  function drawTestCardToCanvas(canvas, labelText, counter) {
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      return;
    }
    const w = canvas.width;
    const h = canvas.height;
    ctx.fillStyle = "#09101c";
    ctx.fillRect(0, 0, w, h);

    const palette = ["#10b981", "#3b82f6", "#6366f1", "#f59e0b"];
    for (let i = 0; i < palette.length; i += 1) {
      ctx.fillStyle = palette[i];
      const barX = ((counter * 28 + i * 150) % w);
      ctx.fillRect(barX, 24 + i * 26, 110, 14);
    }

    ctx.strokeStyle = "#10b981";
    ctx.lineWidth = 2;
    ctx.strokeRect(14, 14, w - 28, h - 28);

    ctx.fillStyle = "#e2e8f0";
    ctx.font = "bold 16px monospace";
    ctx.fillText("WBG0 ENCRYPTED SCREEN FRAME", 28, h - 68);
    ctx.fillStyle = "#6ee7b7";
    ctx.font = "13px monospace";
    ctx.fillText(labelText, 28, h - 42);
    ctx.fillStyle = "#94a3b8";
    ctx.fillText("Timestamp: " + new Date().toISOString(), 28, h - 22);
    refreshScreenZoom(canvas);
  }

  function releaseScreenDecode(view) {
    if (view?.releaseDecode) {
      const release = view.releaseDecode;
      view.releaseDecode = null;
      release();
    }
  }

  function clearRemoteScreenView() {
    if (state.call.screenView?.sender) {
      clearScreenView();
    }
    for (const sender of state.call.screenTiles.keys()) clearScreenTile(sender);
  }

  function clearScreenTile(sender) {
    const tiles = state.call.screenTiles;
    const tile = tiles.get(sender);
    if (!tile) return;
    tiles.delete(sender);
    window.clearTimeout(tile.timer);
    releaseScreenDecode(tile);
    tile.canvas.getContext("2d")?.clearRect(0, 0, tile.canvas.width, tile.canvas.height);
    tile.button.remove();
    el("screen-share-others").classList.toggle("hidden", tiles.size === 0);
    renderCallToggle();
    if (state.call.screenLightbox === tile.canvas) closeModals();
  }

  function refreshScreenZoom(canvas) {
    // Only mirror the selected presenter, after the source frame has passed its freshness checks.
    if (state.call.screenLightbox !== canvas) return;
    el("lightbox-screen").getContext("2d")?.drawImage(canvas, 0, 0);
  }

  function enlargeScreen(canvas, opener, label) {
    clearImageLightbox();
    el("lightbox-title").textContent = label + " · View only";
    el("lightbox-img").classList.add("hidden");
    el("lightbox-download").classList.add("hidden");
    const zoom = el("lightbox-screen");
    zoom.width = canvas.width;
    zoom.height = canvas.height;
    zoom.classList.remove("hidden");
    state.call.screenLightbox = canvas;
    refreshScreenZoom(canvas);
    openModal("modal-lightbox");
    lightboxOpener = opener;
    const close = el("btn-close-lightbox");
    close.setAttribute("aria-label", "Close screen view");
    close.focus();
  }

  function remoteScreenView(sender) {
    const { screenView, screenTiles } = state.call;
    const previous = screenTiles.get(sender);
    if (!previous && (!screenView || screenView.sender === sender ||
        (!screenView.sender && !state.call.screenActive))) {
      if (screenView && screenView.sender !== sender) clearScreenView();
      return showScreenView(sender, true);
    }
    if (!previous && screenTiles.size >= MAX_ADDITIONAL_SCREENS) return null;
    let button = previous?.button;
    let canvas = previous?.canvas;
    if (previous) {
      window.clearTimeout(previous.timer);
      releaseScreenDecode(previous);
    } else {
      button = makeEl("button", "screen-share-tile");
      button.type = "button";
      const label = resolveAuthorLabel(sender) + "’s screen";
      button.setAttribute("aria-label", "Enlarge " + label);
      canvas = document.createElement("canvas");
      canvas.width = 640;
      canvas.height = 320;
      button.appendChild(canvas);
      button.appendChild(makeEl("span", "", label));
      button.addEventListener("click", () => {
        if (screenTiles.get(sender)?.canvas === canvas) enlargeScreen(canvas, button, label);
      });
      const others = el("screen-share-others");
      others.appendChild(button);
      others.classList.remove("hidden");
    }
    // A new view per frame prevents late image callbacks from painting over
    // a newer picture, a stopped presenter or a reused canvas.
    const view = { sender, canvas, button, releaseDecode: null };
    screenTiles.set(sender, view);
    view.timer = window.setTimeout(function expireScreenTile() {
      if (screenTiles.get(sender) === view) clearScreenTile(sender);
    }, SCREEN_IDLE_MS);
    return view;
  }

  function stopScreenSharingOnDisconnect() {
    if (state.call.screenCapture) {
      void stopSharingScreen();
      showToast("Screen sharing ended when the connection was lost.", "info");
    }
    clearRemoteScreenView();
    renderScreenSharingControl();
  }

  function clearScreenView() {
    window.clearTimeout(state.call.screenIdleTimer);
    state.call.screenIdleTimer = null;
    releaseScreenDecode(state.call.screenView);
    state.call.screenView = null;
    renderCallToggle();
    updateTestFrameControl();
    const canvas = el("screen-share-canvas");
    canvas.getContext("2d")?.clearRect(0, 0, canvas.width, canvas.height);
    if (!state.call.screenActive) {
      canvas.width = 640;
      canvas.height = 320;
    }
    canvas.classList.add("hidden");
    el("screen-share-panel").classList.add("hidden");
    el("screen-share-label").textContent = "";
    el("call-deck-body").classList.remove("showing-screen");
    el("screen-canvas-overlay").classList.remove("hidden");
    if (state.call.screenLightbox === canvas) {
      closeModals();
    }
  }

  function showScreenView(sender, expires) {
    window.clearTimeout(state.call.screenIdleTimer);
    releaseScreenDecode(state.call.screenView);
    const view = { sender, canvas: el("screen-share-canvas"), releaseDecode: null };
    state.call.screenView = view;
    el("screen-share-label").textContent = sender ? resolveAuthorLabel(sender) + "’s screen" :
      state.call.screenActive ? "Your screen" : "Test frame";
    el("screen-share-panel").classList.remove("hidden");
    el("call-deck-body").classList.add("showing-screen");
    el("screen-share-canvas").classList.remove("hidden");
    el("screen-canvas-overlay").classList.add("hidden");
    if (expires) {
      state.call.screenIdleTimer = window.setTimeout(clearScreenView, SCREEN_IDLE_MS);
    }
    return view;
  }

  function screenPictureRect(canvas, width, height) {
    if (!width || !height) {
      return null;
    }
    const scale = Math.min(canvas.width / width, canvas.height / height);
    const w = Math.max(1, Math.round(width * scale));
    const h = Math.max(1, Math.round(height * scale));
    return [Math.floor((canvas.width - w) / 2), Math.floor((canvas.height - h) / 2), w, h];
  }

  function drawScreenPicture(canvas, ctx, image, rect) {
    ctx.fillStyle = "#000";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(image, ...rect);
    refreshScreenZoom(canvas);
  }

  function renderScreenSharingControl() {
    updateTestFrameControl();
    const control = el("screen-sharing-control");
    const active = state.call.screenActive;
    const capture = state.call.screenCapture;
    const pending = Boolean(capture) && !active;
    el("call-screen-quality").disabled = Boolean(capture);
    const camera = state.call.cameraCapture;
    const toggle = el("btn-call-screen-toggle");
    toggle.disabled = !state.call.joinedRoomId || transmitSettings().mode === "listen" || Boolean(state.call.screenStop) ||
      (!state.streamConnected && !capture);
    toggle.textContent = active ? "Stop Screen" : pending ? "Cancel screen request" : "Share Screen";
    el("screen-sharing-actions").classList.toggle("hidden", !active && !pending);
    el("camera-sharing-actions").classList.toggle("hidden", !camera);
    control.classList.toggle("hidden", !active && !pending && !camera);
    const status = el("screen-sharing-status");
    let label = pending ? "Choosing a screen" : "";
    if (active) {
      label = "Sharing " + capture.surface + (capture.tabAudio ? " · Tab audio on" : " · Screen audio off");
      if (capture.picture) {
        label += " · " + capture.picture[2] + " × " + capture.picture[3] +
          " · Up to " + Math.ceil(1000 / capture.frameMs) + " fps";
      }
    }
    if (status.textContent !== label) {
      status.textContent = label;
    }
    // The emergency controls must remain in the accessible, tabbable
    // dialog, even when moving directly between two different panels.
    const parent = activeModal || el("screen-sharing-dock");
    if (control.parentNode !== parent) parent.appendChild(control);
    if (!active && !pending && !camera) {
      return;
    }
    el("btn-stop-screen-sharing").textContent = active ? "Stop screen sharing" : "Cancel screen request";
    el("camera-sharing-status").textContent = camera?.live ? "Camera is on" : "Waiting for camera permission";
    el("btn-stop-camera-sharing").textContent = camera?.live ? "Stop camera" : "Cancel camera request";
  }

  function stopScreenCapture() {
    const call = state.call;
    releaseVoiceSource(call.screenCapture);
    el("call-screen-audio").checked = false;
    call.screenCapture = null;
    call.screenActive = false;
    window.clearInterval(call.screenTimer);
    call.screenTimer = null;
    const stream = call.screenStream;
    call.screenStream = null;
    stream?.getTracks().forEach((track) => track.stop());
    renderScreenSharingControl();
    renderNotifyToggleButton();
  }

  function stopSharingScreen() {
    const call = state.call;
    const roomId = call.joinedRoomId;
    const wasSharing = call.screenActive;
    stopScreenCapture();
    if (call.screenView && !call.screenView.sender) {
      clearScreenView();
    }
    if (!wasSharing || !roomId) {
      renderCallDeck();
      return call.screenStop;
    }
    const session = state.mediaSession;
    const showIncompleteStop = () => {
      if (state.unlocked && state.mediaSession === session) {
        showToast("Screen capture stopped. Some viewers may briefly see the last picture.", "info");
      }
    };
    // The authenticated empty screen frame ends sharing. Queue it after the last picture.
    call.screenStop = Promise.resolve(call.screenSend)
      .then(async () => {
        if (!state.unlocked || state.mediaSession !== session) {
          return;
        }
        const { screen_stop: notice } = await apiRequest("POST", "/api/v1/calls/frame", {
          room_id: roomId,
          kind: "screen",
          data_b64: "",
        });
        if (notice && notice.submitted_routes < notice.recipient_count) {
          showIncompleteStop();
        }
      })
      .catch(showIncompleteStop)
      .finally(() => {
        call.screenStop = null;
        renderScreenSharingControl();
      });
    renderCallDeck();
    return call.screenStop;
  }

  function updateTestFrameControl() {
    el("btn-call-send-test-frame").disabled = Boolean(transmitSettings().mode === "listen" ||
      !state.call.joinedRoomId || state.call.screenCapture ||
      state.call.screenStop || state.call.screenView?.sender || !state.streamConnected);
  }

  async function sendTestScreenFrame() {
    if (el("btn-call-send-test-frame").disabled || voiceBackedUp()) {
      return;
    }
    const canvas = el("screen-share-canvas");
    const nextIdx = state.call.txScreenFrames + 1;
    drawTestCardToCanvas(
      canvas,
      "Room: " + shortId(state.call.joinedRoomId) + " · TX Frame #" + nextIdx,
      nextIdx
    );
    showScreenView(null, !state.call.screenActive);

    const dataUrl = canvas.toDataURL("image/png");
    const commaPos = dataUrl.indexOf(",");
    let dataB64 = "";
    if (commaPos >= 0) {
      dataB64 = dataUrl.slice(commaPos + 1);
    }
    try {
      await apiRequest("POST", "/api/v1/calls/frame", {
        room_id: state.call.joinedRoomId,
        kind: "screen",
        data_b64: dataB64,
      });
      state.call.txScreenFrames += 1;
      renderCallTelemetry();
    } catch (err) {
      showToast("Screen frame send failed: " + err.message, "error");
    }
  }

  async function configureTabAudio(capture, stream, videoTrack) {
    const audio = stream.getAudioTracks?.() || [];
    const track = audio[0];
    const current = () => state.call.screenCapture === capture && capture.tabAudio &&
      videoTrack.getSettings?.().displaySurface === "browser" &&
      videoTrack.readyState !== "ended" && !videoTrack.muted &&
      audio.length === 1 && track.readyState === "live" && !track.muted && track.enabled !== false;
    const dropAudio = () => {
      for (const item of audio) item.stop();
      if (!capture.tabAudio || state.call.screenCapture !== capture) return;
      capture.tabAudio = false;
      releaseVoiceSource(capture);
      renderScreenSharingControl();
      renderCallDeck();
      showToast("Tab sound is unavailable. Sharing video only.", "info");
    };
    // Picker options are hints. Never pass a system or unidentified audio
    // stream to Web Audio, even when the browser ignores those hints.
    if (!current()) {
      dropAudio();
      return;
    }
    track.addEventListener("ended", dropAudio, { once: true });
    track.addEventListener("mute", dropAudio, { once: true });
    try {
      await startVoiceSource(capture, stream, current);
      if (!current()) dropAudio();
    } catch (_err) {
      dropAudio();
    }
  }

  async function toggleScreenShare() {
    const call = state.call;
    const roomId = call.joinedRoomId;
    if (!roomId || call.screenStop || transmitSettings().mode === "listen") {
      return;
    }
    if (call.screenActive || call.screenCapture) {
      await stopSharingScreen();
      return;
    }
    if (!state.streamConnected) {
      return;
    }
    if (typeof navigator.mediaDevices?.getDisplayMedia !== "function") {
      showToast("Screen capture is unavailable in this browser.", "error");
      return;
    }
    const economy = el("call-screen-quality").value === "economy";
    const audioChoice = el("call-screen-audio");
    const tabAudio = Boolean(transmitSettings().mode === "standard" && audioChoice.checked && !call.audioActive && !call.micCapture);
    audioChoice.checked = false;
    const capture = { frameMs: economy ? 1000 : SCREEN_FRAME_MS, tabAudio };
    call.screenCapture = capture;
    closeMessageNotifications();
    renderNotifyToggleButton();
    renderScreenSharingControl();
    renderCallDeck();
    try {
      const stream = await navigator.mediaDevices.getDisplayMedia(tabAudio ? {
        video: { displaySurface: "browser" }, audio: true, systemAudio: "exclude",
        selfBrowserSurface: "exclude", surfaceSwitching: "exclude",
      } : { video: true, audio: false });
      if (call.screenCapture !== capture) {
        stream.getTracks().forEach((track) => track.stop());
        return;
      }
      call.screenStream = stream;
      const track = stream.getVideoTracks()[0];
      capture.surface = SCREEN_SURFACE_LABELS.get(track.getSettings?.().displaySurface) || "your selected screen";
      const endCapture = () => {
        if (call.screenCapture === capture) {
          void stopSharingScreen();
        }
      };
      track.addEventListener("ended", endCapture, { once: true });
      track.addEventListener("mute", endCapture, { once: true });
      stream.addEventListener?.("inactive", endCapture, { once: true });
      if (track.readyState === "ended" || track.muted) {
        endCapture();
        return;
      }
      await configureTabAudio(capture, stream, track);
      if (call.screenCapture !== capture) return;
      const video = document.createElement("video");
      video.muted = true;
      video.srcObject = stream;
      await video.play();
      if (call.screenCapture !== capture) {
        return;
      }
      const canvas = el("screen-share-canvas");
      canvas.width = economy ? 384 : 640;
      canvas.height = economy ? 192 : 320;
      const ctx = canvas.getContext("2d");
      capture.picture = screenPictureRect(canvas, video.videoWidth, video.videoHeight);
      call.screenActive = true;
      renderScreenSharingControl();
      clearScreenView();
      showScreenView(null, false);
      call.screenTimer = window.setInterval(() => {
        if (call.screenCapture !== capture || call.screenSend || !ctx || voiceBackedUp()) {
          return;
        }
        const rect = screenPictureRect(canvas, video.videoWidth, video.videoHeight);
        if (!rect) {
          return;
        }
        if (capture.picture?.[2] !== rect[2] || capture.picture?.[3] !== rect[3]) {
          capture.picture = rect;
          renderScreenSharingControl();
        }
        drawScreenPicture(canvas, ctx, video, rect);
        const url = canvas.toDataURL("image/jpeg", 0.68);
        call.screenSend = apiRequest("POST", "/api/v1/calls/frame", {
          room_id: roomId,
          kind: "screen",
          data_b64: url.slice(url.indexOf(",") + 1),
        }).then(() => {
          call.txScreenFrames += 1;
          renderCallTelemetry();
        }).catch(() => {
          // The next interval retries with a fresh picture.
        }).finally(() => { call.screenSend = null; });
      }, capture.frameMs);
      renderCallDeck();
    } catch (_err) {
      if (call.screenCapture === capture) {
        stopScreenCapture();
        renderCallDeck();
        showToast("Screen capture could not start.", "error");
      }
    }
  }

  function cameraContact() {
    const { joinedRoomId, participants } = state.call;
    if (broadcastRole(joinedRoomId) === "listener") {
      const owner = callSpace(joinedRoomId).owner_id;
      return participants.includes(owner) ? { contact_id: owner, alias: "Space owner" } : null;
    }
    if (!joinedRoomId?.startsWith("dm-")) {
      return null;
    }
    const peer = joinedRoomId.slice(3);
    return participants.includes(peer) && state.contacts.find((contact) =>
      contact.contact_id === peer && contact.verified) || null;
  }

  function canSendCamera() {
    const role = broadcastRole(state.call.joinedRoomId);
    return role ? role === "owner" : Boolean(cameraContact());
  }

  function renderCallCamera() {
    const { cameraCapture, cameraStop, cameraView, cameraInputAvailable } = state.call;
    const local = Boolean(cameraCapture?.live);
    const button = el("btn-call-camera-toggle");
    const canCapture = typeof navigator.mediaDevices?.getUserMedia === "function";
    const verifiedCall = canSendCamera();
    el("call-camera-device").classList.toggle("hidden", !canCapture || !verifiedCall);
    button.disabled = Boolean(transmitSettings().mode === "listen" || cameraStop || (!cameraCapture &&
      (!state.unlocked || document.hidden || !canCapture || !state.streamConnected || !verifiedCall ||
        !cameraInputAvailable)));
    button.title = !canCapture ? "Camera capture is unavailable in this browser." :
      !cameraInputAvailable ? "Select an available camera in Call devices." :
      broadcastRole(state.call.joinedRoomId) === "owner" ? "Share your camera with members who join this broadcast." :
      "Camera is available to the Space owner in a broadcast or to both people in a verified DM call.";
    button.textContent = cameraCapture ? (local ? "Stop camera" : "Cancel camera request") : "Start camera";
    button.setAttribute("aria-pressed", String(local));
    el("call-local-camera-tile").classList.toggle("hidden", !local);
    el("call-remote-camera-tile").classList.toggle("hidden", !cameraView);
    el("call-camera-panel").classList.toggle("hidden", !local && !cameraView);
    renderScreenSharingControl();
  }

  function clearCallCameraView() {
    const view = state.call.cameraView;
    if (view) {
      state.call.cameraView = null;
      window.clearTimeout(view.timer);
      el("call-remote-camera").removeAttribute("src");
      URL.revokeObjectURL(view.url);
      renderCallCamera();
    }
  }

  function stopCallCamera(notify = true) {
    const call = state.call;
    const capture = call.cameraCapture;
    if (!capture) {
      return call.cameraStop;
    }
    call.cameraCapture = null;
    window.clearInterval(capture.timer);
    el("call-local-camera").srcObject = null;
    capture.stream?.getTracks().forEach((track) => track.stop());
    if (notify && capture.live) {
      const session = state.mediaSession;
      const incomplete = () => {
        if (state.unlocked && state.mediaSession === session) {
          showToast("Camera stopped. Your contact may briefly see the last picture.", "info");
        }
      };
      call.cameraStop = Promise.resolve(capture.send).then(async () => {
        if (!state.unlocked || state.mediaSession !== session) {
          return;
        }
        const { camera_stop: receipt } = await apiRequest("POST", "/api/v1/calls/frame", {
          room_id: capture.roomId, kind: "camera", data_b64: "",
        });
        if (receipt && receipt.submitted_routes < receipt.recipient_count) {
          incomplete();
        }
      }).catch(incomplete).finally(() => {
        call.cameraStop = null;
        renderCallCamera();
      });
    }
    renderCallCamera();
    return call.cameraStop;
  }

  function changeCallCameraInput() {
    const call = state.call;
    const selected = el("call-camera-input").value;
    if (!state.unlocked || !canSendCamera() || selected === call.cameraInputId) {
      return;
    }
    call.cameraInputId = selected;
    call.cameraInputAvailable = true;
    if (call.cameraCapture) {
      showToast("Camera stopped. Choose Start camera to share the selected camera.", "info");
      return stopCallCamera();
    }
    renderCallCamera();
  }

  async function toggleCallCamera() {
    const call = state.call;
    if (call.cameraCapture) {
      return stopCallCamera();
    }
    if (transmitSettings().mode === "listen" || !state.unlocked || document.hidden || call.cameraStop || !call.cameraInputAvailable ||
        !state.streamConnected || !canSendCamera() ||
        typeof navigator.mediaDevices?.getUserMedia !== "function") {
      return;
    }
    const capture = { roomId: call.joinedRoomId, live: false };
    const video = el("call-local-camera");
    call.cameraCapture = capture;
    renderCallCamera();
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: false,
        video: {
          width: { ideal: 320 },
          height: { ideal: 240 },
          frameRate: { max: 6 },
          ...(call.cameraInputId ? { deviceId: { exact: call.cameraInputId } } : {}),
        },
      });
      if (call.cameraCapture !== capture) {
        stream.getTracks().forEach((track) => track.stop());
        return;
      }
      capture.stream = stream;
      const track = stream.getVideoTracks()[0];
      track.addEventListener("ended", () => {
        if (call.cameraCapture === capture) {
          void stopCallCamera();
        }
      }, { once: true });
      video.srcObject = stream;
      await video.play();
      if (call.cameraCapture !== capture) {
        return;
      }
      const canvas = document.createElement("canvas");
      canvas.width = 320;
      canvas.height = 240;
      const context = canvas.getContext("2d");
      if (!context) {
        throw new Error("Camera encoding unavailable");
      }
      capture.live = true;
      renderCallCamera();
      void refreshCallDevices();
      capture.timer = window.setInterval(() => {
        if (call.cameraCapture !== capture || capture.send || voiceBackedUp() || !video.videoWidth || !video.videoHeight) {
          return;
        }
        const scale = Math.min(canvas.width / video.videoWidth, canvas.height / video.videoHeight);
        const width = video.videoWidth * scale;
        const height = video.videoHeight * scale;
        context.clearRect(0, 0, canvas.width, canvas.height);
        context.drawImage(video, (canvas.width - width) / 2, (canvas.height - height) / 2, width, height);
        const jpeg = canvas.toDataURL("image/jpeg", 0.62);
        const data = jpeg.slice(jpeg.indexOf(",") + 1);
        if (!jpeg.startsWith("data:image/jpeg;base64,") || !data || data.length > CAMERA_BASE64_LIMIT) {
          return;
        }
        capture.send = apiRequest("POST", "/api/v1/calls/frame", {
          room_id: capture.roomId, kind: "camera", data_b64: data,
        }).catch((error) => {
          if (call.cameraCapture === capture && (error.status === 400 || error.status === 403)) {
            stopCallCamera(false);
            showToast("Camera sharing needs an updated build and both people in the verified DM call.", "info");
          }
        }).finally(() => { capture.send = null; });
      }, CAMERA_FRAME_MS);
    } catch (_err) {
      if (call.cameraCapture === capture) {
        stopCallCamera(false);
        showToast("Camera could not start. Check camera access for this browser.", "error");
      }
    }
  }

  function showCallCamera(data, rawB64) {
    const call = state.call;
    const contact = cameraContact();
    const seq = Number(data.seq);
    if (!contact || data.sender_id !== contact.contact_id || !Number.isSafeInteger(seq) ||
        seq <= call.lastCameraSequence) {
      return;
    }
    call.lastCameraSequence = seq;
    if (!rawB64) {
      clearCallCameraView();
      return;
    }
    if (document.hidden || !state.streamConnected || rawB64.length > CAMERA_BASE64_LIMIT) {
      return;
    }
    const bytes = base64ToBytes(rawB64);
    if (bytes[0] !== 0xff || bytes[1] !== 0xd8) {
      return;
    }
    const old = call.cameraView;
    const view = { url: URL.createObjectURL(new Blob([bytes], { type: "image/jpeg" })) };
    view.timer = window.setTimeout(() => {
      if (call.cameraView === view) {
        clearCallCameraView();
      }
    }, SCREEN_IDLE_MS);
    call.cameraView = view;
    el("call-remote-camera").src = view.url;
    el("call-remote-camera-label").textContent = contact.alias + "’s camera";
    if (old) {
      window.clearTimeout(old.timer);
      URL.revokeObjectURL(old.url);
    }
    renderCallCamera();
  }

  function handleIncomingCallFrame(data) {
    if (!state.call.joinedRoomId || callSettingId(data.room_id) !== state.call.joinedRoomId ||
        state.call.departed.has(data.sender_id)) {
      return;
    }
    const role = broadcastRole(state.call.joinedRoomId);
    if (role && (role !== "listener" || data.sender_id !== callSpace(state.call.joinedRoomId)?.owner_id ||
        !state.call.participants.includes(data.sender_id))) return;
    const kind = String(data.kind || "audio");
    const rawB64 = String(data.data_b64 || "");
    if (kind === "screen") {
      const sender = String(data.sender_id || "");
      if (!sender || sender === state.account?.account_id) {
        return;
      }
      const seq = Number(data.seq);
      const last = state.call.screenSequences.get(sender) || 0;
      if (!Number.isSafeInteger(seq) || seq <= last) {
        return;
      }
      state.call.screenSequences.set(sender, seq);
      if (!rawB64) {
        if (state.call.screenView?.sender === sender) {
          clearScreenView();
        }
        clearScreenTile(sender);
        return;
      }
      if (document.hidden) {
        return;
      }
      const bytes = base64ToBytes(rawB64);
      const view = remoteScreenView(sender);
      if (!view) return;
      if (!state.call.participants.includes(sender)) {
        setCallParticipants([...state.call.participants, sender]);
      }
      const { canvas } = view;
      const isCurrent = () => state.call.screenView === view || state.call.screenTiles.get(sender) === view;
      state.call.rxScreenFrames += 1;
      renderCallDeck();

      const isPng = bytes.length > 4 && bytes[0] === 0x89 && bytes[1] === 0x50;
      const isJpeg = bytes.length > 3 && bytes[0] === 0xff && bytes[1] === 0xd8;
      if (isPng || isJpeg) {
        const mime = choose(isPng, "image/png", "image/jpeg");
        const blob = new Blob([bytes], { type: mime });
        const tempUrl = URL.createObjectURL(blob);
        const img = new Image();
        view.releaseDecode = () => {
          img.onload = null;
          img.onerror = null;
          img.removeAttribute("src");
          URL.revokeObjectURL(tempUrl);
        };
        img.onload = () => {
          const ctx = canvas.getContext("2d");
          const rect = screenPictureRect(canvas, img.naturalWidth, img.naturalHeight);
          if (ctx && rect && isCurrent() && !document.hidden) {
            drawScreenPicture(canvas, ctx, img, rect);
          }
          releaseScreenDecode(view);
        };
        img.onerror = () => {
          if (state.call.screenView === view) {
            clearScreenView();
          } else if (state.call.screenTiles.get(sender) === view) {
            clearScreenTile(sender);
          }
        };
        img.src = tempUrl;
      } else {
        drawTestCardToCanvas(
          canvas,
          "RX Decrypted Screen Frame (" + bytes.length + " B) from " + shortId(data.sender_id || "peer"),
          state.call.rxScreenFrames
        );
      }
    } else if (kind === "camera") {
      showCallCamera(data, rawB64);
    } else if (kind === "audio" && rawB64) {
      const sender = String(data.sender_id || "");
      if (!sender) {
        return;
      }
      state.call.rxAudioFrames += 1;
      const decoded = decodeWbgPcmPacket(base64ToBytes(rawB64));
      el("call-audio-meter").style.width = decoded.levelPct + "%";
      if (!state.call.participants.includes(sender)) {
        setCallParticipants([...state.call.participants, sender]);
        renderCallDeck();
      }
      scheduleGaplessPcmPlayback(sender, decoded.samples, decoded.sampleRate);
      renderCallTelemetry();
    }
  }

  /* Rendering Functions */
  function renderTopRibbon() {
    renderComposeConnection();
    renderVerificationPolicy();
    const vaultDot = el("vault-status-dot");
    const vaultLabel = el("vault-status-label");
    const lockBtn = el("btn-quick-lock");
    if (state.unlocked) {
      vaultDot.className = "status-dot dot-emerald";
      vaultLabel.textContent = "SQLCipher Unlocked";
      lockBtn.classList.remove("hidden");
    } else {
      vaultDot.className = "status-dot dot-amber";
      vaultLabel.textContent = "Vault Locked";
      lockBtn.classList.add("hidden");
    }

    const activeDomain = computeActiveDomainLabel();
    const peers = state.peerCount + (state.peerCount === 1 ? " peer" : " peers");
    const route = !state.unlocked ? "Vault locked" :
      !state.streamConnected ? "Refreshing connection status…" :
      state.network?.active_mode === "offline" ? "Offline · Mesh connections off" :
      phoneOnlyNetwork() ? "Phone only · Set up a router in Chats" :
      state.relayAddr ? "Blind Relay · " + (state.network?.active_strict ? "Strict routing" :
        state.network?.single_relay ? "Single-router path possible" : peers) +
        " · " + state.relayAddr.split("#")[0] :
      state.network?.active_mode === "relay_only" ? "Router only · Waiting for a connected router" :
      state.peerCount ? "Direct connection · " + peers :
      state.offlineLaunch ? "Offline launch · Automatic connections off" :
      state.relayConnections?.entries?.some(entry => entry.role === "unavailable") ?
        "Relay unavailable · Messages queued locally" : state.network?.discovery_enabled ?
          "Waiting for a trusted router" : "Offline · No connected peers";
    const inactive = !state.unlocked || state.network?.active_mode === "offline" || phoneOnlyNetwork();
    const live = state.streamConnected && (state.relayAddr || state.peerCount > 0);
    el("mesh-status-dot").className = "status-dot " + (inactive ? "dot-muted" :
      live && !currentRoutingIssue(state.network?.diagnostics) ? "dot-emerald" : "dot-amber");
    el("mesh-status-label").textContent = route;
    el("mesh-route-status").textContent = route;
    el("mesh-modal-domain").textContent = activeDomain;
    el("mesh-modal-listen").textContent = state.listenAddr;
    el("mesh-modal-peer-count").textContent = String(state.peerCount);
    renderNotifyToggleButton();

    const streamDot = el("stream-status-dot");
    const streamLabel = el("stream-status-label");
    if (state.streamConnected) {
      streamDot.className = "status-dot dot-emerald";
      streamLabel.textContent = "NDJSON Live";
    } else if (state.unlocked) {
      streamDot.className = "status-dot dot-amber";
      streamLabel.textContent = "Reconnecting";
    } else {
      streamDot.className = "status-dot dot-muted";
      streamLabel.textContent = "Events Idle";
    }
  }

  function renderLocalAccountFooter() {
    const avatar = el("local-account-avatar");
    const alias = el("local-account-alias");
    const addrBtn = el("local-account-address");
    const idBtn = el("local-account-id");
    if (state.unlocked && state.account) {
      const handle = state.account.alias || "WBG0 Endpoint";
      const handleAddr = computeLocalHandleAddress();
      avatar.textContent = handle.slice(0, 2).toUpperCase();
      alias.textContent = handle;
      if (handleAddr) {
        addrBtn.classList.remove("hidden");
        addrBtn.textContent = handleAddr;
        addrBtn.title = "Click to copy handle address: " + handleAddr;
      } else {
        addrBtn.classList.add("hidden");
        addrBtn.textContent = "";
      }
      idBtn.textContent = shortId(state.account.account_id);
      idBtn.title = "Copy account ID";
    } else {
      avatar.textContent = "W";
      alias.textContent = "Locked Endpoint";
      addrBtn.classList.add("hidden");
      addrBtn.textContent = "";
      idBtn.textContent = "Unlock vault to load keys";
      idBtn.title = "";
    }
  }

  function renderVaultStageVisibility() {
    const gate = el("vault-gate-panel");
    const conv = el("conversation-panel");
    document.body.classList.toggle("vault-locked", !state.unlocked);
    el("vault-passphrase-form").classList.toggle("hidden", !state.unlocked);
    el("btn-modal-lock").classList.toggle("hidden", !state.unlocked);
    el("public-handle").classList.toggle("hidden", !state.unlocked);
    el("request-limits").classList.toggle("hidden", !state.unlocked);
    el("btn-profile-disk-use").classList.toggle("hidden", !state.unlocked);
    el("btn-offline-saves").classList.toggle("hidden", !state.unlocked);
    renderBrowserSessionControls();
    if (state.unlocked) {
      gate.classList.add("hidden");
      conv.classList.remove("hidden");
    } else {
      gate.classList.remove("hidden");
      conv.classList.add("hidden");
      renderVaultDiscovery();
    }
  }

  function renderVaultDiscovery() {
    const feedback = androidWebView ? {
      checking: "Checking for a vault on this phone…",
      found: "Vault found on this phone. Enter the original passphrase to unlock it.",
      missing: "No vault found in this app. If you already have one, check the original phone and Android user profile.",
      invalid: "This phone’s vault is incomplete or unreadable. Keep the app and its data intact.",
    } : {
      checking: "Checking for a vault…",
      found: "Vault files found. Enter your passphrase to verify and unlock them.",
      missing: "No vault found here. If you already have an account, find your original vault below.",
      invalid: "Invalid or incomplete vault. Select a folder with the original vault.db and matching vault.salt.",
      selection_required: "Multiple vaults found. Use the steps below to choose the vault for your account.",
      remembered_unavailable: "Your remembered vault is unavailable. Reconnect its drive or locate the original vault files, then restart.",
    };
    const status = el("gate-vault-discovery");
    const canUnlock = state.vaultStatus === "found";
    const hasProblem = Boolean(state.vaultUnlockError) ||
      ["missing", "invalid", "selection_required", "remembered_unavailable"].includes(state.vaultStatus);
    status.textContent = state.vaultUnlockError?.message || feedback[state.vaultStatus] || feedback.checking;
    status.classList.toggle("found", canUnlock && !state.vaultUnlockError);
    status.classList.toggle("problem", hasProblem);
    el("gate-vault-help").classList.toggle("hidden", androidWebView || !hasProblem);
    const canRecheck = ["checking", "missing", "invalid"].includes(state.vaultStatus) ||
      (canUnlock && Boolean(state.vaultUnlockError));
    el("gate-recheck-vault").classList.toggle("hidden", !canRecheck);
    el("gate-unlock-passphrase").disabled = !canUnlock;
    el("gate-unlock-button").disabled = !canUnlock;
    el("gate-create-button").disabled = state.vaultStatus !== "missing";
  }

  function renderSpaceRail() {
    const dmBtn = el("rail-dm-home");
    if (state.navMode === "dm") {
      dmBtn.classList.add("rail-item-active");
    } else {
      dmBtn.classList.remove("rail-item-active");
    }
    const dmChildren = Array.from(dmBtn.children || []);
    for (const b of dmChildren) {
      if (b && b.classList && b.classList.contains("rail-unread-badge") && b.parentNode) {
        b.parentNode.removeChild(b);
      }
    }
    const dmUnreadTotal = sumUnreadCounts(state.dmUnreadCounts);
    if (dmUnreadTotal > 0) {
      dmBtn.appendChild(makeEl("span", "rail-unread-badge", String(dmUnreadTotal)));
    }

    const list = el("rail-spaces-list");
    list.replaceChildren();
    for (const space of state.spaces) {
      const isActive = state.navMode === "space" && state.activeSpaceId === space.space_id;
      const btn = makeEl(
        "button",
        "rail-item" + choose(isActive, " rail-item-active", "")
      );
      btn.type = "button";
      btn.title = space.name + " (Epoch #" + space.epoch + ")";
      const initials = space.name
        .split(/\s+/)
        .map((w) => w.charAt(0))
        .join("")
        .slice(0, 2)
        .toUpperCase();
      btn.appendChild(makeEl("span", "rail-glyph", initials || "SP"));
      btn.appendChild(makeEl("span", "rail-epoch-tag", "E" + space.epoch));

      let spaceUnread = 0;
      for (const ch of space.channels) {
        spaceUnread += Number(state.unreadCounts.get(scopeKey("channel", ch.channel_id)) || 0);
      }
      if (spaceUnread > 0) {
        btn.appendChild(makeEl("span", "rail-unread-badge", String(spaceUnread)));
      }

      btn.addEventListener("click", () => {
        selectSpace(space.space_id);
      });
      list.appendChild(btn);
    }
  }

  function renderSidebar() {
    renderUnreadInbox();
    const dmPane = el("sidebar-dm-view");
    const spacePane = el("sidebar-space-view");
    el("btn-open-pending-dms").disabled = !state.unlocked;

    if (state.navMode === "dm") {
      dmPane.classList.remove("hidden");
      spacePane.classList.add("hidden");
      const contactsContainer = el("contacts-list");
      contactsContainer.replaceChildren();

      if (state.contacts.length === 0) {
        contactsContainer.appendChild(
          makeEl(
            "p",
            "muted-note",
            "No contacts yet. Connect via user@domain.tld handle or a 1-shot X3DH invite above."
          )
        );
        return;
      }

      for (const c of state.contacts) {
        const isCurrent = state.activeContactId === c.contact_id;
        const item = makeEl("button", "nav-item" + choose(isCurrent, " active", ""));
        item.type = "button";

        const main = makeEl("div", "nav-item-main");
        main.appendChild(makeEl("div", "nav-item-title", c.alias));
        main.appendChild(makeEl("div", "nav-item-sub", shortId(c.contact_id)));
        item.appendChild(main);

        const badge = makeEl(
          "span",
          "trust-pill " + choose(c.verified, "trust-verified", "trust-unverified"),
          choose(c.verified, "✓ Verified", "! Unverified")
        );
        item.appendChild(badge);

        const dmCount = state.dmUnreadCounts.get(c.contact_id) || 0;
        if (dmCount > 0) {
          item.appendChild(makeEl("span", "unread-badge", String(dmCount)));
        }

        item.addEventListener("click", () => selectDmContact(c.contact_id));
        contactsContainer.appendChild(item);
      }
    } else {
      dmPane.classList.add("hidden");
      spacePane.classList.remove("hidden");
      const space = state.spaces.find((s) => s.space_id === state.activeSpaceId);
      const container = el("channels-list");
      container.replaceChildren();

      if (!space) {
        el("space-header-title").textContent = "Space";
        el("space-epoch-badge").textContent = "Epoch #1";
        return;
      }

      el("space-header-title").textContent = space.name;
      el("space-epoch-badge").textContent = "Epoch #" + space.epoch;

      const groups = [
        { kind: "text", label: "Text Channels", prefix: "#" },
        { kind: "media", label: "Media Vaults", prefix: "◈" },
        { kind: "voice", label: "Encrypted Voice & Screen", prefix: "🔊" },
      ];

      if (space.channels.length === 0) {
        container.appendChild(
          makeEl("p", "muted-note", "No channels yet. Click + Channel above to create #text, #media, or voice.")
        );
        return;
      }

      for (const grp of groups) {
        const matching = space.channels.filter((c) => c.kind === grp.kind);
        if (matching.length > 0) {
          container.appendChild(makeEl("div", "channel-group-header", grp.label));
          for (const ch of matching) {
            const active = state.activeChannelId === ch.channel_id;
            const btn = makeEl("button", "nav-item" + choose(active, " active", ""));
            btn.type = "button";
            const main = makeEl("div", "nav-item-main");
            const titleRow = makeEl("div", "nav-item-title");
            titleRow.appendChild(makeEl("span", "channel-prefix", grp.prefix));
            titleRow.appendChild(document.createTextNode(ch.name));
            main.appendChild(titleRow);
            btn.appendChild(main);

            const chKey = scopeKey("channel", ch.channel_id);
            const chCount =
              state.unreadCounts.get(chKey) || choose(state.unreadScopes.has(chKey), 1, 0);
            if (chCount > 0) {
              btn.appendChild(makeEl("span", "unread-badge", String(chCount)));
            }
            btn.addEventListener("click", () => {
              selectChannel(ch.channel_id);
            });
            container.appendChild(btn);
          }
        }
      }
    }
  }

  function verificationRequired(contactId) {
    return state.requireVerifiedContacts === true &&
      !state.contacts.some(c => c.contact_id === contactId && c.verified);
  }

  function dmSendRestricted(contactId) {
    return dmBlocked(contactId) || verificationRequired(contactId);
  }

  // The native share bar asks twice. Bind its one-use request to the visible
  // conversation before it passes any text across the WebView boundary.
  let androidShareTarget = null;

  // Leaving for the system picker destroys the entire WebView, including
  // drafts in conversations other than the one currently on screen. Pass
  // only a readiness bit to Android. Never export the drafts themselves.
  function canLeaveForAndroidPicker() {
    if (!state.unlocked || document.hidden || state.messageEdit || voiceNote ||
        state.stagedAttachments.length || el("compose-input").value ||
        el("thread-compose-input").value) return false;
    for (const [key, draft] of state.composeDrafts) {
      // The active textarea is authoritative until the next chat switch.
      if ((key !== state.composeDraftKey && draft.text) || draft.reply || draft.embed ||
          draft.sending || draft.dmSendAttempt) return false;
    }
    for (const draft of state.threadDrafts.values()) {
      if (draft.text || draft.sending) return false;
    }
    return true;
  }

  function emptyAndroidDm(request) {
    if (!androidWebView || typeof request !== "string" || !/^[a-f0-9]{32}$/.test(request) ||
        !state.streamConnected || document.visibilityState !== "visible" ||
        state.dmBlockUpdate || state.call.screenCapture) return null;
    const scope = viewedScope();
    const history = state.dmHistory;
    if (scope?.kind !== "dm" || !dmBlockContact() || dmSendRestricted(scope.id) ||
        history?.contactId !== scope.id || history.loading || history.failed) return null;
    const input = el("compose-input");
    const key = scopeKey("dm", scope.id);
    const draft = state.composeDrafts.get(key);
    if (state.composeDraftKey !== key || input.disabled || input.readOnly || input.value ||
        !input.getClientRects().length || getComputedStyle(input).visibility !== "visible" ||
        !draft || draft.text || draft.reply || draft.embed || draft.sending || draft.dmSendAttempt ||
        stagedAttachmentsForScope(scope).length) return null;
    return { request, history, draft, revision: draft.revision, session: state.mediaSession };
  }

  function addAndroidSharedText(event) {
    const pending = androidShareTarget;
    androidShareTarget = null;
    if (!pending || !event.cancelable) return;
    const target = emptyAndroidDm(event.detail?.request);
    if (!target || target.request !== pending.request || target.history !== pending.history ||
        target.session !== pending.session || target.draft !== pending.draft ||
        target.revision !== pending.revision) return;
    const text = event.detail?.text;
    if (typeof text !== "string" || text.length > 4096 || !text.trim() ||
        /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069\ud800-\udfff]/u.test(text)) return;
    // No input event, typing signal, URL preview, attachment lookup or send.
    target.draft.text = text;
    target.draft.revision += 1;
    el("compose-input").value = text;
    event.preventDefault();
    renderComposeStaging();
    el("compose-input").focus();
    showToast("Draft only. Check the recipient and text before sending.", "info");
  }

  function contactPolicyLabel(contactId) {
    if (dmBlocked(contactId)) return DM_BLOCKED_NOTE;
    const verified = state.contacts.some(c => c.contact_id === contactId && c.verified);
    if (state.requireVerifiedContacts === null) {
      return (verified ? "Verified" : "Unverified") + " contact · Verification policy unavailable";
    }
    if (state.requireVerifiedContacts === true) {
      return verified ? "Verified contact · Verified contacts only" :
        "Verified contacts only. Compare safety codes before sending.";
    }
    return verified ? "Verified contact · Verification optional" :
      "Unverified contact. You can send now or compare safety codes first.";
  }

  function renderVerificationPolicy() {
    if (dmSeedHints.size && !verifiedSeedContact(state.activeContactId)) clearDmSeedHints();
    if (relayRepairView?.target) renderSeedControls(relayRepairView);
    if (state.unlocked) endRestrictedCall();
    const available = state.unlocked && state.requireVerifiedContacts !== null;
    const toggle = el("require-verified-contacts");
    el("verification-policy-label").classList.toggle("hidden", !available);
    toggle.disabled = !available || state.verificationSaving;
    if (!state.verificationSaving) toggle.checked = available && state.requireVerifiedContacts;
    const scope = currentScope();
    const direct = state.unlocked && scope?.kind === "dm";
    const note = el("compose-verification");
    note.classList.toggle("hidden", !direct);
    note.classList.toggle("needs-verification", direct &&
      (dmBlocked(scope.id) || !state.contacts.some(c => c.contact_id === scope.id && c.verified)));
    note.textContent = direct ? contactPolicyLabel(scope.id) : "";
    if (direct && sameNameIds.has(scope.id)) {
      note.textContent += " Another account uses this name. Selected " + shortId(scope.id) + ".";
    }
    const draft = direct && state.composeDrafts.get(scopeKey("dm", scope.id));
    if (direct) el("btn-send-message").disabled = Boolean(draft?.sending) || dmSendRestricted(scope.id);
    if (attachmentShare) updateAttachmentShareButton();
    if (state.call.deckOpen) renderCallDeck();
  }

  async function changeVerificationPolicy() {
    if (!state.unlocked || state.requireVerifiedContacts === null || state.verificationSaving) return;
    const session = state.mediaSession;
    const required = el("require-verified-contacts").checked;
    state.verificationSaving = true;
    renderVerificationPolicy();
    try {
      const result = await apiRequest("POST", "/api/v1/account/verification-policy", {
        require_verified_contacts: required,
      });
      if (result.require_verified_contacts !== required) throw new Error("policy_not_saved");
      if (session === state.mediaSession) state.requireVerifiedContacts = required;
    } catch (_err) {
      if (session === state.mediaSession) showToast("Verification setting could not be confirmed. Check again before sending.", "error");
    } finally {
      if (session === state.mediaSession) {
        state.verificationSaving = false;
        renderVerificationPolicy();
      }
    }
  }

  function renderConversationHeader() {
    const scope = currentScope();
    renderDmRetention();
    renderVerificationPolicy();
    if (state.sharedVideoActivity && (scope?.kind !== "dm" || scope.id !== state.sharedVideoActivity.contactId)) {
      clearSharedVideoActivity();
    }
    if (voiceNote && !voiceNoteIsCurrent(voiceNote)) {
      closeModals();
    }
    el("btn-open-voice-note").classList.toggle("hidden", scope?.kind !== "dm");
    el("btn-open-commons-videos").classList.toggle("hidden", scope?.kind !== "dm");
    el("btn-open-images").classList.toggle("hidden", scope?.kind !== "dm");
    const prefix = el("conv-scope-prefix");
    const title = el("conv-title");
    const subtitle = el("conv-subtitle");
    const copyId = el("conv-contact-id");
    const epochChip = el("conv-epoch-chip");
    const verifyBtn = el("btn-verify-contact");
    const contact = state.unlocked && scope?.kind === "dm"
      ? state.contacts.find((item) => item.contact_id === scope.id)
      : null;
    const alertButton = el("btn-toggle-dm-alerts");
    alertButton.classList.toggle("hidden", !contact || !state.dmAlerts);
    alertButton.disabled = Boolean(state.dmAlertUpdate);
    alertButton.textContent = state.dmAlerts?.mutedContacts.has(contact?.contact_id)
      ? "Unmute alerts" : "Mute alerts";
    copyId.classList.toggle("hidden", !contact);
    copyId.textContent = contact ? shortId(contact.contact_id) : "";

    if (state.navMode === "dm") {
      epochChip.classList.add("hidden");
      if (!contact) {
        prefix.textContent = "@";
        title.textContent = "Direct Messages";
        subtitle.textContent =
          "Connect via user@domain.tld handle or a 1-shot X3DH cryptographic invite to start chatting";
        verifyBtn.classList.add("hidden");
        return;
      }
      prefix.textContent = "@";
      title.textContent = contact.alias;
      subtitle.textContent = "";
      verifyBtn.classList.remove("hidden");
      if (contact.verified) {
        verifyBtn.className = "btn btn-sm btn-emerald";
        verifyBtn.textContent = "✓ Verified Shield (60-Digit Match)";
        verifyBtn.setAttribute("aria-label", "Contact verified. View safety code");
      } else {
        verifyBtn.className = "btn btn-sm btn-amber";
        verifyBtn.textContent = "! Unverified — Verify 60-Digit Code";
        verifyBtn.setAttribute("aria-label", "Unverified contact. Verify 60-digit safety code");
      }
    } else {
      verifyBtn.classList.add("hidden");
      const space = state.spaces.find((s) => s.space_id === state.activeSpaceId);
      const channel = space && space.channels.find((c) => c.channel_id === state.activeChannelId);
      if (!space) {
        prefix.textContent = "#";
        title.textContent = "Select a Space";
        subtitle.textContent = "Serverless DHT & SenderKey group encryption";
        epochChip.classList.add("hidden");
        return;
      }
      epochChip.classList.remove("hidden");
      epochChip.textContent = "Epoch #" + space.epoch;
      if (channel) {
        prefix.textContent = choose(channel.kind === "voice", "🔊", choose(channel.kind === "media", "◈", "#"));
        title.textContent = channel.name;
        subtitle.textContent = space.name + " · Encrypted " + channel.kind + " channel";
      } else {
        prefix.textContent = "#";
        title.textContent = space.name;
        subtitle.textContent = "Create or select a channel to begin";
      }
    }
  }

  function renderCallTelemetry() {
    const c = state.call;
    const statusWord = choose(c.joinedRoomId, "Joined", "Idle");
    el("call-telemetry").textContent =
      statusWord +
      " · XChaCha20-Poly1305 E2EE Frames · TX " +
      c.txAudioFrames +
      " audio / " +
      c.txScreenFrames +
      " screen · RX " +
      c.rxAudioFrames +
      " audio / " +
      c.rxScreenFrames +
      " screen";
  }

  function callRestriction(roomId) {
    if (broadcastRole(roomId) === "unavailable") {
      return "Choose a channel in a Space you belong to and refresh its member list.";
    }
    if (!roomId.startsWith("dm-")) return "";
    if (dmBlocked(roomId.slice(3))) return contactPolicyLabel(roomId.slice(3));
    if (!state.dmCallsEnabled) return "Direct calls are paused pending independent security review.";
    return verificationRequired(roomId.slice(3)) ? "Verify this contact’s safety code before calling." : "";
  }

  function endRestrictedCall() {
    const roomId = state.call.joinedRoomId;
    if (!roomId || !callRestriction(roomId)) return false;
    if (roomId.startsWith("dm-") && dmBlocked(roomId.slice(3))) {
      // The daemon already removed this call. Stop capture without sending more frames.
      stopAllCallMedia();
      renderCallDeck();
      return true;
    }
    // Stop local capture synchronously, even if the leave request is delayed.
    void leaveCallRoom();
    return true;
  }

  function callParticipantLabel(id) {
    if (id === state.account?.account_id) return "You";
    const contact = state.contacts.find(item => item.contact_id === id);
    if (!contact) return shortId(id) + " · Not in contacts";
    return contact.alias + (sameNameIds.has(id) ? " · " + shortId(id) : "") +
      " · " + (contact.verified ? "Verified contact" : "Unverified contact");
  }

  function renderCallRoster(current) {
    const { participants, joinedRoomId, activeRooms } = state.call;
    const heading = el("call-participant-heading");
    const title = !joinedRoomId ? "Call participants" :
      (current ? "In this call" : "Last known participants") + " · " + participants.length;
    if (heading.textContent !== title) heading.textContent = title;
    const list = el("call-participants");
    list.replaceChildren();
    const presenter = broadcastRole(joinedRoomId) && callSpace(joinedRoomId)?.owner_id;
    const people = joinedRoomId ? participants : [null];
    for (const id of people) {
      const role = presenter ? (id === presenter ? " · Presenter" : " · Listener") : "";
      const row = id ? makeEl("span", "participant-chip", callParticipantLabel(id) + role) :
        makeEl("span", "muted-note", "You have not joined a call.");
      row.setAttribute("role", "listitem");
      list.appendChild(row);
    }
    for (const option of el("call-audio-participant").children) {
      const label = callParticipantLabel(option.value);
      if (option.textContent !== label) option.textContent = label;
    }
    const rooms = new Set(activeRooms.map(room => callSettingId(room?.room_id ?? room)));
    rooms.delete(joinedRoomId);
    const others = el("call-room-list");
    others.replaceChildren();
    for (const room of rooms) {
      if (typeof room === "string" && room) {
        const channel = broadcastRole(room) && callSpace(room)?.channels.find(ch => ch.channel_id === callChannelId(room));
        const label = channel ? "Broadcast · #" + channel.name : room.length > 32 ? shortId(room) : room;
        others.appendChild(makeEl("span", "participant-chip", label));
      }
    }
    el("call-other-rooms").classList.toggle("hidden", !others.children.length);
  }

  function renderCallToggle() {
    const call = state.call;
    const deckToggle = el("btn-toggle-call-deck");
    const screens = call.screenTiles.size + (call.screenView?.sender ? 1 : 0);
    const label = call.audioActive && !call.audioTimer ? "Mic on · " + shortId(call.joinedRoomId) : "Voice / Screen";
    const activity = !call.deckOpen && screens ? " · " + screens + (screens === 1 ? " live screen" : " live screens") : "";
    if (deckToggle.textContent !== label + activity) deckToggle.textContent = label + activity;
    deckToggle.setAttribute("aria-expanded", String(call.deckOpen));
    deckToggle.title = call.joinedRoomId ? callAudience(call.joinedRoomId) : "Open voice and screen sharing";
  }

  function renderCallDeck() {
    renderCallCamera();
    renderCallToggle();
    const deck = el("call-deck");
    const joined = Boolean(state.call.joinedRoomId);
    const mode = transmitSettings().mode;
    renderChannelControls(state.call.joinedRoomId);
    if (!state.call.deckOpen) {
      deck.classList.add("hidden");
      return;
    }
    deck.classList.remove("hidden");

    const roomLabel = state.call.joinedRoomId || resolvedCallRoomId();
    const space = callSpace(roomLabel);
    const role = broadcastRole(roomLabel);
    const listener = role === "listener";
    const format = el("call-format");
    format.value = role ? "broadcast" : "discussion";
    format.disabled = joined || Boolean(state.call.joining);
    el("call-format-field").classList.toggle("hidden",
      !space?.channels.some(channel => channel.channel_id === callChannelId(roomLabel)));
    const meshConnected = state.network?.active_mode !== "offline" && (state.peerCount > 0 || Boolean(state.relayAddr));
    const current = state.streamConnected && (!space || (state.call.rosterConfirmed && meshConnected));
    el("call-destination").textContent = callAudience(roomLabel, space);
    const details = el("call-audience-details");
    details.classList.toggle("hidden", !space);
    if (!space) details.open = false;
    const audience = el("call-audience");
    let label = "";
    if (space) {
      const others = state.call.participants.filter(id => id !== state.account?.account_id).length;
      const count = others ? others + (others === 1 ? " other listed" : " others listed") : "No one else listed";
      label = (role ? "Broadcast · " : "Audio & screen · ") +
        (!joined ? "Joined participants only" : current ? count : "Last known · " + count);
    }
    if (audience.textContent !== label) audience.textContent = label;
    el("call-custom-room-input").disabled = joined || Boolean(state.call.joining);
    el("call-room-id").textContent = roomLabel.length > 32 ? shortId(roomLabel) : roomLabel;
    let restriction = joined ? "" : callRestriction(roomLabel);
    if (joined && !state.streamConnected) {
      restriction = listener ? "Reconnecting to the broadcast…" : "Reconnecting. Your microphone is off until you unmute.";
    } else if (joined && listener && !state.call.participants.includes(space.owner_id)) {
      restriction = "Waiting for the Space owner to present.";
    }
    el("call-access-note").textContent = restriction;
    el("call-access-note").classList.toggle("hidden", !restriction);

    const dot = el("call-live-dot");
    dot.className = "call-live-dot" + choose(joined && (!space || current), " live", "");

    const joinBtn = el("btn-call-join");
    joinBtn.textContent = listener ? "Join as listener" : role === "owner" ? "Join as presenter" : "Join Call";
    joinBtn.disabled = Boolean(restriction || state.call.joining);
    const leaveBtn = el("btn-call-leave");
    const audioBtn = el("btn-call-audio-toggle");
    const talkBtn = el("btn-call-push-to-talk");
    const tabSound = Boolean(state.call.screenCapture?.tabAudio);
    const audioChoice = el("call-screen-audio");
    audioChoice.disabled = mode !== "standard" || !joined || Boolean(state.call.screenCapture || state.call.micCapture || state.call.audioActive);
    if (audioChoice.disabled) audioChoice.checked = false;
    const deafenBtn = el("btn-call-deafen-toggle");
    updateTestFrameControl();

    if (joined) {
      joinBtn.classList.add("hidden");
      leaveBtn.classList.remove("hidden");
      audioBtn.disabled = mode !== "standard" || !state.streamConnected || tabSound;
      deafenBtn.disabled = false;
    } else {
      joinBtn.classList.remove("hidden");
      leaveBtn.classList.add("hidden");
      audioBtn.disabled = true;
      deafenBtn.disabled = true;
    }

    const microphone = typeof navigator.mediaDevices?.getUserMedia === "function";
    audioBtn.textContent = state.call.micCapture && !state.call.audioActive
      ? "Cancel microphone request"
      : state.call.audioTimer ? "Stop test tone" : state.call.audioActive ? "Mute microphone" :
        microphone ? "Unmute microphone" : "Send test tone";
    audioBtn.className = "btn btn-xs " + choose(state.call.audioActive, "btn-emerald", "btn-secondary");
    const holdingTalk = state.call.pushToTalk !== null;
    talkBtn.disabled = mode === "listen" || !joined || !state.streamConnected || !microphone || tabSound ||
      (!holdingTalk && Boolean(state.call.micCapture || state.call.audioActive));
    talkBtn.className = "btn btn-xs " + choose(holdingTalk && state.call.audioActive, "btn-emerald", "btn-secondary");
    el("call-devices").classList.toggle("hidden", !joined ||
      typeof navigator.mediaDevices?.enumerateDevices !== "function");
    el("call-audio-input").disabled = listener || !joined || typeof navigator.mediaDevices?.getUserMedia !== "function";
    el("call-audio-output").disabled = !joined || Boolean(state.call.audioOutputSwitch) ||
      typeof state.call.playbackCtx?.setSinkId !== "function";
    deafenBtn.textContent = choose(state.call.deafened, "Deafened", "Deafen");
    deafenBtn.setAttribute("aria-pressed", String(state.call.deafened));
    deafenBtn.className = "btn btn-xs " + choose(state.call.deafened, "btn-amber", "btn-secondary");

    renderCallRoster(current);
    renderCallTelemetry();
  }

  function videoSizeLabel(att) {
    return Number.isSafeInteger(att?.total_bytes) && att.total_bytes > 0
      ? " (" + formatByteSize(att.total_bytes) + ")" : " (size unknown)";
  }

  function renderAttachmentOpenControls(att, openRangePlayer = null, isCurrent = () => true, canAutoSave = false) {
    const controls = makeEl("div", "attachment-actions");
    const defaultKeep = el("cache-downloaded-media").checked;
    const isVideo = att.mime?.startsWith("video/");
    const fullVideo = isVideo && !openRangePlayer;
    const sessionLabel = fullVideo ? "Open full video for this session" + videoSizeLabel(att) :
      canAutoSave ? dmVideoPlayLabel() :
      isVideo ? "Open video for this session" : "Open for this session";
    const keepLabel = fullVideo ? "Open full video and keep offline" + videoSizeLabel(att) : "Open and keep offline";
    for (const [keepOffline, label] of [[false, sessionLabel], [true, keepLabel]]) {
      const style = keepOffline === defaultKeep ? "btn-primary" : "btn-secondary";
      const button = makeEl("button", "btn btn-xs " + style, label);
      if (canAutoSave && !keepOffline) button.classList.add("dm-video-open");
      button.type = "button";
      button.addEventListener("click", async () => {
        if (!state.unlocked || !isCurrent() || state.mediaFetchInFlight.has(attachmentKey(att))) {
          return;
        }
        for (const action of controls.children) {
          action.disabled = true;
        }
        button.textContent = isVideo ? "Opening video…" : "Opening attachment…";
        if (!keepOffline && openRangePlayer) {
          await openRangePlayer();
        } else {
          await fetchDecryptedAttachment(att, { keepOffline, isCurrent });
        }
        button.textContent = canAutoSave && !keepOffline ? dmVideoPlayLabel() : label;
        for (const action of controls.children) {
          action.disabled = false;
        }
      });
      controls.appendChild(button);
    }
    return controls;
  }

  // Match the gateway's exact declared types. Extensions are for safe export
  // names only. The Android picker receives the original MIME subtype.
  const RANGE_VIDEO_SUFFIXES = new Map([
    ["video/webm", "webm"], ["video/mp4", "mp4"], ["video/ogg", "ogv"],
    ["video/quicktime", "mov"], ["video/x-m4v", "m4v"],
    ["video/x-matroska", "mkv"], ["video/matroska", "mkv"],
  ]);
  const IMAGE_SUFFIXES = new Map([
    ["image/gif", "gif"], ["image/jpeg", "jpg"], ["image/png", "png"], ["image/webp", "webp"],
  ]);
  const IMAGE_EXPORT_NOTE = androidWebView
    ? "Saves an unencrypted copy outside the vault. Choose a file, unlock again, then tap Download original on this image and confirm. May use mobile data."
    : "Saves an unencrypted copy outside the vault.";

  function supportsVideoRanges(attachment) {
    return RANGE_VIDEO_SUFFIXES.has(attachment?.mime);
  }

  function videoRangeUrl(messageId, attachmentIndex) {
    return "/media/video/" + encodeURIComponent(messageId) + "/" + attachmentIndex;
  }

  function cancelVideoExport() {
    if (!state.videoExport) return;
    state.videoExport?.controller.abort();
    state.videoExport = null;
    for (const button of document.querySelectorAll(".video-export-pending")) {
      button.classList.remove("video-export-pending");
      button.textContent = "Download original";
    }
  }

  function mediaExportName(att) {
    const kind = /^image\//i.test(att.mime) ? "image" : "video";
    const suffix = IMAGE_SUFFIXES.get(att.mime) || RANGE_VIDEO_SUFFIXES.get(att.mime);
    const name = String(att.filename || "");
    // Keep ordinary names. Never let a sender choose a path, a disguised
    // executable extension or a bidirectional override in the suggested name.
    if (!suffix) return kind + ".bin";
    if (!/^[\p{L}\p{M}\p{N} _()-]{1,80}\.[a-zA-Z0-9]+$/u.test(name) ||
        /^(con|prn|aux|nul|com\d|lpt\d)\./i.test(name)) return kind + "." + suffix;
    const ext = name.slice(name.lastIndexOf(".") + 1).toLowerCase();
    return ext === suffix || (suffix === "ogv" && ext === "ogg") || (suffix === "jpg" && ext === "jpeg")
      ? name : kind + "." + suffix;
  }

  function androidMediaExportPath(att, messageId, index) {
    const kind = IMAGE_SUFFIXES.has(att?.mime) ? "image" : supportsVideoRanges(att) ? "video" : null;
    if (!kind || typeof messageId !== "string" || !/^(dm|chmsg)-[0-9]{1,20}-[a-f0-9]{8}$/.test(messageId) ||
        !Number.isInteger(index) || index < 0 || index > 9999 ||
        !Number.isInteger(att.total_bytes) || att.total_bytes < 1 || att.total_bytes > 64 * 1024 * 1024) return null;
    return "/android/" + kind + "-export/" + messageId + "/" + index + "/" + att.mime.slice(6) + "/" + att.total_bytes;
  }

  function mediaExportGuard(att, message, index, isCurrent, androidPath) {
    const session = state.mediaSession;
    const account = state.account?.account_id;
    const key = attachmentKey(att);
    return () => {
      const scope = currentScope();
      if (!state.unlocked || session !== state.mediaSession || account !== state.account?.account_id || !isCurrent() ||
          scope?.kind !== message.scope_kind || scope.id !== message.scope_id ||
          (scope.kind === "dm" && dmRemoved(scope.id))) return false;
      const messages = state.messagesByScope.get(scopeKey(scope.kind, scope.id));
      return messages?.some(item => item.message_id === message.message_id && !item.deleted &&
        attachmentKey(item.attachments?.[index]) === key &&
        (!androidWebView || androidMediaExportPath(item.attachments?.[index], item.message_id, index) === androidPath));
    };
  }

  function androidImageExportButton(action, modal = null) {
    const button = makeEl("button", "btn btn-xs btn-secondary", "Download original");
    button.type = "button";
    button.onclick = event => {
      if (!visibleAndroidTap(event) || activeModal !== modal || !action.allowed()) return;
      window.location.assign(action.path);
    };
    return button;
  }

  function renderVideoExport(att, message, index, isCurrent) {
    const androidPath = androidWebView && androidMediaExportPath(att, message.message_id, index);
    if (androidWebView && !androidPath) return null;
    const wrap = makeEl("div", "attachment-actions");
    const exportKey = JSON.stringify([message.scope_kind, message.scope_id, message.message_id, index]);
    const button = makeEl("button", "btn btn-xs btn-secondary", "Download original");
    button.type = "button";
    const key = attachmentKey(att);
    const allowed = mediaExportGuard(att, message, index, isCurrent, androidPath);
    function markPending() {
      button.classList.add("video-export-pending");
      button.textContent = "Cancel download";
    }
    if (state.videoExport?.key === exportKey) markPending();
    button.addEventListener("click", async event => {
      if (androidWebView && (!event.isTrusted || !button.isConnected)) return;
      if (state.videoExport?.key === exportKey) {
        cancelVideoExport();
        button.textContent = "Download original";
        return;
      }
      if (!allowed()) {
        showToast("Reopen the original message to download this video.", "info");
        return;
      }
      if (state.videoExport || state.mediaFetchInFlight.has(key)) {
        showToast("A download is in progress. Wait for it to finish or cancel it first.", "info");
        return;
      }
      if (androidWebView) {
        // Keep the gesture on this navigation. Only the native picker flow writes the file.
        window.location.assign(androidPath);
        return;
      }
      const controller = new AbortController();
      const current = () => !controller.signal.aborted && allowed();
      const request = { controller, current, key: exportKey };
      state.videoExport = request;
      markPending();
      try {
        const original = await fetchDecryptedAttachment(att, {
          keepOffline: false, isCurrent: current, signal: controller.signal,
        });
        if (!original || !current()) return;
        const link = makeEl("a", "hidden");
        link.href = original.url;
        link.download = mediaExportName(att);
        document.body.appendChild(link);
        try { link.click(); } finally { link.remove(); }
      } finally {
        if (state.videoExport === request) {
          cancelVideoExport();
        }
      }
    });
    wrap.appendChild(button);
    wrap.appendChild(makeEl("span", "muted-note", androidWebView
      ? "Unencrypted file. May use mobile data. Choose a location in Android’s picker, unlock again, then tap Download original on this same video and confirm."
      : "May fetch the full video from routers. Saves an unencrypted file outside Wobbegong."));
    return wrap;
  }

  function videoPlaybackActions(att, message, attachmentIndex, isCurrent) {
    const supportsRanges = supportsVideoRanges(att);
    const canSaveWhilePlaying = supportsRanges && message.scope_kind === "dm";
    const session = state.mediaSession;
    const owner = state.account?.account_id;
    const canOpen = () => state.unlocked && session === state.mediaSession &&
      owner === state.account?.account_id && isCurrent() &&
      (!canSaveWhilePlaying || (state.navMode === "dm" && state.activeContactId === message.scope_id));
    const openRangePlayer = async (copyStatus = null) => {
      if (!canOpen()) {
        return;
      }
      if (!copyStatus && canSaveWhilePlaying && autoSaveDmVideos()) {
        copyStatus = await startAutomaticVideoSave(message.message_id, attachmentIndex, canOpen);
        if (!canOpen()) {
          return;
        }
      }
      const url = videoRangeUrl(message.message_id, attachmentIndex);
      openWatchSession(message, attachmentIndex, { url, filename: att.filename, attachment: att, copyStatus });
    };
    return { canOpen, openRangePlayer, canSaveWhilePlaying, supportsRanges, session };
  }

  function renderVideoOpenControls(att, message, attachmentIndex, isCurrent) {
    const { canOpen, openRangePlayer, canSaveWhilePlaying, supportsRanges, session } =
      videoPlaybackActions(att, message, attachmentIndex, isCurrent);
    const controls = renderAttachmentOpenControls(att, supportsRanges ? openRangePlayer : null, isCurrent, canSaveWhilePlaying);
    if (canSaveWhilePlaying) {
      const save = makeEl("button", "btn btn-xs btn-secondary dm-video-save", "Save as you watch");
      save.classList.toggle("hidden", el("save-dm-videos").checked);
      save.type = "button";
      save.addEventListener("click", async () => {
        if (!canOpen()) return;
        for (const action of controls.children) {
          action.disabled = true;
        }
        try {
          const status = await postVideoCopyAction(message.message_id, attachmentIndex,
            "video-save-while-playing", { enabled: true });
          if (session === state.mediaSession && state.unlocked &&
              state.navMode === "dm" && state.activeContactId === message.scope_id) {
            await openRangePlayer(status);
          }
        } catch (_err) {
          if (session === state.mediaSession && state.unlocked) {
            showToast("Could not start save as you watch for this video.", "error");
          }
        } finally {
          for (const action of controls.children) {
            action.disabled = false;
          }
        }
      });
      controls.appendChild(save);
    }
    return controls;
  }

  function newWatchSession(message, media) {
    return {
      contactId: message.scope_id,
      messageId: message.message_id,
      ...media,
      vaultSession: state.mediaSession,
      mode: null,
      modeRevision: 0,
      followRequest: null,
      playbackTimeout: null,
      lastSequence: 0,
      lastReplyAt: 0,
      pendingPlayback: null,
      updateTimer: null,
      refreshTimer: null,
      queuedPlayback: null,
      sending: null,
      outbound: Promise.resolve(),
    };
  }

  function openWatchSession(message, attachmentIndex, entry, inlinePlayer = null) {
    clearWatchSession();
    inlinePlayer?.pause();
    const player = el("watch-video");
    const copyStatus = entry.copyStatus ?? null;
    player.src = entry.url;
    player.currentTime = inlinePlayer?.currentTime ?? 0;
    setWatchPlaybackRate(player, inlinePlayer?.playbackRate ?? 1);
    player.setAttribute("aria-label", entry.filename);
    el("watch-title").textContent = inlinePlayer ? "Watch together" : "Video playback";
    state.watchSession = newWatchSession(message, {
      attachmentIndex,
      allowSync: message.scope_kind === "dm",
      player,
      rangeUrl: inlinePlayer || entry.fullSessionFile ? null : entry.url,
      attachment: entry.attachment ?? null,
      streamFailed: false,
      savedOffline: entry.availableOffline === true || (copyStatus !== null && copyStatus.saved_chunks === copyStatus.total_chunks),
      fullSessionFile: Boolean(inlinePlayer) || entry.fullSessionFile === true,
      fileSwitch: entry.resume ?? null,
      alternate: pairedVideo(message, attachmentIndex),
      copyStatus,
      copyStatusError: false,
      copyCheck: 0,
      retentionPending: false,
      relayStatus: "",
      relayDetails: null,
      checkingRelays: false,
    });
    renderWatchCopyStatus(state.watchSession);
    refreshWatchCopyStatus(state.watchSession);
    setWatchControls(inlinePlayer ? "One person shares playback. The other can follow from this video." : "");
    if (entry.resume) {
      watchForStall(state.watchSession);
    } else {
      openModal("modal-watch");
    }
  }

  function canUseSmallerStream(watch) {
    return Boolean(watch?.alternate?.smaller && watch.rangeUrl && !watch.fullSessionFile &&
      !watch.mode && watch.copyStatus && !watch.savedOffline && !watch.copyStatus.saving_while_playing &&
      !watch.retentionPending && !dmBlocked(watch.contactId));
  }

  function renderStreamFallback(watch) {
    const eligible = canUseSmallerStream(watch);
    if (watch && !eligible) watch.fallback = false;
    el("watch-fallback-choice").classList.toggle("hidden", !eligible);
    const checkbox = el("watch-fallback");
    checkbox.checked = eligible && watch.fallback === true;
    checkbox.disabled = !eligible;
  }

  function switchWatchVersion() {
    const watch = state.watchSession;
    if (!watch?.alternate || activeModal !== el("modal-watch") || !state.unlocked ||
        watch.vaultSession !== state.mediaSession || state.navMode !== "dm" ||
        state.activeContactId !== watch.contactId || dmBlocked(watch.contactId)) return;
    const message = state.messagesByScope.get(scopeKey("dm", watch.contactId))
      ?.find(row => row.message_id === watch.messageId && row.scope_id === watch.contactId);
    const alternate = pairedVideo(message, watch.attachmentIndex);
    if (alternate?.signature !== watch.alternate.signature) {
      clearWatchSession(false);
      closeModals();
      showToast("The video choice changed. Reopen the message to check the available files.", "info");
      return;
    }
    if (watch.retentionPending || state.mediaFetchInFlight.has(attachmentKey(watch.attachment))) {
      showToast("Wait for the current file operation to finish before switching.", "info");
      return;
    }
    const { file, index } = alternate;
    const cached = state.decryptedMediaCache.get(attachmentKey(file));
    // A new session retires the old sync target and outstanding status reads.
    // Reuse only this exact copy, otherwise stream this index without opting into a save.
    openWatchSession(message, index, {
      attachment: file, filename: file.filename, fullSessionFile: Boolean(cached),
      availableOffline: cached?.availableOffline,
      url: cached?.url ?? videoRangeUrl(message.message_id, index),
      resume: watch.failedSwitch || watch.fileSwitch || playbackPosition(watch.player),
    });
  }

  function setWatchControls(status) {
    const watch = state.watchSession;
    const mode = watch?.mode;
    const blocked = watch?.allowSync && dmBlocked(watch.contactId);
    const alternate = !blocked && watch?.alternate;
    el("watch-version-choice").classList.toggle("hidden", !alternate);
    renderStreamFallback(watch);
    el("watch-current-version").textContent = alternate
      ? (alternate.smaller ? "Original" : "Smaller version") + " · " + watch.attachment.filename : "";
    el("btn-watch-switch-version").textContent = alternate
      ? (alternate.smaller ? "Switch to smaller version" : "Switch to original") + videoSizeLabel(alternate.file) : "";
    el("watch-status").textContent = blocked ? "DMs blocked. Playback controls are local." : status;
    el("btn-watch-share").classList.toggle("hidden", !watch?.allowSync || blocked || Boolean(mode));
    el("btn-watch-follow").classList.toggle("hidden", !watch?.allowSync || blocked || Boolean(mode));
    el("btn-watch-resync").classList.toggle("hidden", mode !== "follow");
    el("btn-watch-stop").classList.toggle("hidden", !mode);
    el("btn-watch-open-full").classList.toggle("hidden", !watch?.streamFailed);
  }

  function renderWatchCopyStatus(watch) {
    if (state.watchSession === watch) renderStreamFallback(watch);
    const note = el("watch-copy-status");
    const { attachment, copyStatus, savedOffline } = watch;
    const complete = savedOffline || watch.fullSessionFile ||
      (copyStatus && copyStatus.available_chunks === copyStatus.total_chunks);
    const showRelays = attachment && !complete;
    const checkRelays = el("btn-watch-check-relays");
    checkRelays.classList.toggle("hidden", !showRelays);
    checkRelays.disabled = watch.checkingRelays;
    const relayNote = el("watch-relay-status");
    relayNote.classList.toggle("hidden", !showRelays || !(watch.relayReport || watch.relayStatus));
    const placement = watch.allowSync ? describePlacement(watch.contactId, watch.relayDetails) : "";
    const summary = watch.relayReport
      ? "Last check " + watch.relayReport.checkedAt + " · " +
        describeRelayCopies(watch.relayReport, watch.allowSync ? watch.contactId : null)
      : watch.relayStatus;
    relayNote.textContent = showRelays ? [summary, describeCopyConnections(watch.relayDetails), describeStorageGroups(watch.relayDetails), placement]
      .filter(Boolean).join(" ") : "";
    renderRelayProbeDetails(el("watch-relay-details"), showRelays ? watch.relayDetails : null);
    note.classList.toggle("hidden", !attachment);
    const saveOffline = el("btn-watch-save-offline");
    saveOffline.classList.toggle("hidden", !attachment || savedOffline);
    saveOffline.disabled = watch.retentionPending;
    saveOffline.textContent = copyStatus?.save_failure ? "Retry saving offline" : "Keep offline";
    const saveProgress = el("btn-watch-save-progress");
    const saving = copyStatus?.saving_while_playing === true;
    saveProgress.classList.toggle("hidden", !attachment || !watch.allowSync || (watch.fullSessionFile && !saving) || savedOffline);
    saveProgress.disabled = watch.retentionPending;
    saveProgress.textContent = saving ? "Cancel save as you watch" : "Save as you watch";
    if (!attachment) {
      note.textContent = "";
    } else if (savedOffline) {
      note.textContent = "Available offline on this device.";
    } else if (saving && copyStatus.save_failure === "disk_full") {
      note.textContent = "Playback can continue. " + DISK_FULL;
    } else if (saving && copyStatus.save_failure === "quota") {
      note.textContent = "Available for this session. Free a local copy or raise the Wobbegong media limit, then retry saving offline.";
    } else if (saving && copyStatus.save_failure) {
      note.textContent = "Could not verify or write the offline copy. Playback can continue.";
    } else if (saving) {
      note.textContent = "Saving as you watch. " + copyStatus.available_chunks + " of " +
        copyStatus.total_chunks + " parts available.";
    } else if (complete) {
      note.textContent = "Complete copy available for this session.";
    } else if (copyStatus?.available_chunks) {
      note.textContent = copyStatus.available_chunks + " of " + copyStatus.total_chunks +
        " parts available on this device. Playback can fetch the rest from connected relays.";
    } else if (copyStatus) {
      note.textContent = "No local copy. Playback needs a connected relay with the video.";
    } else {
      note.textContent = watch.copyStatusError ? "Copy status unavailable." : "Checking local copy…";
    }
  }

  function relayCopyGoal(status, contactId) {
    return contactId && state.relayCopyGoals
      ? state.relayCopyGoals.goals.get(contactId) : status.separated_copy_goal ?? status.copy_goal;
  }

  function relayProbeOptions(contactId) {
    return contactId && state.relayPlacements?.separate?.has(contactId)
      ? { include_details: true, include_separation: true } : { include_details: true };
  }

  function coveredRelayCopies(status, contactId) {
    // Keep the raw report visible but never apply a stale coverage decision.
    const rules = state.relayPlacements;
    const separated = status.separated_complete;
    const strict = contactId && rules?.separate?.has(contactId);
    if (!strict && separated === undefined) return status.complete || 0;
    if (!strict || status.placement_revision !== rules.revision ||
        !Number.isSafeInteger(separated) || separated < 0 || separated > status.complete) return null;
    return separated;
  }

  // A report describes existing copies. Saved placement only selects where
  // future automatic uploads may go. Match by key across address changes.
  function describePlacement(contactId, relays) {
    if (!contactId || !Array.isArray(relays)) return "";
    const selection = state.relayPlacements?.placements.get(contactId);
    if (!Array.isArray(selection)) return "";
    if (!selection.length) return "Automatic router uploads are off for new attachments. Earlier copies can remain on routers.";
    const selected = new Set(selection);
    const observed = new Set();
    const complete = new Set();
    for (const relay of relays) {
      const key = relay.relay_spec?.split("#")[1];
      if (!/^[A-Za-z0-9_-]{43}$/.test(key)) continue;
      if (relay.status === "complete") complete.add(key);
      if (selected.has(key) && ["complete", "partial", "missing", "expired"].includes(relay.status)) {
        observed.add(key);
      }
    }
    const matched = [...complete].filter(key => selected.has(key)).length;
    const other = complete.size - matched;
    const unknown = selected.size - observed.size;
    const notes = [`Selected routers · ${matched} of ${selected.size} reported a complete copy.`];
    if (unknown) notes.push(`No report from ${unknown} selected ${unknown === 1 ? "router" : "routers"}.`);
    if (other) notes.push(`${other} other ${other === 1 ? "router" : "routers"} reported a complete copy.`);
    return notes.join(" ");
  }

  // A previous report survives disconnection. Count a router once, even
  // across aliases. A connection alone never confirms the file is readable.
  function describeCopyConnections(relays) {
    // The daemon omits an empty list. An older daemon reporting live roles
    // without the corresponding keys cannot support the comparison.
    const entries = state.relayConnections?.entries;
    const noRouters = Array.isArray(entries) && !entries.some(entry => ["primary", "standby"].includes(entry.role));
    const targets = state.relayConnections?.restore_targets ?? (noRouters ? [] : null);
    if (!state.unlocked || !state.streamConnected || !Array.isArray(relays) || !Array.isArray(targets)) return "";
    const keyOf = spec => typeof spec === "string" && spec.match(/#([A-Za-z0-9_-]{43})$/)?.[1];
    const complete = new Set(relays.filter(row => row.status === "complete")
      .map(row => keyOf(row.relay_spec)).filter(Boolean));
    if (!complete.size) return "";
    const live = new Set(targets.map(keyOf));
    const connected = [...complete].filter(key => live.has(key)).length;
    if (connected === complete.size) return "";
    return connected ? "Only " + connected + " of " + complete.size +
      " routers that reported a complete copy remain connected. Check copies again before relying on them." :
      "None of the routers that reported a complete copy are connected. Reconnect in Mesh or check for other copies.";
  }

  function sharedStorageGroup(keys) {
    const groups = state.relayPlacements?.groups;
    if (!groups?.size) return false;
    const seen = new Set();
    for (const key of new Set(keys)) {
      const group = groups.get(key);
      if (!group) continue;
      if (seen.has(group)) return true;
      seen.add(group);
    }
    return false;
  }

  function describeStorageGroups(relays) {
    if (!Array.isArray(relays)) return "";
    const complete = relays.filter(relay => relay.status === "complete").map(relay => relay.relay_spec?.split("#")[1]);
    return sharedStorageGroup(complete)
      ? "Two or more complete copies are on routers in the same storage group. They could go offline together." : "";
  }

  const relayPlacementReports = new WeakMap();
  function renderPlacementReport(note, contactId, relays, refreshCoverage = relayPlacementReports.get(note)?.refreshCoverage) {
    const text = [describeCopyConnections(relays), describeStorageGroups(relays), describePlacement(contactId, relays)].filter(Boolean).join(" ");
    if (note.textContent !== text) note.textContent = text;
    note.classList.toggle("hidden", !text);
    if (Array.isArray(relays)) relayPlacementReports.set(note, { contactId, relays, refreshCoverage });
    else relayPlacementReports.delete(note);
  }

  const SHARED_RELAY_WARNING = "Some routers share a host address. Copies there can fail together. Choose separate hosts and operators.";

  // Compare only the supplied addresses. Parsing IP literals makes no DNS
  // requests. Different addresses cannot establish independent storage.
  function sharedRelayHost(specs) {
    const seen = new Map();
    for (const spec of specs) {
      if (typeof spec !== "string") continue;
      const parts = /^(\[[a-f0-9:.]+\]|[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?)(?::(\d{1,5}))?#([a-z0-9_-]{43})$/i.exec(spec);
      if (!parts || (parts[2] && (Number(parts[2]) < 1 || Number(parts[2]) > 65535))) continue;
      let host = parts[1].toLowerCase().replace(/\.$/, "");
      const key = parts[3];
      if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) host = "[::ffff:" + host + "]";
      if (host.startsWith("[")) {
        try { host = new URL("http://" + host).hostname; } catch { continue; }
      }
      if (seen.has(host) && seen.get(host) !== key) return true;
      seen.set(host, key);
    }
    return false;
  }

  function describeRelayCopies(status, contactId = null) {
    const goal = relayCopyGoal(status, contactId);
    const complete = status.complete || 0;
    const covered = coveredRelayCopies(status, contactId);
    const retention = complete > 0 ? relayRetentionAdvice(status, Boolean(contactId)) : "";
    const warning = complete > 1 && Array.isArray(status.relays) &&
      sharedRelayHost(status.relays.filter(relay => relay.status === "complete").map(relay => relay.relay_spec))
      ? " " + SHARED_RELAY_WARNING : "";
    if (covered === null) {
      return complete + " reported complete. Check again to apply the current storage settings." + warning + retention;
    }
    const separate = status.separated_complete !== undefined;
    if (goal > 0 || separate) {
      const totals = [separate
        ? covered + (goal ? " of " + goal + " requested" : "") + " meeting the separation rule · " + complete + " reported complete"
        : complete + " of " + goal + " requested relay copies reported complete"];
      if (status.unchecked) totals.push(status.unchecked + " unchecked");
      if (status.partial) totals.push(status.partial + " incomplete");
      if (status.expired) totals.push(status.expired + " expired");
      if (status.missing) totals.push(status.missing + " missing");
      const next = retention || (goal && covered < goal ? " Use Relay copy to place another copy." : "");
      return totals.join(" · ") + ". Independent storage is unverified." + warning + next;
    }
    if (complete > 1) {
      return complete + " relays report complete copies." + warning + retention;
    }
    if (complete) {
      return "A connected relay reports a complete copy." + retention;
    }
    const descriptions = [];
    if (status.partial) {
      descriptions.push("A connected relay reports an incomplete copy.");
    }
    if (status.expired) {
      descriptions.push("A connected relay reports an expired copy.");
    }
    if (!descriptions.length && status.missing) {
      descriptions.push("The checked relays report no copy.");
    }
    if (status.unchecked) {
      descriptions.push("Some connected relays could not be checked.");
    }
    return descriptions.join(" ") || "No relays connected.";
  }

  function relayRetentionAdvice(status, isDm) {
    let earliest = relayExpiryDate(status.earliest_relay_expiry_ms);
    let draining = false;
    for (const relay of status.relays || []) {
      if (relay.status !== "complete") continue;
      if (relay.draining === true) draining = true;
      const date = relayExpiryDate(relay.expires_at_ms);
      if (date && (!earliest || date < earliest)) earliest = date;
    }
    const action = isDm ? "Keep offline or copy to another relay" : "Save a local copy";
    let expiry = earliest ? " Earliest reported expiry " + earliest.toLocaleString() + "." : " Expiry unknown.";
    const passed = earliest && earliest.getTime() <= Date.now();
    if (passed) expiry += " That date has passed. Check again before relying on this copy.";
    if (draining) {
      return expiry + " A router with a complete copy is winding down. Its copy could disappear sooner. " + action + " now.";
    }
    if (passed) return expiry;
    return expiry + (earliest ? " " + action + " before then. Copies can disappear sooner." : " Copies can disappear. " + action + ".");
  }

  function relayAttachmentPath(messageId, attachmentIndex) {
    return "/api/v1/messages/" + encodeURIComponent(messageId) + "/attachments/" + attachmentIndex;
  }

  function relayDisplayName(spec) {
    const [address, key] = spec.split("#");
    return address + " · " + shortId(key);
  }

  function rememberRelayProbeDetails(path, status, blobId) {
    const reports = state.relayCopyReports;
    const previous = reports.get(path);
    reports.delete(path);
    if (reports.size >= MAX_RELAY_COPY_REPORTS) {
      reports.delete(reports.keys().next().value);
    }
    const result = { ...status, blobId, checkedAt: new Date().toLocaleTimeString() };
    result.reservePercent = previous?.blobId === blobId ? previous?.reservePercent : undefined;
    reports.set(path, result);
    return result;
  }

  function renderRelayProbeDetails(list, relays) {
    const entries = (relays || []).map(({ relay_spec: spec, status, expires_at_ms, draining }) => {
      const label = Object.hasOwn(RELAY_COPY_LABELS, status) ? RELAY_COPY_LABELS[status] : "Unchecked";
      const expiry = status === "complete" ? relayExpiryDate(expires_at_ms) : null;
      const note = status !== "complete" ? "" : expiry ? " · Reported expiry " + expiry.toLocaleString() : " · Expiry unknown";
      const warning = status === "complete" && draining === true ? " · Router winding down" : "";
      return makeEl("li", "", relayDisplayName(spec) + " · " + label + warning + note);
    });
    list.replaceChildren(...entries);
    list.classList.toggle("hidden", !entries.length);
  }

  async function checkWatchRelayCopies() {
    const watch = state.watchSession;
    if (!watch?.attachment || watch.checkingRelays) {
      return;
    }
    watch.checkingRelays = true;
    watch.relayStatus = "Checking connected relays…";
    watch.relayReport = null;
    watch.relayDetails = null;
    renderWatchCopyStatus(watch);
    const path = relayAttachmentPath(watch.messageId, watch.attachmentIndex);
    try {
      const status = await apiRequest("POST", path + "/check-video-relays", relayProbeOptions(watch.contactId));
      if (watch === state.watchSession) {
        const report = rememberRelayProbeDetails(path, status, watch.attachment.blob_cid);
        watch.relayReport = report;
        watch.relayStatus = "";
        watch.relayDetails = status.relays;
      }
    } catch (_err) {
      watch.relayStatus = "Could not check relay copies.";
    } finally {
      watch.checkingRelays = false;
      if (watch === state.watchSession) {
        renderWatchCopyStatus(watch);
      }
    }
  }

  async function refreshWatchCopyStatus(watch, { includeFullFile = false } = {}) {
    if (!watch?.attachment || (watch.fullSessionFile && !includeFullFile) || watch.retentionPending) {
      return;
    }
    const check = ++watch.copyCheck;
    const isCurrent = () => watch === state.watchSession && check === watch.copyCheck;
    const path = "/api/v1/messages/" + encodeURIComponent(watch.messageId) +
      "/attachments/" + watch.attachmentIndex + "/video-copy-status";
    try {
      const status = await apiRequest("GET", path);
      if (isCurrent()) {
        watch.copyStatus = status;
        watch.copyStatusError = false;
        watch.savedOffline = status.saved_chunks === status.total_chunks;
        renderWatchCopyStatus(watch);
      }
    } catch (_err) {
      if (isCurrent() && !watch.copyStatus) {
        watch.copyStatusError = true;
        renderWatchCopyStatus(watch);
      }
    }
  }

  async function toggleWatchVideoRetention() {
    const watch = state.watchSession;
    const saving = watch?.copyStatus?.saving_while_playing === true;
    if (!watch?.attachment || !watch.allowSync || (watch.fullSessionFile && !saving) || watch.retentionPending) {
      return;
    }
    return updateWatchVideoRetention(watch, "video-save-while-playing", { enabled: !saving });
  }

  async function updateWatchVideoRetention(watch, action, body) {
    watch.retentionPending = true;
    watch.copyCheck += 1;
    renderWatchCopyStatus(watch);
    try {
      const status = await postVideoCopyAction(watch.messageId, watch.attachmentIndex, action, body);
      if (watch === state.watchSession) {
        watch.copyStatus = status;
        watch.copyStatusError = false;
        watch.savedOffline = status.saved_chunks === status.total_chunks;
        const cached = state.decryptedMediaCache.get(attachmentKey(watch.attachment));
        if (cached && watch.savedOffline) {
          cached.availableOffline = true;
        }
      }
    } catch (_err) {
      if (watch === state.watchSession) {
        showToast("Could not update offline saving for this video.", "error");
      }
    } finally {
      watch.retentionPending = false;
      if (watch === state.watchSession) {
        renderWatchCopyStatus(watch);
      }
    }
  }

  function postVideoCopyAction(messageId, attachmentIndex, action, body = {}) {
    const path = "/api/v1/messages/" + encodeURIComponent(messageId) +
      "/attachments/" + attachmentIndex + "/" + action;
    return apiRequest("POST", path, body);
  }

  async function startAutomaticVideoSave(messageId, attachmentIndex, isCurrent) {
    if (!isCurrent() || !autoSaveDmVideos()) return null;
    try {
      return await postVideoCopyAction(messageId, attachmentIndex, "start-video-save-if-idle");
    } catch (err) {
      if (isCurrent()) {
        if (err.status === 409) {
          showToast("Another video is already saving. Playing this one for this session.", "info");
        } else {
          showToast("Could not start the offline save. Playing for this session.", "error");
        }
      }
      return null;
    }
  }

  function playbackPosition(player) {
    return {
      position: Number.isFinite(player.currentTime) ? player.currentTime : 0,
      playing: !player.paused && !player.ended,
      rate: player.playbackRate,
    };
  }

  function playbackNotice(session, text = "", retry = false, offerFile = false) {
    const watch = session === state.watchSession;
    if (!watch && session !== savedVideoPreview) return;
    window.clearTimeout(session.stallTimer);
    session.stallTimer = null;
    session.stallOnResume = false;
    session.canRetry = retry;
    const note = el(watch ? "watch-stream-status" : "saved-video-status");
    if ((retry || offerFile) && session.failedSwitch?.position >= 1) {
      const seconds = Math.floor(session.failedSwitch.position);
      text += " Last position " + Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0") + ".";
    }
    if (note.textContent !== text) note.textContent = text;
    el(watch ? "btn-watch-retry-stream" : "btn-saved-video-retry").classList.toggle("hidden", !retry);
    if (watch) {
      session.streamFailed = Boolean(offerFile && session.attachment && !session.fullSessionFile);
      const full = el("btn-watch-open-full");
      full.classList.toggle("hidden", !session.streamFailed);
      if (session.streamFailed) full.textContent = "Fetch full file" + videoSizeLabel(session.attachment);
    }
  }

  function watchForStall(session) {
    if (!session?.rangeUrl || session.fullSessionFile || session.stallTimer != null || session.canRetry) return;
    const player = session.player;
    if (!session.fileSwitch && (player.paused || player.ended)) return;
    if (document.hidden && session === state.watchSession && !session.fileSwitch) {
      session.stallOnResume = true;
      return;
    }
    const position = player.currentTime;
    const timer = window.setTimeout(() => {
      if (timer !== session.stallTimer) return;
      session.stallTimer = null;
      // A stalled network fetch may be harmless while buffered video still plays.
      if (!session.fileSwitch && (player.paused || player.ended || player.currentTime !== position)) return;
      // A fallback is one-way and bound to this exact live pair. It cannot
      // interrupt a seek, switch a synchronized session or fetch an original.
      if (session === state.watchSession && session.fallback && canUseSmallerStream(session) &&
          !session.fileSwitch && !session.failedSwitch && !player.error && !player.seeking &&
          player.readyState < 3 && !document.hidden && state.streamConnected &&
          activeModal === el("modal-watch")) {
        switchWatchVersion();
        if (session !== state.watchSession) {
          if (state.watchSession) showToast("Playback stalled. Switched to the smaller version.", "info");
          return;
        }
      }
      playbackNotice(session, session.localOnly
        ? "Waiting for the saved copy. Retry reads only this device."
        : "Video is buffering. Retry the stream or check your router connection.", true, true);
    }, 3000);
    session.stallTimer = timer;
  }

  function bindPlaybackRecovery(player, current) {
    // Some browsers reset the clock, speed and paused state before raising
    // an error. Keep only this open stream's last usable position in memory.
    for (const event of ["timeupdate", "playing", "pause", "seeked", "ratechange", "ended"]) {
      player.addEventListener(event, () => {
        const session = current();
        if (!session?.rangeUrl || session.fullSessionFile || session.fileSwitch || session.failedSwitch ||
            player.error || player.readyState < 1 || !Number.isFinite(player.currentTime)) return;
        session.lastPlayback = playbackPosition(player);
      });
    }
    for (const event of ["waiting", "stalled"]) {
      player.addEventListener(event, () => watchForStall(current()));
    }
    for (const event of ["playing", "canplay", "seeking", "pause", "ended"]) {
      player.addEventListener(event, () => {
        const session = current();
        if (!session || player.error || session.fileSwitch) return;
        if (session.failedSwitch) {
          if (event !== "playing") return;
          session.failedSwitch = null;
        }
        playbackNotice(session);
      });
    }
    player.addEventListener("error", () => {
      const session = current();
      if (!session) return;
      const code = player.error?.code;
      if (code === 1) return;
      const canStream = Boolean(session.rangeUrl && !session.fullSessionFile);
      if (canStream || session.fileSwitch) {
        session.failedSwitch = session.fileSwitch || session.failedSwitch || session.lastPlayback || playbackPosition(player);
        session.fileSwitch = null;
      }
      if (code === 3) {
        playbackNotice(session, "This browser could not decode the video. The codec may be unsupported or the file damaged.", false, canStream);
      } else if (code === 4 && canStream) {
        // Browsers can also report an unavailable source as unsupported.
        playbackNotice(session, session.localOnly
          ? "This browser could not open the saved copy. Check its format or codec. Retry reads only this device."
          : "The source may be unavailable or the format unsupported. Retry the stream before fetching the full file.",
          true, true);
      } else if (!canStream) {
        playbackNotice(session, "This browser could not play the complete video. Check the file format and codec.");
      } else if (session.localOnly) {
        playbackNotice(session, "Could not play the saved copy. Retry reads only this device.", true);
      } else {
        playbackNotice(session, code === 2
          ? "The video connection was interrupted. Check your router and retry the stream."
          : "The stream is unavailable or this browser cannot play its format. Retry or open the complete file.",
          true, true);
      }
    });
  }

  function clearPlaybackDetails() {
    el("watch-playback-details").open = false;
    el("watch-playback-stats").textContent = "";
  }

  function refreshPlaybackDetails(periodic = false) {
    const watch = state.watchSession;
    if (!watch || !state.unlocked || watch.vaultSession !== state.mediaSession ||
        document.hidden || !el("watch-playback-details").open) return;
    // A browser can send dozens of timeupdate events per second. Sample only
    // the current player, without scheduling any work between events.
    const now = performance.now();
    if (periodic && now < watch.nextDetailsSample) return;
    watch.nextDetailsSample = now + 1000;
    const player = watch.player;
    const stats = el("watch-playback-stats");
    if (player.readyState < 1) {
      stats.textContent = "Waiting for video information.";
      return;
    }
    const { videoWidth, videoHeight } = player;
    const parts = [videoWidth > 0 && videoHeight > 0
      ? "Resolution " + videoWidth + " × " + videoHeight : "Resolution unavailable"];
    let quality;
    try {
      quality = player.getVideoPlaybackQuality?.();
    } catch (_err) {
      // Some browsers expose the API but cannot supply counters for this source.
    }
    if (Number.isSafeInteger(quality?.totalVideoFrames) && quality.totalVideoFrames >= 0) {
      parts.push("Total frames " + quality.totalVideoFrames);
    }
    if (Number.isSafeInteger(quality?.droppedVideoFrames) && quality.droppedVideoFrames >= 0) {
      parts.push("Dropped frames " + quality.droppedVideoFrames);
    }
    if (parts.length === 1) parts.push("Frame counts unavailable");
    const text = parts.join(" · ");
    if (stats.textContent !== text) stats.textContent = text;
  }

  function retryVideoStream(session) {
    if (!state.unlocked || !session?.canRetry || !session.rangeUrl || session.fullSessionFile) return;
    const player = session.player;
    // Reuse the original message-scoped route, including its local-only suffix.
    // A retry cannot opt into saving, a full fetch, or any new source.
    session.fileSwitch = session.failedSwitch || session.fileSwitch || playbackPosition(player);
    session.failedSwitch = null;
    playbackNotice(session, session.localOnly ? "Reopening the saved copy…" : "Retrying the stream…");
    if (session === state.watchSession) clearPlaybackDetails();
    player.src = session.rangeUrl;
    watchForStall(session);
  }

  async function openCompleteWatchFile(keepOffline) {
    const watch = state.watchSession;
    if (!watch?.attachment || watch.retentionPending ||
        state.mediaFetchInFlight.has(attachmentKey(watch.attachment))) {
      return;
    }
    if (keepOffline && watch.copyStatus?.save_failure) {
      return updateWatchVideoRetention(watch, "retry-video-save");
    }
    const result = await fetchDecryptedAttachment(watch.attachment, { keepOffline });
    if (!result || watch !== state.watchSession) {
      return;
    }
    watch.copyCheck += 1;
    watch.savedOffline = result.availableOffline;
    if (!watch.fullSessionFile) {
      const player = el("watch-video");
      watch.fileSwitch = watch.failedSwitch || watch.fileSwitch || playbackPosition(player);
      watch.failedSwitch = null;
      playbackNotice(watch);
      watch.fullSessionFile = true;
      clearPlaybackDetails();
      player.src = result.url;
    }
    renderWatchCopyStatus(watch);
    if (watch.copyStatus?.saving_while_playing) {
      await refreshWatchCopyStatus(watch, { includeFullFile: true });
    }
  }

  async function restoreWatchPlayback(watch) {
    const resume = watch?.fileSwitch;
    if (resume) {
      const player = watch.player;
      playbackNotice(watch);
      const end = Number.isFinite(player.duration) ? player.duration : Infinity;
      player.currentTime = Math.min(resume.position, end);
      setWatchPlaybackRate(player, resume.rate);
      if (resume.playing && !watch.pendingPlayback) {
        try {
          await player.play();
        } catch (_err) {
          if (watch.fileSwitch === resume && resume.playing) {
            playbackNotice(watch, "Press Play to continue.");
          }
        }
      }
      if (watch.fileSwitch !== resume) {
        return;
      }
      watch.fileSwitch = null;
      if (watch !== state.watchSession) return;
      scheduleWatchPlayback();
    }
    if (watch && watch === state.watchSession) return applyWatchPlayback();
  }

  function cancelWatchSignals(watch) {
    watch.modeRevision += 1;
    watch.queuedPlayback = null;
    watch.sending?.controller.abort();
    watch.sending = null;
    // A stalled response from an old session cannot hold up the new route.
    watch.outbound = Promise.resolve();
  }

  function sendWatchSignal(watch, signal) {
    const isCurrent = () => watch === state.watchSession || watch === youtubeReview?.watch;
    const { modeRevision, followRequest } = watch;
    const { action } = signal;
    const isActive = () => isCurrent() && watch.mode && watch.modeRevision === modeRevision &&
      (action !== "request" || watch.followRequest === followRequest);
    let playback = null;
    if (action === "playback") {
      if (watch.queuedPlayback?.modeRevision === modeRevision) {
        watch.queuedPlayback.signal = signal;
        watch.queuedPlayback.observedAt = performance.now();
        return watch.outbound;
      }
      playback = { modeRevision, signal, observedAt: performance.now() };
      watch.queuedPlayback = playback;
    }
    watch.outbound = watch.outbound.then(async () => {
      if (playback && watch.queuedPlayback === playback) {
        watch.queuedPlayback = null;
      }
      if (!state.unlocked || !state.streamConnected || dmBlocked(watch.contactId) ||
          watch.vaultSession !== state.mediaSession ||
          watch.modeRevision !== modeRevision ||
          (action !== "stop" && !isActive())) {
        return;
      }
      let update = signal;
      if (playback) {
        if (watch.fileSwitch || watch.failedSwitch) {
          return;
        }
        if (watch.videoId && performance.now() - playback.observedAt > WATCH_PLAYBACK_REFRESH_MS) {
          return;
        }
        update = watch.videoId ? playback.signal : attachmentPlaybackSignal();
        if (!update) {
          setWatchSyncStatus(watch, "Choose a playback speed from 0.25× to 4× to share it.");
          return;
        }
      }
      const controller = new AbortController();
      watch.sending = { controller, action };
      const deadline = window.setTimeout(() => controller.abort(), WATCH_SEND_TIMEOUT_MS);
      try {
        await apiRequest("POST", "/api/v1/dms/" + encodeURIComponent(watch.contactId) + "/watch-sync", {
          message_id: watch.messageId,
          ...(watch.videoId ? { youtube_video_id: watch.videoId } : { attachment_index: watch.attachmentIndex }),
          signal: update,
        }, controller.signal);
      } finally {
        window.clearTimeout(deadline);
        if (watch.sending?.controller === controller) watch.sending = null;
      }
      if (action === "playback" && isActive() && !watch.streamFailed) {
        setWatchSyncStatus(watch, WATCH_SHARING_NOTE);
      }
    }).catch(() => {
      if (action === "playback" && isActive()) {
        setWatchSyncStatus(watch, "Playback sync could not reach your contact. Try again when connected.");
      }
    });
    return watch.outbound;
  }

  function setWatchSyncStatus(watch, status) {
    if (watch === state.watchSession) {
      setWatchControls(status);
    } else if (watch === youtubeReview?.watch) {
      updateYouTubeWatchControls(youtubeReview, status);
    }
  }

  function clearWatchRequest(watch) {
    if (watch.followRequest) {
      window.clearTimeout(watch.followRequest.timer);
      watch.followRequest = null;
    }
  }

  function clearWatchPlaybackTimeout(watch) {
    if (watch.playbackTimeout !== null) {
      window.clearTimeout(watch.playbackTimeout);
      watch.playbackTimeout = null;
    }
  }

  function watchPlaybackReceived(watch) {
    clearWatchRequest(watch);
    clearWatchPlaybackTimeout(watch);
    const timeout = window.setTimeout(() => {
      if (watch.playbackTimeout === timeout) {
        return requestWatchPlayback(watch, "Playback updates stopped. Paused while resyncing…");
      }
    }, WATCH_PLAYBACK_TIMEOUT_MS);
    watch.playbackTimeout = timeout;
  }

  function holdWatchFollower(watch) {
    if (watch?.mode !== "follow") {
      return false;
    }
    if (watch.followRequest || watch.sending?.action === "request") cancelWatchSignals(watch);
    clearWatchRequest(watch);
    clearWatchPlaybackTimeout(watch);
    watch.pendingPlayback = null;
    if (watch === state.watchSession) {
      if (watch.fileSwitch) {
        watch.fileSwitch.playing = false;
      }
      if (watch.failedSwitch) watch.failedSwitch.playing = false;
      el("watch-video").pause();
    } else if (watch === youtubeReview?.watch) {
      postYouTubeWatch(youtubeReview, "wbg-youtube-watch-hold");
    }
    return true;
  }

  function requestWatchPlayback(watch, status = "Waiting for your contact’s playback state.") {
    if (!holdWatchFollower(watch)) {
      return;
    }
    if (!state.streamConnected) {
      setWatchSyncStatus(watch, WATCH_DISCONNECTED_NOTE);
      return;
    }
    const round = { timer: null };
    watch.followRequest = round;
    setWatchSyncStatus(watch, status);

    async function attempt(index) {
      if (watch.followRequest !== round) {
        return;
      }
      if (index === WATCH_REQUEST_WAIT_MS.length) {
        clearWatchRequest(watch);
        setWatchSyncStatus(watch, "No playback update received. Choose Sync now to try again.");
        return;
      }
      await sendWatchSignal(watch, { action: "request" });
      if (watch.followRequest === round) {
        round.timer = window.setTimeout(() => attempt(index + 1), WATCH_REQUEST_WAIT_MS[index]);
      }
    }

    return attempt(0);
  }

  function refreshFollowingPlayback() {
    for (const watch of [state.watchSession, youtubeReview?.watch]) {
      if (watch?.mode === "follow" && !watch.followRequest) {
        requestWatchPlayback(watch);
      }
    }
  }

  function attachmentPlaybackSignal() {
    const player = el("watch-video");
    const rate = Math.round(player.playbackRate * 1000);
    if (!Number.isSafeInteger(rate) || rate < WATCH_MIN_RATE_MILLI || rate > WATCH_MAX_RATE_MILLI) {
      return null;
    }
    return {
      action: "playback",
      position_ms: Math.min(86400000, Math.round(player.currentTime * 1000)),
      playing: !player.paused && !player.ended && !player.seeking &&
        player.readyState >= HAVE_FUTURE_DATA,
      ...(rate === 1000 ? {} : { rate_milli: rate }),
    };
  }

  function shareWatchSnapshot(watch) {
    if (watch.mode !== "share" || !state.unlocked || watch.vaultSession !== state.mediaSession) {
      return;
    }
    if (watch.videoId && watch === youtubeReview?.watch) {
      postYouTubeWatch(youtubeReview, "wbg-youtube-watch-snapshot");
    } else if (watch === state.watchSession) {
      return sendWatchSignal(watch, { action: "playback" });
    }
  }

  function startSharingPlayback(watch) {
    watch.mode = "share";
    watch.refreshTimer = window.setInterval(() => shareWatchSnapshot(watch), WATCH_PLAYBACK_REFRESH_MS);
  }

  function followWatchPlayback() {
    const watch = state.watchSession;
    if (watch?.allowSync && !watch.mode && !dmBlocked(watch.contactId)) {
      watch.mode = "follow";
      return requestWatchPlayback(watch);
    }
  }

  function scheduleWatchPlayback() {
    const watch = state.watchSession;
    if (watch?.mode !== "share" || watch.updateTimer !== null) {
      return;
    }
    watch.updateTimer = window.setTimeout(() => {
      watch.updateTimer = null;
      shareWatchSnapshot(watch);
    }, 150);
  }

  function stopWatchSync(watch, notify) {
    cancelWatchSignals(watch);
    clearWatchRequest(watch);
    clearWatchPlaybackTimeout(watch);
    if (watch.updateTimer !== null) {
      window.clearTimeout(watch.updateTimer);
      watch.updateTimer = null;
    }
    if (watch.refreshTimer !== null) {
      window.clearInterval(watch.refreshTimer);
      watch.refreshTimer = null;
    }
    if (watch.mode === "share" && notify) {
      sendWatchSignal(watch, { action: "stop" });
    }
    watch.mode = null;
    watch.pendingPlayback = null;
  }

  function clearWatchSession(notify = true) {
    const watch = state.watchSession;
    if (!watch) {
      return;
    }
    stopWatchSync(watch, notify);
    watch.fileSwitch = null;
    playbackNotice(watch);
    state.watchSession = null;
    clearPlaybackDetails();
    renderRelayProbeDetails(el("watch-relay-details"), null);
    const player = el("watch-video");
    player.pause();
    player.removeAttribute("src");
    player.load();
    setWatchControls("");
  }

  function hideSharedVideo() {
    const activity = state.sharedVideoActivity;
    if (activity) {
      window.clearTimeout(activity.timer);
      activity.timer = null;
    }
    el("btn-find-shared-video").classList.add("hidden");
    el("btn-follow-shared-video").classList.add("hidden");
  }

  function clearSharedVideoActivity() {
    hideSharedVideo();
    state.sharedVideoActivity = null;
  }

  function recordSharedVideoActivity(data) {
    const scope = currentScope();
    const request = data.request;
    const action = request?.signal?.action;
    if (!state.unlocked || !state.streamConnected || scope?.kind !== "dm" || scope.id !== data.contact_id ||
        dmBlocked(data.contact_id) ||
        !["playback", "stop"].includes(action) || !request.message_id ||
        !Number.isSafeInteger(data.sequence) || data.sequence <= 0) {
      return;
    }

    const activity = state.sharedVideoActivity;
    if (activity && data.sequence <= activity.sequence) {
      return;
    }
    const messageId = request.message_id;
    const videoId = request.youtube_video_id || null;
    const attachmentIndex = videoId ? null : request.attachment_index;
    if ((!videoId && (!Number.isInteger(attachmentIndex) || attachmentIndex < 0)) ||
        findMessageById(messageId)?.deleted ||
        (action === "stop" && activity && (activity.messageId !== messageId ||
          activity.videoId !== videoId || activity.attachmentIndex !== attachmentIndex))) {
      return;
    }

    if (activity) {
      window.clearTimeout(activity.timer);
    }
    const next = { contactId: scope.id, messageId, videoId, attachmentIndex, sequence: data.sequence, timer: null };
    state.sharedVideoActivity = next;
    if (action === "playback") {
      next.timer = window.setTimeout(function expireSharedVideo() {
        if (state.sharedVideoActivity === next) {
          hideSharedVideo();
        }
      }, WATCH_PLAYBACK_TIMEOUT_MS);
    }
    el("btn-find-shared-video").classList.toggle("hidden", action !== "playback");
    el("btn-follow-shared-video").classList.toggle("hidden", action !== "playback" || Boolean(videoId));
  }

  function activeSharedVideo() {
    const activity = state.sharedVideoActivity;
    const scope = currentScope();
    if (activity && activity.timer !== null && state.unlocked && state.streamConnected &&
        scope?.kind === "dm" && scope.id === activity.contactId) {
      return activity;
    }
    return null;
  }

  function findSharedVideo() {
    const activity = activeSharedVideo();
    if (activity) {
      return jumpToSearchResult({
        kind: "message", scopeKind: "dm", scopeId: activity.contactId,
        messageId: activity.messageId, attachmentIndex: activity.attachmentIndex,
      });
    }
  }

  async function followSharedVideo() {
    const activity = activeSharedVideo();
    const button = el("btn-follow-shared-video");
    if (!activity || activity.videoId || button.disabled) {
      return;
    }
    const { contactId, messageId, attachmentIndex } = activity;
    const session = state.mediaSession;
    const isCurrent = () => {
      const current = activeSharedVideo();
      return session === state.mediaSession && current?.contactId === contactId &&
        current.messageId === messageId && current.attachmentIndex === attachmentIndex;
    };
    button.disabled = true;
    try {
      const page = await apiRequest("POST", "/api/v1/dms/" + encodeURIComponent(contactId) + "/messages",
        { message_id: messageId });
      if (!isCurrent()) {
        return;
      }
      const raw = Array.isArray(page.messages) ? page.messages.find((message) => message?.message_id === messageId) : null;
      const message = normalizeMessage(raw, "dm", contactId);
      const attachment = message?.attachments[attachmentIndex];
      if (!attachment?.mime?.startsWith("video/") || message.deleted ||
          message.scope_kind !== "dm" || message.scope_id !== contactId) {
        showToast("The shared attachment is no longer available in this DM.", "info");
        return;
      }
      const cached = state.decryptedMediaCache.get(attachmentKey(attachment));
      if (!cached && !supportsVideoRanges(attachment)) {
        showToast("Open the shared message to play this video.", "info");
        return;
      }
      const entry = { ...cached, attachment, filename: attachment.filename || "Video attachment" };
      if (cached) {
        entry.fullSessionFile = true;
      } else {
        entry.url = videoRangeUrl(messageId, attachmentIndex);
        if (autoSaveDmVideos()) {
          entry.copyStatus = await startAutomaticVideoSave(messageId, attachmentIndex, isCurrent);
          if (!isCurrent()) {
            return;
          }
        }
      }
      openWatchSession(message, attachmentIndex, entry);
      return followWatchPlayback();
    } catch (err) {
      if (isCurrent()) {
        showToast(err.status === 404 ? "The shared message is no longer available in this DM." :
          "Could not open the shared video. Try again.", "error");
      }
    } finally {
      button.disabled = false;
    }
  }

  function handleWatchSignal(data) {
    if (dmBlocked(data.contact_id)) return;
    const request = data.request;
    const watch = request?.youtube_video_id ? youtubeReview?.watch : state.watchSession;
    const sameMedia = watch?.videoId ? watch.videoId === request?.youtube_video_id :
      watch?.attachmentIndex === request?.attachment_index;
    if (!watch?.mode || watch.contactId !== data.contact_id || watch.messageId !== request?.message_id ||
        !request.signal || !sameMedia || !Number.isSafeInteger(data.sequence) ||
        data.sequence <= watch.lastSequence) {
      return;
    }
    watch.lastSequence = data.sequence;
    const signal = request.signal;
    if (watch.mode === "share" && signal.action === "request" && Date.now() - watch.lastReplyAt >= 1000) {
      watch.lastReplyAt = Date.now();
      shareWatchSnapshot(watch);
    } else if (watch.mode === "follow" && signal.action === "stop") {
      const note = "Your contact stopped sharing playback.";
      holdWatchFollower(watch);
      if (watch.videoId) {
        stopYouTubeWatch(youtubeReview, false);
        updateYouTubeWatchControls(youtubeReview, note);
      } else {
        stopWatchSync(watch, false);
        setWatchControls(note);
      }
    } else if (watch.mode === "follow" && signal.action === "playback") {
      watchPlaybackReceived(watch);
      if (watch.videoId) {
        postYouTubeWatch(youtubeReview, "wbg-youtube-watch-apply", {
          positionMs: playbackPositionMs(signal, data.sent_at_ms), playing: signal.playing,
        });
      } else {
        watch.pendingPlayback = { signal, sentAtMs: data.sent_at_ms };
        applyWatchPlayback();
      }
    }
  }

  function playbackPositionMs(signal, sentAtMs, rate = 1) {
    const elapsed = signal.playing && Number.isSafeInteger(sentAtMs)
      ? Math.min(3000, Math.max(0, Date.now() - sentAtMs)) : 0;
    return Math.min(86400000, signal.position_ms + elapsed * rate);
  }

  function postYouTubeWatch(review, type, fields) {
    if (review?.playerReady && review.frame?.contentWindow) {
      review.frame.contentWindow.postMessage({
        type, playerProof: review.config.proof, ...fields,
      }, review.config.origin);
    }
  }

  function updateYouTubeWatchControls(review, status = "") {
    const mode = review.watch?.mode;
    el("youtube-watch-controls").classList.toggle("hidden",
      !review.watch || !review.playerReady || dmBlocked(review.watch.contactId));
    el("btn-youtube-watch-share").classList.toggle("hidden", Boolean(mode));
    el("btn-youtube-watch-follow").classList.toggle("hidden", Boolean(mode));
    el("btn-youtube-watch-resync").classList.toggle("hidden", mode !== "follow");
    el("btn-youtube-watch-stop").classList.toggle("hidden", !mode);
    el("youtube-watch-status").textContent = status;
  }

  function startYouTubeWatch(mode) {
    const review = youtubeReview;
    if (!review?.watch || !review.playerReady || review.watch.mode || dmBlocked(review.watch.contactId)) {
      return;
    }
    if (mode === "share") {
      startSharingPlayback(review.watch);
    } else {
      review.watch.mode = mode;
    }
    postYouTubeWatch(review, "wbg-youtube-watch-mode", { mode });
    if (mode === "share") {
      updateYouTubeWatchControls(review, WATCH_SHARING_NOTE);
    } else {
      requestWatchPlayback(review.watch);
    }
  }

  function stopYouTubeWatch(review, notify = true) {
    if (review?.watch?.mode) {
      stopWatchSync(review.watch, notify);
      postYouTubeWatch(review, "wbg-youtube-watch-mode", { mode: null });
      updateYouTubeWatchControls(review, "Playback controls are local.");
    }
  }

  function handleYouTubePlayerWatchEvent(review, data) {
    const watch = review.watch;
    if (!review.playerReady || !watch?.mode) {
      return;
    }
    if (data.type === "wbg-youtube-playback" && watch.mode === "share" &&
        Number.isSafeInteger(data.positionMs) && data.positionMs >= 0 && data.positionMs <= 86400000 &&
        typeof data.playing === "boolean") {
      watch.pendingPlayback = { action: "playback", position_ms: data.positionMs, playing: data.playing };
      if (watch.updateTimer === null) {
        watch.updateTimer = window.setTimeout(() => {
          watch.updateTimer = null;
          const signal = watch.pendingPlayback;
          watch.pendingPlayback = null;
          if (signal && review === youtubeReview && watch.mode === "share") {
            sendWatchSignal(watch, signal);
          }
        }, 250);
      }
    } else if (data.type === "wbg-youtube-local-play-needed" && watch.mode === "follow" &&
        watch.playbackTimeout !== null) {
      updateYouTubeWatchControls(review, "Press Play in YouTube to follow your contact.");
    } else if (data.type === "wbg-youtube-following" && watch.mode === "follow" && watch.playbackTimeout !== null) {
      updateYouTubeWatchControls(review, "Following your contact’s playback.");
    } else if (data.type === "wbg-youtube-watch-update-needed" && watch.mode === "follow") {
      requestWatchPlayback(watch);
    } else if (data.type === "wbg-youtube-video-changed") {
      stopYouTubeWatch(review);
      review.watch = null;
      updateYouTubeWatchControls(review);
      el("youtube-eligibility-status").textContent = "Reopen the YouTube link from the DM to resume sync.";
    }
  }

  function setWatchPlaybackRate(player, rate) {
    try {
      if (player.playbackRate !== rate) {
        player.playbackRate = rate;
      }
      return player.playbackRate === rate;
    } catch (_err) {
      return false;
    }
  }

  async function applyWatchPlayback() {
    const watch = state.watchSession;
    const player = el("watch-video");
    if (watch?.mode !== "follow" || watch.fileSwitch || watch.failedSwitch ||
        !watch.pendingPlayback || player.readyState < 1) {
      return;
    }
    const { signal, sentAtMs } = watch.pendingPlayback;
    const sequence = watch.lastSequence;
    const isCurrent = () => watch === state.watchSession && watch.mode === "follow" &&
      watch.lastSequence === sequence && watch.playbackTimeout !== null;
    watch.pendingPlayback = null;
    const end = Number.isFinite(player.duration) ? player.duration : Infinity;
    const rate = (signal.rate_milli ?? 1000) / 1000;
    const matchedRate = setWatchPlaybackRate(player, rate);
    const target = Math.min(end, playbackPositionMs(signal, sentAtMs, rate) / 1000);
    const seekTolerance = signal.playing ? 0.35 : 0.01;
    if (Math.abs(player.currentTime - target) > seekTolerance) {
      player.currentTime = target;
    }
    const status = matchedRate ? "Following your contact’s playback." :
      "Following position. This browser could not match your contact’s speed.";
    if (!signal.playing) {
      player.pause();
      setWatchControls(status);
      return;
    }
    try {
      await player.play();
      if (isCurrent()) {
        setWatchControls(status);
      }
    } catch (_err) {
      if (isCurrent()) {
        setWatchControls("Press Play to start following your contact.");
      }
    }
  }

  function renderLocalCopyRemoval(messageId, attachmentIndex, blobCid, onRemoved) {
    const details = makeEl("details", "attachment-local-copy");
    details.appendChild(makeEl("summary", "btn btn-xs btn-secondary", "Remove local copy"));
    details.appendChild(makeEl("p", "muted-note",
      "Every message using this file will lose its offline copy. You may lose access if this is the only copy."));
    const button = makeEl("button", "btn btn-xs btn-danger-outline", "Remove from this device");
    button.type = "button";
    button.addEventListener("click", async () => {
      if (!button.isConnected || button.disabled || !state.unlocked) return;
      if (state.relayRestoreInFlight.has(relayAttachmentPath(messageId, attachmentIndex) + "/")) {
        showToast("Wait for the current transfer to finish before removing this copy.", "info");
        return;
      }
      const session = state.mediaSession;
      button.disabled = true;
      try {
        const path = "/api/v1/messages/" + encodeURIComponent(messageId) +
          "/attachments/" + attachmentIndex + "/remove-local";
        await apiRequest("POST", path, {});
        if (session !== state.mediaSession) {
          return;
        }
        let openCopy = false;
        for (const entry of state.decryptedMediaCache.values()) {
          if (entry.blobCid === blobCid) {
            entry.availableOffline = false;
            openCopy = true;
          }
        }
        if (openCopy) {
          renderTimeline();
          renderThreadDrawer();
        }
        showToast(openCopy ? "Local copy removed. The open file is available for this session." :
          "Local copy removed.", "success");
        onRemoved?.();
      } catch (err) {
        if (session === state.mediaSession) {
          button.disabled = false;
          showToast("Could not remove the local copy: " + err.message, "error");
        }
      }
    });
    details.appendChild(button);
    return details;
  }

  function relayCopyUnavailable(report) {
    if (report.replicas_stored !== 0) {
      return "";
    }
    if (report.relay_copy_limit === 0) {
      return "Saved on this device. Automatic relay copies are off";
    }
    if (report.selected_router_count === 0) {
      return "Saved only on this device. Your contact may be unable to open this file";
    }
    if (report.relays_attempted === 0) {
      if (report.selected_router_count > 0) return "None of the selected routers are available for uploads";
      return state.relayConnections?.restore_targets?.length && !relayUploadTargets().length
        ? "No eligible relay. Check Media uploads in Mesh and routers" : "No relay connected";
    }
    if (report.relays_paused > 0) {
      const pause = relayUploadPauseNotice(report);
      const space = report.relays_without_space > 0 ? ". Some relays lacked space" : "";
      return "No relay confirmed this copy. " + pause + space;
    }
    if (report.relays_without_space > 0) {
      return report.relays_without_space === report.relays_attempted
        ? "Relay storage limit reached"
        : "No relay copy. Some relays lacked space";
    }
    return "No relay copy";
  }

  function relayUploadPauseNotice(report) {
    const paused = report.relays_paused;
    return paused > 0 ? paused + (paused === 1 ? " relay paused uploads" : " relays paused uploads") : "";
  }

  function relayExpiryDate(deadline) {
    if (!Number.isSafeInteger(deadline) || deadline <= 0) return null;
    const date = new Date(deadline);
    return Number.isFinite(date.getTime()) ? date : null;
  }

  function relayExpiryNotice(report) {
    const date = relayExpiryDate(report.earliest_relay_expiry_ms);
    return date ? "Earliest stated relay expiry " + date.toLocaleString() + "." : "";
  }

  function relayCopyNotice(report) {
    const skipped = report.separation_skipped;
    const separation = skipped > 0 ? skipped + (skipped === 1 ? " router skipped" : " routers skipped") +
      " to avoid repeating a host or storage group" : "";
    return [relayCopyUnavailable(report) || relayUploadPauseNotice(report), separation, relayExpiryNotice(report)]
      .filter(Boolean).join(" · ");
  }

  function renderRelayStorageEstimate(container, report, contactId) {
    container.replaceChildren();
    if (!contactId || !report) return;
    const goal = relayCopyGoal(report, contactId);
    const bytes = report.ciphertext_bytes;
    if (!Number.isInteger(goal) || goal < 1 || goal > 32 ||
        !Number.isSafeInteger(bytes) || bytes <= 0 || !Number.isSafeInteger(bytes * goal * 100) ||
        !Number.isSafeInteger(report.complete) || report.complete < 0) return;
    const details = makeEl("details", "attachment-local-copy");
    details.appendChild(makeEl("summary", "btn btn-xs btn-secondary", "Estimate relay storage"));
    const planned = goal * bytes;
    const covered = coveredRelayCopies(report, contactId);
    if (covered === null) return;
    const extra = Math.max(0, goal - covered) * bytes;
    const copies = goal === 1 ? " copy" : " copies";
    details.appendChild(makeEl("p", "muted-note",
      formatByteSize(planned) + " for " + goal + copies + " including encryption. " +
      formatByteSize(extra) + (report.separated_complete === undefined
        ? " beyond the complete copies reported." : " beyond the copies meeting the separation rule.")));
    const label = makeEl("label", "field-label", "Reserve percent");
    const reserve = makeEl("input", "field-input field-input-sm");
    reserve.type = "number";
    reserve.min = "0";
    reserve.max = "100";
    reserve.step = "1";
    reserve.inputMode = "numeric";
    reserve.setAttribute("aria-label", "Reserve percent");
    reserve.value = String(report.reservePercent ?? 10);
    label.appendChild(reserve);
    details.appendChild(label);
    const estimate = makeEl("p", "muted-note");
    estimate.setAttribute("role", "status");
    const update = () => {
      const valid = /^\d{1,3}$/.test(reserve.value) && Number(reserve.value) <= 100;
      reserve.setAttribute("aria-invalid", String(!valid));
      if (!valid) {
        estimate.textContent = "Choose a whole number from 0 to 100.";
        return;
      }
      report.reservePercent = Number(reserve.value);
      const headroom = Math.ceil(planned * report.reservePercent / 100);
      estimate.textContent = formatByteSize(headroom) + " reserve · " + formatByteSize(planned + headroom) + " total";
    };
    reserve.addEventListener("input", update);
    update();
    details.appendChild(estimate);
    details.appendChild(makeEl("p", "muted-note",
      "Estimate for this file only. Excludes disk and database overhead. No space is reserved or charged."));
    container.appendChild(details);
  }

  function renderRelayCopyCheck(message, attachmentIndex, filename, blobId) {
    const attachment = relayAttachmentPath(message.message_id, attachmentIndex);
    const contactId = message.scope_kind === "dm" ? message.scope_id : null;
    const path = attachment + "/check-relays";
    const label = "Check relay copies";
    const checking = "Checking relay copies…";
    const pending = state.relayCheckInFlight.has(path);
    const button = makeEl("button", "btn btn-xs btn-secondary", pending ? checking : label);
    const report = makeEl("div", "attachment-local-copy");
    const summary = makeEl("p", "muted-note");
    summary.setAttribute("role", "status");
    const placement = makeEl("p", "muted-note relay-placement-report");
    placement.setAttribute("aria-live", "polite");
    const list = makeEl("ul", "relay-copy-details muted-note");
    list.setAttribute("aria-label", "Last relay check");
    const estimate = makeEl("div");
    const renderCheck = (last) => {
      summary.classList.toggle("hidden", !last);
      summary.textContent = last ? "Last check " + last.checkedAt + " · " + describeRelayCopies(last, contactId) : "";
      let previous = last && coveredRelayCopies(last, contactId);
      renderPlacementReport(placement, contactId, last?.relays, () => {
        if (!last) return;
        const covered = coveredRelayCopies(last, contactId);
        if (covered === previous) return;
        previous = covered;
        summary.textContent = "Last check " + last.checkedAt + " · " + describeRelayCopies(last, contactId);
        renderRelayStorageEstimate(estimate, last, contactId);
      });
      renderRelayProbeDetails(list, last?.relays);
      renderRelayStorageEstimate(estimate, last, contactId);
    };
    if (state.relayCopyReports.get(attachment)?.blobId !== blobId) state.relayCopyReports.delete(attachment);
    renderCheck(state.relayCopyReports.get(attachment));
    report.appendChild(button);
    report.appendChild(summary);
    report.appendChild(placement);
    report.appendChild(list);
    report.appendChild(estimate);
    button.type = "button";
    button.setAttribute("aria-label", label + " for " + filename);
    button.disabled = pending;
    button.addEventListener("click", async () => {
      if (!state.unlocked || state.relayCheckInFlight.has(path)) {
        return;
      }
      const session = state.mediaSession;
      state.relayCheckInFlight.add(path);
      button.disabled = true;
      button.textContent = checking;
      try {
        const status = await apiRequest("POST", path, relayProbeOptions(contactId));
        if (state.mediaSession === session) {
          renderCheck(rememberRelayProbeDetails(attachment, status, blobId));
          showToast(describeRelayCopies(status, contactId));
        }
      } catch (_err) {
        if (state.mediaSession === session) {
          showToast("Could not check relay copies.", "error");
        }
      } finally {
        if (state.mediaSession === session) {
          state.relayCheckInFlight.delete(path);
          button.disabled = false;
          button.textContent = label;
          if (!button.isConnected) {
            renderTimeline();
            renderThreadDrawer();
          }
        }
      }
    });
    return report;
  }

  const RELAY_REPAIR_PATH = "/api/v1/media/relay-repairs";
  const SEED_HINT_TEXT = "Your contact reports a copy may be available. This has not been verified.";

  function verifiedSeedContact(contactId) {
    return state.unlocked && state.navMode === "dm" && state.activeContactId === contactId &&
      !dmBlocked(contactId) && state.contacts.some(c => c.contact_id === contactId && c.verified);
  }

  function forgetDmSeedHint(key) {
    window.clearTimeout(dmSeedHints.get(key)?.timer);
    dmSeedHints.delete(key);
    const note = dmSeedNotes.get(key);
    if (note) {
      note.classList.add("hidden");
      note.textContent = "";
    }
  }

  function clearDmSeedHints() {
    for (const key of dmSeedHints.keys()) forgetDmSeedHint(key);
  }

  // Update only an existing card. A peer's hint must never initiate a probe,
  // fetch, history lookup or timeline refresh (which can start a preview).
  function receiveDmSeedNotice(data) {
    if (!Number.isSafeInteger(data.sent_at_ms)) return;
    const age = Date.now() - data.sent_at_ms;
    if (age < 0 || age >= 120000 ||
        !verifiedSeedContact(data.contact_id) || viewedScope()?.id !== data.contact_id ||
        typeof data.message_id !== "string" || !Number.isSafeInteger(data.attachment_index)) return;
    const key = JSON.stringify([data.contact_id, data.message_id, data.attachment_index]);
    const note = dmSeedNotes.get(key);
    if (!note?.isConnected || dmSeedHints.get(key)?.sentAt >= data.sent_at_ms) return;
    if (!dmSeedHints.has(key) && dmSeedHints.size >= 32) forgetDmSeedHint(dmSeedHints.keys().next().value);
    window.clearTimeout(dmSeedHints.get(key)?.timer);
    const timer = window.setTimeout(() => forgetDmSeedHint(key), 120000 - age);
    dmSeedHints.set(key, { sentAt: data.sent_at_ms, timer });
    note.textContent = SEED_HINT_TEXT;
    note.classList.remove("hidden");
  }

  const RELAY_REPAIR_OUTCOMES = {
    scheduled: "Scheduled",
    checking: "Checking",
    reported_complete: "Reported complete",
    confirmed: "Upload confirmed",
    handoff_confirmed: "Standby verified · Now maintaining this copy",
    destination_unavailable: "Relay disconnected, key changed or media uploads disabled",
    destination_unchecked: "Could not check relay",
    destination_paused: "Relay uploads paused",
    destination_full: "Relay storage full",
    source_unavailable: "No verified source copy",
    transfer_busy: "Busy with another transfer",
    interrupted: "Interrupted",
    unconfirmed: "Upload unconfirmed",
  };

  function clearRelayRepairView() {
    if (!relayRepairView) {
      return;
    }
    relayRepairView.controller.abort();
    window.clearTimeout(relayRepairView.seedExpiry);
    relayRepairView = null;
    el("relay-repair-list").replaceChildren();
    el("relay-repair-destination").replaceChildren();
    el("relay-repair-filename").textContent = "";
    el("relay-repair-status").textContent = "";
    el("relay-repair-form").classList.add("hidden");
    el("relay-seed-list").replaceChildren();
    el("relay-seed-destination").replaceChildren();
    el("relay-seed-minutes").value = "15";
    el("relay-seed-status").textContent = "";
    el("relay-seed-consent").checked = false;
    el("relay-seed-controls").disabled = el("btn-start-relay-seed").disabled = true;
    el("relay-seed-form").classList.add("hidden");
  }

  function currentRelayRepairView(view) {
    return state.unlocked && view === relayRepairView && view.session === state.mediaSession;
  }

  // An upload restriction follows the key across addresses. Reads, invitations
  // and connection controls continue to use the full authenticated target list.
  function relayUploadTargets() {
    const connections = state.relayConnections;
    const targets = connections?.restore_targets || [];
    if (!connections?.media_denied_specs?.length) return targets;
    const denied = new Set(connections.media_denied_specs.map(spec => spec.split("#")[1]));
    return targets.filter(spec => !denied.has(spec.split("#")[1]));
  }

  const relayCopyPickers = new WeakMap();
  function refreshRelayCopyPickers() {
    for (const picker of document.querySelectorAll("details.relay-copy-picker[open]")) {
      relayCopyPickers.get(picker)?.();
    }
  }
  const MEDIA_UPLOAD_GUIDANCE = "Check Media uploads in Mesh and routers.";

  function renderRelayRepairControls(view) {
    const destination = el("relay-repair-destination");
    destination.disabled = view.busy;
    el("btn-schedule-relay-repair").disabled = view.busy || !relayUploadTargets().includes(destination.value);
    el("btn-refresh-relay-repairs").disabled = view.busy;
    for (const refresh of view.standbyControls || []) refresh();
    for (const button of el("relay-repair-list").querySelectorAll("button")) {
      // Offline saves have their own in-flight state.
      if (button.classList.contains("cancel-relay-repair")) button.disabled = view.busy;
    }
  }

  function renderRelayRepairTargets(destination = el("relay-repair-destination")) {
    const selected = destination.value;
    const relays = relayUploadTargets();
    const placeholder = makeEl("option", "", relays.length ? "Choose a connected relay" :
      state.relayConnections?.restore_targets?.length ? "No eligible relay · Check Media uploads in Mesh" : "No relay connected");
    placeholder.value = "";
    destination.replaceChildren(placeholder);
    for (const spec of relays) {
      const option = makeEl("option", "", relayDisplayName(spec));
      option.value = spec;
      destination.appendChild(option);
    }
    destination.value = relays.includes(selected) ? selected : "";
  }

  function refreshSeedTargets(view) {
    const destination = el("relay-seed-destination");
    const previous = destination.value;
    renderRelayRepairTargets(destination);
    if (destination.value !== previous) el("relay-seed-consent").checked = false;
    renderSeedControls(view);
  }

  function relayJobFilename(job) {
    const message = findMessageById(job.message_id);
    return message?.attachments[job.attachment_index]?.filename?.split(/[\\/]/).pop() ||
      "Attachment " + (job.attachment_index + 1) + " · " + shortId(job.message_id);
  }

  function renderSeedControls(view) {
    const target = view.target;
    const jobs = view.seedJobs;
    const current = target && verifiedSeedContact(target.contactId);
    const selected = el("relay-seed-destination").value;
    const targets = relayUploadTargets();
    const connected = Boolean(selected) && targets.includes(selected);
    const reason = !target ? "" : !current ? "Temporary sharing requires a verified, unblocked contact in this DM." :
      !view.seedEnabled ? "" :
      jobs.some(job => job.message_id === target.messageId && job.attachment_index === target.attachmentIndex) ?
        "Already sharing this file. Stop sharing before choosing a new router or duration." :
      jobs.length >= 4 ? "Four files are already shared. Stop one under Manage relay repairs first." :
      !state.relayConnections?.restore_targets?.length ? "Connect to a router before sharing." :
      !targets.length ? MEDIA_UPLOAD_GUIDANCE : "";
    const note = el("relay-seed-eligibility");
    note.textContent = reason;
    note.classList.toggle("hidden", !reason);
    const disabled = !current || !view.seedEnabled || view.seedBusy || Boolean(reason);
    const consent = el("relay-seed-consent");
    if (disabled || !connected) consent.checked = false;
    consent.disabled = !connected;
    el("relay-seed-controls").disabled = disabled;
    el("btn-start-relay-seed").disabled = disabled || !connected || !consent.checked;
    for (const button of el("relay-seed-list").querySelectorAll("button")) button.disabled = view.seedBusy;
  }

  function renderSeedJobs(view) {
    window.clearTimeout(view.seedExpiry);
    const now = Date.now();
    view.seedJobs = view.seedJobs.filter(job => job.expires_at_ms > now);
    const list = el("relay-seed-list");
    list.replaceChildren();
    for (const job of view.seedJobs) {
      if (view.target && (job.message_id !== view.target.messageId ||
          job.attachment_index !== view.target.attachmentIndex)) continue;
      const name = relayJobFilename(job);
      const relay = relayDisplayName(job.relay_spec);
      const result = job.last_result === "confirmed" ? "Router acknowledged the complete upload" :
        job.last_result === "reported_complete" ? "Router reported an existing complete copy" :
        job.last_result === "limit_reached" ? "Attempt limit reached" :
        RELAY_REPAIR_OUTCOMES[job.last_result] ?? "Unknown status";
      const row = makeEl("div", "inspector-card stack-form");
      row.appendChild(makeEl("strong", "", name));
      row.appendChild(makeEl("p", "muted-note", relay + " · Until " + formatTimestamp(job.expires_at_ms)));
      row.appendChild(makeEl("p", "muted-note", result + " · " + job.attempts + " of 3 attempts"));
      const stop = makeEl("button", "btn btn-secondary btn-sm", "Stop sharing");
      stop.type = "button";
      stop.setAttribute("aria-label", "Stop sharing " + name + " on " + relay);
      stop.addEventListener("click", () => updateSeeds(view, "/api/v1/media/withdraw-seed", { id: job.id }));
      row.appendChild(stop);
      list.appendChild(row);
    }
    if (view.seedJobs.length) {
      const hadVisibleJob = Boolean(list.children.length);
      const next = Math.min(...view.seedJobs.map(job => job.expires_at_ms));
      view.seedExpiry = window.setTimeout(() => {
        if (!currentRelayRepairView(view)) return;
        renderSeedJobs(view);
        renderSeedControls(view);
        if (hadVisibleJob && !view.seedBusy && !list.children.length) {
          el("relay-seed-status").textContent = "Temporary sharing ended.";
        }
      }, Math.min(next - now, 3600000));
    }
  }

  // Keep the temporary endpoint independent. An older daemon can still manage
  // its repair schedules, and a failed seed request never creates a schedule.
  async function updateSeeds(view, path, request) {
    if (!currentRelayRepairView(view) || view.seedBusy) return;
    view.seedBusy = true;
    renderSeedControls(view);
    const status = el("relay-seed-status");
    status.textContent = path ? "Updating temporary sharing…" : "Checking temporary sharing…";
    let feedback = "";
    try {
      if (path) {
        const result = await apiRequest("POST", path, request, view.controller.signal);
        if (!currentRelayRepairView(view)) return;
        if (request.id ? result?.ok !== true : !result?.id) throw new Error("unconfirmed_change");
        feedback = request.id ? "Temporary sharing stopped. Existing router copies may remain." : "Temporary sharing started.";
      }
      const result = await apiRequest("GET", "/api/v1/media/seeds", null, view.controller.signal);
      if (!currentRelayRepairView(view)) return;
      if (!Array.isArray(result?.jobs) || result.jobs.length > 4 || result.jobs.some(job =>
          typeof job?.id !== "string" || !job.id || typeof job.message_id !== "string" ||
          !Number.isSafeInteger(job.attachment_index) || job.attachment_index < 0 ||
          typeof job.relay_spec !== "string" || !Number.isSafeInteger(job.expires_at_ms) ||
          !Number.isInteger(job.attempts) || job.attempts < 0 || job.attempts > 3)) {
        throw new Error("invalid_seeds");
      }
      view.seedEnabled = result.enabled === true;
      view.seedJobs = result.jobs;
      renderSeedJobs(view);
      status.textContent = !view.seedEnabled ? "Temporary sharing is unavailable on this device." :
        feedback || (el("relay-seed-list").children.length ? "" : "No files shared temporarily.");
    } catch (error) {
      if (!currentRelayRepairView(view)) return;
      if (error.code === "vault_locked") return clearBrowserVault();
      if (!path || feedback) {
        view.seedEnabled = false;
        status.textContent = error.status === 404 ? "Temporary sharing is unavailable in this version." :
          (feedback ? feedback + " " : "") + "Couldn’t load temporary sharing. Refresh status to try again.";
      } else {
        status.textContent = error.code === "relay_key_mismatch" ? "That router disconnected or its key changed. Choose a connected router." :
          error.status === 404 ? "A complete local copy is required. Keep the attachment offline first." :
          error.status === 403 ? "Verify this DM contact and check whether this device allows temporary sharing. " + MEDIA_UPLOAD_GUIDANCE :
          error.status === 409 ? "This file is already shared or four files are active. Refresh status to check." :
          "Couldn’t confirm the change. Refresh status before trying again.";
      }
    } finally {
      if (currentRelayRepairView(view)) {
        view.seedBusy = false;
        renderSeedControls(view);
      }
    }
  }

  function startRelaySeed(event) {
    event.preventDefault();
    const view = relayRepairView;
    if (!view?.target || !currentRelayRepairView(view)) return;
    renderSeedControls(view);
    const minutes = Number(el("relay-seed-minutes").value);
    if (el("btn-start-relay-seed").disabled || ![15, 60].includes(minutes)) return;
    const { messageId, attachmentIndex } = view.target;
    return updateSeeds(view, relayAttachmentPath(messageId, attachmentIndex) + "/seed",
      { relay_spec: el("relay-seed-destination").value, minutes, user_consented: true });
  }

  const STANDBY_STATUS = {
    waiting: "Waiting for the current router to report a complete copy and announce shutdown.",
    unavailable: "Reconnect the standby with its original key and allow media uploads.",
    unchecked: "The standby could not be checked.",
    draining: "The standby is winding down too. Remove it to choose another.",
    source_unavailable: "The original file could not be verified.",
    paused: "The standby has paused uploads.",
    full: "The standby is out of storage.",
    unconfirmed: "The handoff could not be confirmed. The current schedule remains in place.",
    policy_changed: "Review upload permissions, copy limits and the routers allowed for this DM.",
  };

  function standbyCandidates(job, { allowOfflineSource = false } = {}) {
    const allowed = relayUploadTargets();
    if (!allowOfflineSource && !allowed.includes(job.relay_spec)) return [];
    const source = job.relay_spec.split("#")[1];
    const message = findMessageById(job.message_id);
    if (!source || message?.deleted || (message && (message.scope_kind !== "dm" || dmBlocked(message.scope_id)))) return [];
    const contactId = message?.scope_id;
    const selected = state.relayPlacements?.placements.get(contactId);
    return allowed.filter(spec => {
      const key = spec.split("#")[1];
      return key && key !== source && (!Array.isArray(selected) || selected.includes(key)) &&
        !sharedRelayHost([job.relay_spec, spec]) && !sharedStorageGroup([source, key]);
    });
  }

  function renderStandby(view, job, row, name) {
    const change = (enabled, standby, promoteNow = false) => {
      if (!currentRelayRepairView(view) || view.busy || !el("relay-repair-list").contains(row)) return;
      return requestRelayRepairChange(view, "/api/v1/media/relay-repair-standby", {
        id: job.id, message_id: job.message_id, attachment_index: job.attachment_index,
        source_relay: job.relay_spec, standby_relay: standby,
        standby_revision: job.standby_revision ?? 0, enabled, user_consented: true,
        ...(promoteNow ? { promote_now: true } : {}),
      }, promoteNow ? "Whole file verified. Future repairs moved to " + relayDisplayName(standby) + "." :
        enabled ? "Standby saved. No transfer requested now." : "Standby removed. The repair stays scheduled.",
      promoteNow ? "The move may have completed, but no confirmation arrived. Refresh schedules before trying again." :
        "Could not change the standby. Refresh schedules and check the router settings.");
    };
    if (job.standby_relay) {
      const label = relayDisplayName(job.standby_relay);
      row.appendChild(makeEl("strong", "", "Standby · " + label));
      row.appendChild(makeEl("p", "muted-note", STANDBY_STATUS[job.standby_result] ?? "Status unavailable."));
      const review = makeEl("details", "repair-standby");
      review.appendChild(makeEl("summary", "", "Move to standby now…"));
      review.appendChild(makeEl("p", "muted-note", "Move future repairs for “" + name + "” from " +
        relayDisplayName(job.relay_spec) + " to " + label + ". Only the standby will be contacted. " +
        "The old router can be offline. This move won’t delete any copy there."));
      const unavailable = makeEl("p", "muted-note", "Reconnect this standby with its saved key and check media uploads, DM router choices and storage groups.");
      review.appendChild(unavailable);
      const approval = makeEl("label", "checkbox-row");
      const consent = makeEl("input");
      consent.type = "checkbox";
      consent.checked = false;
      approval.appendChild(consent);
      approval.appendChild(makeEl("span", "", "I agree to upload a complete copy from this device if needed and read back the whole file from " +
        label + " to verify it. This may use mobile data. The schedule moves only after verification."));
      review.appendChild(approval);
      const move = makeEl("button", "btn btn-secondary", "Move to standby now");
      move.type = "button";
      move.setAttribute("aria-label", "Move to standby now for " + name + " on " + label);
      review.appendChild(move);
      row.appendChild(review);
      const remove = makeEl("button", "btn btn-secondary", "Remove standby");
      remove.type = "button";
      remove.setAttribute("aria-label", "Remove standby " + label + " for " + name);
      remove.addEventListener("click", () => change(false, job.standby_relay));
      function refreshMove() {
        const eligible = standbyCandidates(job, { allowOfflineSource: true }).includes(job.standby_relay);
        unavailable.classList.toggle("hidden", eligible);
        remove.disabled = view.busy;
        consent.disabled = !eligible || view.busy || !review.open;
        if (consent.disabled) consent.checked = false;
        move.disabled = consent.disabled || !consent.checked;
      }
      review.addEventListener("toggle", refreshMove);
      consent.addEventListener("change", refreshMove);
      move.addEventListener("click", () => {
        refreshMove();
        if (!move.disabled) return change(true, job.standby_relay, true);
      });
      view.standbyControls.push(refreshMove);
      row.appendChild(remove);
      return;
    }
    const details = makeEl("details", "repair-standby");
    details.appendChild(makeEl("summary", "", "Choose a standby router"));
    details.appendChild(makeEl("p", "muted-note", "The current router must confirm a complete copy and announce its shutdown at a scheduled check. A disconnect or expiry alone won’t trigger a move."));
    const select = makeEl("select");
    select.setAttribute("aria-label", "Standby router for " + name);
    details.appendChild(select);
    const label = makeEl("label", "checkbox-row");
    const consent = makeEl("input");
    consent.type = "checkbox";
    label.appendChild(consent);
    label.appendChild(makeEl("span", "", "Allow Wobbegong to read and verify the whole file, copy it to this router if needed and move future repairs there. The original copy stays on its router until removed or expired."));
    details.appendChild(label);
    const save = makeEl("button", "btn btn-secondary", "Allow handoff");
    save.type = "button";
    details.appendChild(save);
    let choices = null;
    let approved = "";
    function refresh() {
      const targets = standbyCandidates(job);
      if (!choices || targets.length !== choices.length || targets.some((spec, i) => spec !== choices[i])) {
        choices = targets;
        const prompt = makeEl("option", "", targets.length ? "Choose one connected router" : "No separate router available");
        prompt.value = "";
        select.replaceChildren(prompt);
        for (const spec of targets) {
          const option = makeEl("option", "", relayDisplayName(spec));
          option.value = spec;
          select.appendChild(option);
        }
        select.value = "";
        approved = "";
      }
      select.disabled = view.busy || !targets.length;
      consent.disabled = select.disabled || !targets.includes(select.value);
      if (consent.disabled || select.value !== approved) {
        approved = "";
        consent.checked = false;
      }
      save.disabled = !approved || !consent.checked;
    }
    select.addEventListener("change", () => { approved = ""; refresh(); });
    consent.addEventListener("change", () => { approved = consent.checked ? select.value : ""; refresh(); });
    save.addEventListener("click", () => {
      refresh();
      if (!save.disabled) return change(true, approved);
    });
    view.standbyControls.push(refresh);
    row.appendChild(details);
  }

  function renderRelayRepairs(view, jobs) {
    const list = el("relay-repair-list");
    view.standbyControls = [];
    list.replaceChildren();
    for (const job of jobs) {
      const name = relayJobFilename(job);
      const relay = relayDisplayName(job.relay_spec);
      const row = makeEl("div", "inspector-card");
      row.appendChild(makeEl("strong", "", name));
      row.appendChild(makeEl("p", "muted-note", relay));
      const next = job.next_check_ms > Date.now() ? " · Next check after " + formatTimestamp(job.next_check_ms) : "";
      const draining = job.last_result === "reported_complete_draining";
      const outcome = draining ? "Reported complete · Router winding down" :
        RELAY_REPAIR_OUTCOMES[job.last_result] ?? "Unknown status";
      const waiting = job.last_result === "destination_unavailable" && !next;
      row.appendChild(makeEl("p", "muted-note", waiting ? outcome +
        ". Repair stays due. In Mesh, reconnect the same address and key and allow media uploads. No other destination is used." :
        outcome + next));
      const expiry = relayExpiryDate(job.expires_at_ms);
      const past = expiry && expiry.getTime() <= Date.now();
      const notice = !expiry ? "Expiry unknown. Copies can disappear." :
        "Last reported expiry " + expiry.toLocaleString() + ". " + (past
          ? "That date has passed. This copy may be gone." : "Copies can disappear sooner.");
      row.appendChild(makeEl("p", past ? "muted-note expiry-passed" : "muted-note", notice));
      const message = findMessageById(job.message_id);
      // Older messages may be outside the loaded history. The daemon verifies
      // access to the exact attachment again when the user requests a save.
      if (!message?.deleted && nonemptyText(job.message_id) &&
          Number.isSafeInteger(job.attachment_index) && job.attachment_index >= 0) {
        if (draining) {
          row.appendChild(makeEl("p", "muted-note", view.target
            ? "Queue an offline save now or choose another router above for repair."
            : "Queue an offline save now or schedule a repair on another router from the file in your DM."));
        }
        const mime = message?.attachments?.[job.attachment_index]?.mime;
        row.appendChild(renderOfflineSaveOption(job.message_id, job.attachment_index, name, mime?.startsWith("video/")));
        if (Number.isSafeInteger(job.id) && nonemptyText(job.relay_spec) &&
            (!message || message.scope_kind === "dm")) renderStandby(view, job, row, name);
      }
      const cancel = makeEl("button", "btn btn-secondary btn-sm cancel-relay-repair", "Cancel repair");
      cancel.type = "button";
      cancel.setAttribute("aria-label", "Cancel repair for " + name + " on " + relay);
      cancel.addEventListener("click", () => requestRelayRepairChange(view,
        "/api/v1/media/cancel-relay-repair", { id: job.id }, "Repair cancelled.", "Could not cancel the repair."));
      row.appendChild(cancel);
      list.appendChild(row);
    }
  }

  async function loadRelayRepairs(view, feedback = "") {
    if (!currentRelayRepairView(view) || view.busy) {
      return;
    }
    view.busy = true;
    renderRelayRepairControls(view);
    const status = el("relay-repair-status");
    status.textContent = feedback || "Loading schedules…";
    try {
      const { jobs } = await apiRequest("GET", RELAY_REPAIR_PATH, null, view.controller.signal);
      if (!currentRelayRepairView(view)) {
        return;
      }
      const visible = view.target ? jobs.filter((job) => job.message_id === view.target.messageId &&
        job.attachment_index === view.target.attachmentIndex) : jobs;
      renderRelayRepairs(view, visible);
      status.textContent = feedback || (visible.length ? "" : "No scheduled repairs.");
    } catch (_error) {
      if (currentRelayRepairView(view)) {
        status.textContent = [feedback, "Could not load schedules. Refresh to try again."].filter(Boolean).join(" ");
      }
    } finally {
      if (currentRelayRepairView(view)) {
        view.busy = false;
        renderRelayRepairControls(view);
      }
    }
  }

  async function requestRelayRepairChange(view, path, request, success, failure) {
    if (!currentRelayRepairView(view) || view.busy) {
      return;
    }
    view.busy = true;
    renderRelayRepairControls(view);
    if (request.promote_now) el("relay-repair-status").textContent = "Verifying the standby copy. Keep this window open.";
    try {
      const result = await apiRequest("POST", path, request, view.controller.signal);
      if (request.promote_now && result.ok !== true) throw new Error("missing_confirmation");
    } catch (error) {
      if (currentRelayRepairView(view)) {
        el("relay-repair-status").textContent = request.promote_now && error.status === 503 ?
          "Could not verify the standby copy. The original schedule stays in place. If the standby lacks a complete copy, you need the whole file on this device. Check your connection and the standby’s storage limit and free space. Uploads may be paused or the router may be winding down." :
          request.promote_now && error.status === 409 ?
          "The schedule or router permissions changed. Refresh schedules and review the standby before trying again." :
          error.code === "relay_key_mismatch" ?
          "The selected relay disconnected or its key changed. Choose a connected relay." :
          error.code === "relay_repair_already_scheduled" ?
          "Another message already has a repair schedule for this file on that router. Review it under Account and Vault → Manage relay repairs." :
          error.status === 403 ? "This repair is not allowed. " + MEDIA_UPLOAD_GUIDANCE :
          error.status === 404 ? "That attachment or schedule is unavailable. Refresh to check." :
          error.status === 409 && path.endsWith("/relay-repair-standby") ?
            "The repair or router permissions changed. Refresh schedules and review your selection." :
            error.status === 409 && path.endsWith("/schedule-relay-repair") ?
              "The vault already has 16 repair schedules." : failure;
      }
      return;
    } finally {
      if (currentRelayRepairView(view)) {
        view.busy = false;
        renderRelayRepairControls(view);
      }
    }
    return loadRelayRepairs(view, success);
  }

  function openRelayRepairView(target = null) {
    if (!state.unlocked) {
      showToast("Unlock the vault to manage relay repairs.", "info");
      return;
    }
    clearRelayRepairView();
    openModal("modal-relay-repairs");
    const view = { target, session: state.mediaSession, controller: new AbortController(), busy: false,
      seedEnabled: false, seedBusy: false, seedJobs: [] };
    relayRepairView = view;
    if (target) {
      el("relay-repair-form").classList.remove("hidden");
      el("relay-repair-filename").textContent = target.filename.split(/[\\/]/).pop();
      renderRelayRepairTargets();
      el("relay-seed-form").classList.remove("hidden");
      el("relay-seed-minutes").value = "15";
      el("relay-seed-consent").checked = false;
      refreshSeedTargets(view);
    }
    el("btn-close-relay-repairs").focus();
    return Promise.all([loadRelayRepairs(view), updateSeeds(view)]);
  }

  function scheduleRelayRepair(ev) {
    ev.preventDefault();
    const view = relayRepairView;
    const target = view?.target;
    const destination = el("relay-repair-destination").value;
    if (target && relayUploadTargets().includes(destination)) {
      return requestRelayRepairChange(view, relayAttachmentPath(target.messageId, target.attachmentIndex) +
        "/schedule-relay-repair", { relay_spec: destination, user_consented: true },
        "Repair scheduled.", "Could not schedule the repair.");
    }
  }

  function relayElapsed(ms) {
    return ms < 1000 ? ms + " ms" : (ms / 1000).toFixed(1) + " s";
  }

  function relayRecoveryNote(recovery) {
    if (!recovery || ![recovery.verified_local_bytes, recovery.verified_remote_bytes,
      recovery.recovery_ms, recovery.replication_ms, recovery.acknowledged_copy_bytes]
      .every((value) => Number.isSafeInteger(value) && value >= 0)) {
      return "";
    }
    return `Verified ${formatByteSize(recovery.verified_local_bytes)} on this device and ` +
      `${formatByteSize(recovery.verified_remote_bytes)} from relays in ${relayElapsed(recovery.recovery_ms)}. ` +
      `Copy took ${relayElapsed(recovery.replication_ms)} with ${formatByteSize(recovery.acknowledged_copy_bytes)} ` +
      "of payload acknowledged. This does not prove new storage or earn credit.";
  }

  function relayVerificationNote(report, spec) {
    const { verified_remote_bytes: bytes, recovery_ms: ms } = report;
    if (report.storage_service !== "unverified" || !Number.isSafeInteger(bytes) || bytes <= 0 ||
        !Number.isSafeInteger(ms) || ms < 0) return "The full read could not be confirmed.";
    return `Verified ${formatByteSize(bytes)} of encrypted data from ${relayDisplayName(spec)} in ${relayElapsed(ms)}. ` +
      "No copy saved. This check does not guarantee retention or earn credit.";
  }

  // Inventory checks only read. The conversation supplies the additional
  // context for restoring, scheduling or sharing from this device.
  function renderRelayCopyActions({ messageId, attachmentIndex, totalBytes, isCurrent, restore }) {
    const hasDeviceCopy = restore?.hasDeviceCopy;
    const attachment = relayAttachmentPath(messageId, attachmentIndex);
    const path = attachment + "/";
    const notes = restore ? state.relayRecoveryNotes : null;
    const currentPanel = () => (!notes || notes === state.relayRecoveryNotes) && isCurrent();
    const note = makeEl("p", "muted-note", notes?.get(path));
    note.setAttribute("role", "status");
    const clearNote = () => {
      notes?.delete(path);
      note.textContent = "";
    };
    const panel = makeEl("div", "attachment-local-copy");
    const details = makeEl("details", "relay-copy-picker");
    details.appendChild(makeEl("summary", "btn btn-xs btn-secondary", restore ? "Relay copy" : "Check before removal"));
    const source = makeEl("select", "field-input field-input-sm");
    source.setAttribute("aria-label", restore ? "Copy source" : "Router to verify");
    details.appendChild(source);
    const verify = makeEl("button", "btn btn-xs btn-secondary hidden", "Verify full copy");
    verify.type = "button";
    verify.disabled = true;
    const readNotice = makeEl("p", "muted-note hidden",
      `Reads the whole file (${formatByteSize(totalBytes)} plus encryption overhead). The selected router sees the request. ` +
      "No copy saved, retention guarantee or credit.");
    verify.setAttribute("aria-description", readNotice.textContent);
    details.appendChild(verify);
    details.appendChild(readNotice);
    const destination = makeEl("select", "field-input field-input-sm");
    destination.setAttribute("aria-label", "Relay destination");
    if (restore) details.appendChild(destination);
    const button = makeEl("button", "btn btn-xs btn-secondary",
      hasDeviceCopy ? "Restore relay copy" : "Copy between relays");
    button.type = "button";
    button.disabled = true;
    const addOption = (select, value, label) => {
      const option = makeEl("option", "", label);
      option.value = value;
      select.appendChild(option);
    };
    const addRelayOption = (select, spec) => {
      const report = state.relayCopyReports.get(attachment)?.relays?.find((relay) => relay.relay_spec === spec);
      const availability = report ? " · " + (RELAY_COPY_LABELS[report.status] ?? "Unchecked") : "";
      addOption(select, spec, relayDisplayName(spec) + availability);
    };
    const updateSources = () => {
      const chosen = state.relayRestoreInFlight.get(path) || source.value;
      source.replaceChildren();
      const routers = state.relayConnections?.restore_targets || [];
      if (restore) {
        if (hasDeviceCopy) addOption(source, "device", "This device");
        addOption(source, "auto", "Find a copy on this device or connected relays");
      } else {
        addOption(source, "", routers.length ? "Choose a connected router" : "No connected router · Check Mesh");
      }
      for (const spec of routers) {
        addRelayOption(source, spec);
      }
      source.value = Array.from(source.children).some((option) => option.value === chosen)
        ? chosen : !restore ? "" : hasDeviceCopy ? "device" : "auto";
    };
    const updateDestinations = () => {
      if (!restore) return;
      const chosen = destination.value;
      const sourceKey = source.value.split("#")[1];
      const targets = relayUploadTargets().filter(spec => spec.split("#")[1] !== sourceKey);
      destination.replaceChildren();
      addOption(destination, "", targets.length ? "Choose relay destination" : "No eligible destination · Check Mesh");
      if (source.value === "device" && targets.length) {
        addOption(destination, "all", "All eligible relays");
      }
      if (source.value) {
        for (const spec of targets) addRelayOption(destination, spec);
      }
      destination.value = Array.from(destination.children).some((option) => option.value === chosen) ? chosen : "";
    };
    const updateRestoreButton = () => {
      const busy = state.relayRestoreInFlight.has(path);
      const verifying = Boolean(state.relayRestoreInFlight.get(path));
      const canVerify = state.relayConnections?.restore_targets?.includes(source.value);
      verify.classList.toggle("hidden", !canVerify);
      readNotice.classList.toggle("hidden", !canVerify);
      verify.disabled = busy || !canVerify;
      verify.textContent = verifying ? "Verifying full copy…" : "Verify full copy";
      source.disabled = busy;
      if (!restore) return;
      destination.disabled = busy || !source.value;
      button.disabled = busy || !source.value || !destination.value;
      button.textContent = busy && !verifying ? "Copying encrypted attachment…" :
        source.value === "device" ? "Restore relay copy" :
          source.value === "auto" ? "Repair relay copy" : "Copy between relays";
    };
    const refreshPicker = () => {
      if (details.open) {
        updateSources();
        updateDestinations();
        updateRestoreButton();
      }
    };
    relayCopyPickers.set(details, refreshPicker);
    details.addEventListener("toggle", refreshPicker);
    source.addEventListener("change", () => {
      clearNote();
      updateDestinations();
      updateRestoreButton();
    });
    destination.addEventListener("change", () => {
      clearNote();
      updateRestoreButton();
    });
    const runAction = async (verifyOnly) => {
      if (!verifyOnly && !restore) return;
      const selectedSource = source.value;
      const selected = destination.value;
      if ((verifyOnly ? verify : button).disabled || state.relayRestoreInFlight.has(path) ||
          !details.isConnected || !currentPanel()) {
        return;
      }
      const autoSource = selectedSource === "auto";
      const handoff = !autoSource && selectedSource !== "device";
      if ((verifyOnly || handoff) && !state.relayConnections?.restore_targets?.includes(selectedSource)) {
        refreshPicker();
        showToast("Choose a connected source relay.", "error");
        return;
      }
      const targets = relayUploadTargets();
      if (!verifyOnly && (selected === "all" ? selectedSource !== "device" || !targets.length : !targets.includes(selected))) {
        refreshPicker();
        showToast("Choose an eligible destination. " + MEDIA_UPLOAD_GUIDANCE, "error");
        return;
      }
      const action = verifyOnly ? "verify-relay-copy" : autoSource ? "repair-relay-copy" : handoff ? "handoff-relay-copy" :
        selected === "all" ? "restore-relay-copy" : "restore-relay-copy-to";
      const request = { user_consented: true };
      if (!verifyOnly) request.include_details = true;
      if (verifyOnly) {
        request.source_relay = selectedSource;
      } else if (handoff) {
        request.source_relay = selectedSource;
        request.destination_relay = selected;
      } else if (selected !== "all") {
        request.relay_spec = selected;
      }
      const session = state.mediaSession;
      const current = () => state.mediaSession === session && currentPanel();
      clearNote();
      state.relayRestoreInFlight.set(path, verifyOnly ? selectedSource : "");
      updateRestoreButton();
      refreshRelayCopyPickers();
      try {
        const report = await apiRequest("POST", path + action, request);
        if (current()) {
          const summary = verifyOnly ? relayVerificationNote(report, selectedSource) : relayRecoveryNote(report.recovery);
          if (summary) {
            if (notes && notes.size >= MAX_RELAY_COPY_REPORTS) {
              notes.delete(notes.keys().next().value);
            }
            const result = verifyOnly ? new Date().toLocaleString() + " · " + summary : summary;
            notes?.set(path, result);
            note.textContent = result;
          }
          if (verifyOnly) return;
          const stored = report.replicas_stored;
          if (stored > 0) {
            const confirmation = `Relay copy confirmed by ${stored} ${stored === 1 ? "relay" : "relays"}.`;
            const pause = relayUploadPauseNotice(report);
            showToast([confirmation, pause && pause + ".", relayExpiryNotice(report)].filter(Boolean).join(" "), "success");
          } else {
            showToast(relayCopyUnavailable(report) || "No relay confirmed the copy.", "info");
          }
        }
      } catch (err) {
        if (current()) {
          showToast(mediaReadBusy(err) ? err.message :
            err.code === "relay_key_mismatch" ? "A selected relay is unavailable or its key changed. Choose a connected relay." :
            verifyOnly && (err.status === 409 || err.status === 503) ? "The relay or transfer is unavailable. Try again shortly." :
            verifyOnly && err.status === 408 ? "The full read timed out. Keep your local copy and try again on a faster connection." :
            verifyOnly ? "Could not verify the entire file from this relay. Check the attachment or choose another relay." :
            err.status === 403 ? "This copy is not allowed. " + MEDIA_UPLOAD_GUIDANCE :
            err.status === 404 && autoSource ? "No complete, verified copy was available on this device or another relay." :
            err.status === 404 && handoff ? "The source relay did not provide a complete, verified copy." :
            err.status === 404 ? "A complete local copy is required to restore this attachment." :
            err.status === 409 ? "Another attachment transfer is running or the attachment changed." :
            "Could not copy the attachment to the relay.", "error");
        }
      } finally {
        if (state.mediaSession === session) {
          state.relayRestoreInFlight.delete(path);
          updateRestoreButton();
          refreshRelayCopyPickers();
          if (restore && !details.isConnected) {
            renderTimeline();
            renderThreadDrawer();
          }
        }
      }
    };
    verify.addEventListener("click", () => runAction(true));
    panel.appendChild(details);
    panel.appendChild(note);
    if (!restore) return panel;
    button.addEventListener("click", () => runAction(false));
    details.appendChild(button);
    const schedule = makeEl("button", "btn btn-xs btn-secondary", "Schedule repair…");
    schedule.type = "button";
    schedule.title = "Schedule a repair or share temporarily from this device";
    schedule.setAttribute("aria-description", schedule.title);
    schedule.addEventListener("click", () => openRelayRepairView({
      messageId, attachmentIndex, filename: restore.filename, contactId: restore.contactId,
    }));
    details.appendChild(schedule);
    return panel;
  }

  function renderOfflineSaveOption(messageId, attachmentIndex, filename, isVideo) {
    const path = relayAttachmentPath(messageId, attachmentIndex) + "/queue-offline";
    const session = state.mediaSession;
    const account = state.account?.account_id;
    const current = () => state.unlocked && session === state.mediaSession && account === state.account?.account_id;
    const option = makeEl("div", "offline-save-option");
    const queue = makeEl("button", "btn btn-xs btn-secondary", "Queue offline save");
    const view = makeEl("button", "btn btn-xs btn-secondary hidden", "View queue");
    const note = makeEl("span", "muted-note",
      "Encrypted parts count toward your media limit. Saving can resume after unlock.");
    note.setAttribute("role", "status");
    queue.setAttribute("aria-label", "Queue offline save for " + filename);
    queue.setAttribute("aria-description", note.textContent);
    queue.type = view.type = "button";
    view.addEventListener("click", () => {
      if (!current() || !option.isConnected) return;
      openModal("modal-vault");
      if (!offlineSaveView) void toggleOfflineSaves();
      el("btn-offline-saves").focus();
    });
    queue.addEventListener("click", async () => {
      if (!current() || !option.isConnected || offlineSaveSubmissions.has(path)) return;
      const request = new AbortController();
      offlineSaveSubmissions.set(path, request);
      queue.disabled = true;
      note.textContent = "Adding to offline saves…";
      try {
        const result = await apiRequest("POST", path, { user_consented: true }, request.signal);
        if (!current() || request.signal.aborted) return;
        if (!Number.isSafeInteger(result.id)) throw new Error("invalid_offline_save");
        note.textContent = "Added to Offline saves in Account and Vault.";
        view.classList.remove("hidden");
        if (!option.isConnected) showToast(note.textContent, "success");
        if (offlineSaveView) void updateOfflineSaves(offlineSaveView);
      } catch (error) {
        if (!current() || request.signal.aborted) return;
        if (error.code === "vault_locked") return clearBrowserVault();
        note.textContent = error.status === 409 ? (isVideo ?
          "This video may be saving as you watch, or the queue is full. Check the queue and dismiss finished saves." :
          "The queue is full. Dismiss a finished save or cancel an unfinished one.") :
          error.code === "disk_full" ? DISK_FULL :
          error.status === 404 ? "This attachment is unavailable." : "Couldn’t queue this save. Try again.";
        if (error.status === 409) view.classList.remove("hidden");
        if (!option.isConnected) showToast(note.textContent, "error");
      } finally {
        if (offlineSaveSubmissions.get(path) === request) offlineSaveSubmissions.delete(path);
        if (current()) queue.disabled = false;
      }
    });
    for (const node of [queue, view, note]) option.appendChild(node);
    return option;
  }

  function canPairVideos(small, original) {
    return supportsVideoRanges(small) && supportsVideoRanges(original) &&
      !small.commons_source && !original.commons_source &&
      [small.blob_cid, original.blob_cid, small.media_key, original.media_key].every(value => typeof value === "string" && value) &&
      canonicalMediaCid(small.media_key) !== canonicalMediaCid(original.media_key) &&
      canonicalMediaCid(small.blob_cid) !== canonicalMediaCid(original.blob_cid) &&
      Number.isSafeInteger(small.total_bytes) && Number.isSafeInteger(original.total_bytes) &&
      small.total_bytes > 0 && small.total_bytes < original.total_bytes;
  }

  function pairedVideo(message, currentIndex) {
    if (message?.scope_kind !== "dm" || message.deleted) return null;
    const files = message.attachments;
    const current = files?.[currentIndex];
    if (!supportsVideoRanges(current)) return null;
    const id = current.smaller_video_for ?? current.blob_cid;
    const original = files.find(file => file.blob_cid === id);
    const small = files.find(file => file.smaller_video_for === id);
    if (!canPairVideos(small, original) || original.smaller_video_for != null ||
        (current !== small && current !== original)) return null;
    // Reject ambiguous slots, chains and multiple choices for one original.
    const cids = new Set([canonicalMediaCid(id), canonicalMediaCid(small.blob_cid)]);
    if (files.some(file => file !== small && file !== original &&
        (cids.has(canonicalMediaCid(file.blob_cid)) || cids.has(canonicalMediaCid(file.smaller_video_for))))) return null;
    const file = current === original ? small : original;
    const index = files.indexOf(file);
    // Keep the reviewed slots and file metadata in memory only. A later edit
    // or history refresh must never redirect a prior choice to another stream.
    const describe = att => [att.blob_cid, att.media_key, att.filename, att.mime, att.total_bytes,
      att.chunk_count, att.sha256_or_b3, att.smaller_video_for];
    const signature = JSON.stringify([currentIndex, index, describe(current), describe(file)]);
    return { file, index, smaller: file === small, signature };
  }

  function renderVideoChoice(card, message, attachmentIndex, isCurrent) {
    const choice = pairedVideo(message, attachmentIndex);
    if (!choice) return;
    if (!choice.smaller) {
      card.appendChild(makeEl("p", "muted-note", "Sender’s smaller version of " +
        choice.file.filename + videoSizeLabel(choice.file) + ". Actions here apply to the smaller file."));
      return;
    }
    const { file: small, index } = choice;
    const valid = () => {
      if (!isCurrent()) return false;
      return pairedVideo(findMessageById(message.message_id), attachmentIndex)?.signature === choice.signature;
    };
    const { canOpen, openRangePlayer } = videoPlaybackActions(small, message, index, valid);
    const panel = makeEl("div", "video-choice");
    const button = makeEl("button", "btn btn-xs btn-primary", "Play smaller version" + videoSizeLabel(small));
    button.type = "button";
    button.addEventListener("click", async () => {
      if (!canOpen() || button.disabled || !card.contains(button)) return;
      button.disabled = true;
      try {
        await openRangePlayer();
      } finally {
        button.disabled = !canOpen();
      }
    });
    panel.appendChild(button);
    panel.appendChild(makeEl("span", "muted-note", "The sender paired “" + small.filename +
      "” with this original. The contents may differ. Other actions on this card use the original."));
    card.appendChild(panel);
  }

  function renderAttachmentElement(att, message, attachmentIndex) {
    const card = makeEl("div", "attachment-card");
    const revision = state.channelRemovalRevisions.get(message.scope_id);
    const key = attachmentKey(att);
    const isCurrent = () => {
      if (message.scope_kind === "channel" &&
          (state.channelRemovalRevisions.get(message.scope_id) !== revision || !hasSpaceChannel(message.scope_id))) return false;
      const row = findMessageById(message.message_id);
      return state.unlocked && row && !row.deleted && row.scope_id === message.scope_id &&
        row.scope_kind === message.scope_kind && attachmentKey(row.attachments?.[attachmentIndex]) === key;
    };
    const decrypted = state.decryptedMediaCache.get(key);
    const filename = String(att.filename || (decrypted && decrypted.filename) || "encrypted-blob");
    const mime = String(att.mime || (decrypted && decrypted.mime) || "application/octet-stream");
    const totalBytes = att.total_bytes || (decrypted && decrypted.totalBytes) || 0;
    const imageName = /^image\//i.test(mime) && mediaExportName({ mime, filename });
    const imagePath = androidWebView && state.unlocked && state.account?.account_id &&
      IMAGE_SUFFIXES.has(att.mime) && att.blob_cid && att.media_key &&
      androidMediaExportPath(att, message.message_id, attachmentIndex);
    const androidExport = imagePath && {
      path: imagePath, allowed: mediaExportGuard(att, message, attachmentIndex, isCurrent, imagePath),
    };

    const metaRow = makeEl("div", "attachment-meta-row");
    metaRow.appendChild(
      makeEl("span", "attachment-filename", filename + " (" + formatByteSize(totalBytes) + ")")
    );
    metaRow.appendChild(makeEl("span", "attachment-cid", shortId(String(att.blob_cid || "64KiB-AEAD"))));
    card.appendChild(metaRow);
    renderVideoChoice(card, message, attachmentIndex, isCurrent);
    if (state.unlocked && message.message_id && att.blob_cid && att.media_key) {
      card.appendChild(renderRelayCopyCheck(message, attachmentIndex, filename, att.blob_cid));
    }
    if (att.commons_source) {
      const provenance = commonsAttribution(att.commons_source);
      if (provenance) {
        card.appendChild(provenance);
      }
    }
    if (message.scope_kind === "dm" && att.blob_cid && att.media_key) {
      const hintKey = JSON.stringify([message.scope_id, message.message_id, attachmentIndex]);
      const hint = makeEl("p", "muted-note dm-seed-notice hidden");
      hint.setAttribute("role", "status");
      dmSeedNotes.set(hintKey, hint);
      if (verifiedSeedContact(message.scope_id) && dmSeedHints.get(hintKey)?.sentAt > Date.now() - 120000) {
        hint.textContent = SEED_HINT_TEXT;
        hint.classList.remove("hidden");
      }
      card.appendChild(hint);
      const reuse = makeEl("button", "btn btn-xs btn-secondary", "Reuse in this DM");
      reuse.type = "button";
      reuse.addEventListener("click", () => {
        stageDmAttachment(att, { contactId: message.scope_id, messageId: message.message_id });
      });
      card.appendChild(reuse);
      if (state.contacts.some((contact) => contact.contact_id !== message.scope_id)) {
        const share = makeEl("button", "btn btn-xs btn-secondary", "Share to another DM");
        share.type = "button";
        share.addEventListener("click", () => openAttachmentShare(message, attachmentIndex, filename));
        card.appendChild(share);
      }
      const hasDeviceCopy = message.sender_id === state.account?.account_id || decrypted?.availableOffline;
      card.appendChild(renderRelayCopyActions({
        messageId: message.message_id, attachmentIndex, totalBytes, isCurrent,
        restore: { hasDeviceCopy, filename, contactId: message.scope_id },
      }));
    }

    if (mime.startsWith("video/") && el("watch-video").canPlayType?.(mime) === "") {
      card.appendChild(makeEl("p", "muted-note", "This video may not play in this browser. Check the format or try a different browser."));
    }
    if (decrypted) {
      if (mime.startsWith("image/")) {
        const description = att.alt_text?.trim();
        const img = document.createElement("img");
        img.className = "attachment-media-img";
        img.alt = description || filename;
        const zoom = makeEl("button", "attachment-zoom");
        zoom.type = "button";
        zoom.setAttribute("aria-label", "Open image " + filename);
        zoom.appendChild(img);
        zoom.addEventListener("click", () => {
          if (!zoom.isConnected || !isCurrent() || state.decryptedMediaCache.get(key) !== decrypted ||
              (androidExport && !androidExport.allowed())) return;
          openImageLightbox(decrypted.url, imageName, img.alt, zoom, message.message_id, androidExport);
        });
        if (mime === "image/gif") {
          card.appendChild(gifPreview(decrypted.url, {
            image: img, imageControl: zoom, blob: decrypted.blob, name: filename, description,
          }));
        } else {
          img.src = decrypted.url;
          card.appendChild(zoom);
        }
      } else if (mime.startsWith("video/")) {
        const video = document.createElement("video");
        video.className = "attachment-media-video";
        video.controls = true;
        video.preload = "metadata";
        video.playsInline = true;
        const warning = makeEl("p", "muted-note");
        warning.setAttribute("role", "status");
        video.addEventListener("error", () => {
          if (video.error?.code !== 1) {
            warning.textContent = "This browser could not play the complete video. Check the file format and codec.";
          }
        });
        video.addEventListener("playing", () => { warning.textContent = ""; });
        video.src = decrypted.url;
        video.setAttribute("aria-label", filename);
        card.appendChild(video);
        card.appendChild(warning);
        if (message.scope_kind === "dm") {
          const watch = makeEl("button", "btn btn-xs btn-secondary", "Watch together");
          watch.type = "button";
          watch.addEventListener("click", () =>
            openWatchSession(message, attachmentIndex, { ...decrypted, attachment: att }, video));
          card.appendChild(watch);
        }
      } else if (mime.startsWith("audio/")) {
        const audio = document.createElement("audio");
        audio.className = "attachment-media-audio";
        audio.controls = true;
        audio.src = decrypted.url;
        card.appendChild(audio);
      }
      card.appendChild(makeEl("div", "muted-note",
        decrypted.availableOffline ? "Available offline on this device" : "Open for this session"));
      if (!decrypted.availableOffline) {
        const keep = makeEl("button", "btn btn-xs btn-secondary", "Keep offline");
        keep.type = "button";
        keep.addEventListener("click", async () => {
          keep.disabled = true;
          await fetchDecryptedAttachment(att, { keepOffline: true, isCurrent });
          keep.disabled = false;
        });
        card.appendChild(keep);
      }
      if (!mime.startsWith("video/") && !(imageName && androidWebView)) {
        const dlLink = makeEl("a", "btn btn-xs btn-secondary", "Save Decrypted File");
        dlLink.href = decrypted.url;
        dlLink.download = imageName || filename;
        dlLink.style.marginTop = "6px";
        card.appendChild(dlLink);
        if (imageName) card.appendChild(makeEl("p", "muted-note", IMAGE_EXPORT_NOTE));
      }
      if (decrypted.availableOffline) {
        card.appendChild(renderLocalCopyRemoval(message.message_id, attachmentIndex, decrypted.blobCid));
      }
    } else if (mime.startsWith("video/")) {
      if (!supportsVideoRanges(att)) {
        card.appendChild(makeEl("p", "muted-note", "Opening this format fetches the whole video before playback."));
      }
      card.appendChild(renderVideoOpenControls(att, message, attachmentIndex, isCurrent));
    } else {
      const isAutoInline = mime.startsWith("image/") || mime.startsWith("audio/");
      if (isAutoInline && state.unlocked && !state.mediaFetchInFlight.has(key) &&
          !state.localMediaPreviewAttempts.has(att)) {
        state.localMediaPreviewAttempts.add(att);
        fetchDecryptedAttachment(att, { localOnly: true, isCurrent });
      }
      card.appendChild(renderAttachmentOpenControls(att, null, isCurrent));
    }
    if (state.unlocked && message.message_id && mime.startsWith("video/")) {
      const download = renderVideoExport(att, message, attachmentIndex, isCurrent);
      if (download) card.appendChild(download);
    }
    if (androidExport) {
      // The picker locks the vault. Let a returning user repeat the gesture
      // without having to download the preview into the WebView again.
      const actions = makeEl("div", "attachment-actions");
      actions.appendChild(androidImageExportButton(androidExport));
      actions.appendChild(makeEl("span", "muted-note", IMAGE_EXPORT_NOTE));
      card.appendChild(actions);
    }
    if (state.unlocked && message.scope_kind === "dm" && message.message_id &&
        att.blob_cid && att.media_key && !decrypted?.availableOffline) {
      card.appendChild(renderOfflineSaveOption(message.message_id, attachmentIndex, filename, mime.startsWith("video/")));
    }
    return card;
  }

  function renderEmbedElement(embed) {
    const box = makeEl("div", "embed-card");
    if (embed.site_name) {
      box.appendChild(makeEl("div", "embed-site", embed.site_name));
    }
    box.appendChild(makeEl("div", "embed-title", embed.title || embed.url || "Link Preview"));
    if (embed.description) {
      box.appendChild(makeEl("div", "embed-desc", embed.description));
    }
    if (embed.url) {
      box.appendChild(makeEl("div", "attachment-cid", embed.url));
    }
    return box;
  }

  /* Safe Pure-DOM Rich Markdown & Fenced Code Block Renderer (textContent + createElement only) */
  const WBG_CODE_START = /^WBG0:[A-Za-z0-9_-]{32,}/;

  function compactWbgCode(code) {
    const button = makeEl("button", "compact-code code-copy", shortId(code));
    button.type = "button";
    button.title = "Copy WBG0 code";
    button.setAttribute("aria-label", "Copy WBG0 code");
    button.addEventListener("click", () => copyCompactCode(button, code, "WBG0 code"));
    return button;
  }

  function isUrlStopChar(ch) {
    return (
      ch === " " ||
      ch === "\t" ||
      ch === "\n" ||
      ch === "\r" ||
      ch === "<" ||
      ch === ">" ||
      ch === "\"" ||
      ch === "'" ||
      ch === "(" ||
      ch === ")"
    );
  }

  function appendInlineFormatted(parent, lineText, messageId) {
    const text = String(lineText || "");
    let pos = 0;
    let plainBuf = "";

    function flushPlain() {
      if (plainBuf) {
        parent.appendChild(document.createTextNode(plainBuf));
        plainBuf = "";
      }
    }

    while (pos < text.length) {
      const ch = text.charAt(pos);

      if (text.startsWith("WBG0:", pos)) {
        const code = WBG_CODE_START.exec(text.slice(pos))?.[0];
        if (code) {
          flushPlain();
          parent.appendChild(compactWbgCode(code));
          pos += code.length;
          continue;
        }
      }

      // 1. Inline code `...`
      if (ch === "`") {
        const closeTick = text.indexOf("`", pos + 1);
        if (closeTick > pos + 1) {
          flushPlain();
          const content = text.slice(pos + 1, closeTick);
          const token = content.trim();
          parent.appendChild(WBG_CODE_START.exec(token)?.[0] === token
            ? compactWbgCode(token) : makeEl("code", "md-inline-code", content));
          pos = closeTick + 1;
          continue;
        }
      }

      // 2. Explicit http:// or https:// URL (consent-gated unfurl or safe copy; never auto-fetched)
      if (text.startsWith("https://", pos) || text.startsWith("http://", pos)) {
        let endIdx = pos;
        while (endIdx < text.length && !isUrlStopChar(text.charAt(endIdx))) {
          endIdx += 1;
        }
        let rawUrl = text.slice(pos, endIdx);
        let trimmedSuffix = "";
        while (
          rawUrl.length > 8 &&
          ".,;:!".indexOf(rawUrl.charAt(rawUrl.length - 1)) !== -1
        ) {
          trimmedSuffix = rawUrl.charAt(rawUrl.length - 1) + trimmedSuffix;
          rawUrl = rawUrl.slice(0, rawUrl.length - 1);
        }
        if (rawUrl.length > 8) {
          flushPlain();
          const clean = withoutLinkTracking(rawUrl);
          const youtube = youtubeLink(clean);
          const linkSpan = makeEl("span", "md-safe-link", clean);
          if (typeof linkSpan.setAttribute === "function") {
            linkSpan.setAttribute("role", "button");
          }
          linkSpan.tabIndex = 0;
          linkSpan.title = youtube ? "YouTube link options. Wobbegong has not contacted YouTube." :
            "Click for consent-gated unfurl or safe copy (never auto-fetched)";
          let actionTray = null;
          linkSpan.addEventListener("click", () => {
            if (actionTray && actionTray.parentNode) {
              actionTray.parentNode.removeChild(actionTray);
              actionTray = null;
              return;
            }
            actionTray = makeEl("span", "inline-row");
            actionTray.style.display = "inline-flex";
            actionTray.style.marginLeft = "6px";
            const unfurlBtn = makeEl("button", "btn btn-xs btn-primary");
            setLinkPreviewAction(unfurlBtn, clean, youtube);
            unfurlBtn.type = "button";
            unfurlBtn.addEventListener("click", (ev) => {
              ev.stopPropagation();
              consentAndUnfurlUrl(rawUrl, messageId || null);
            });
            const copyBtn = makeEl("button", "btn btn-xs btn-secondary", clean === rawUrl ? "Copy URL" : "Copy clean link");
            copyBtn.type = "button";
            copyBtn.addEventListener("click", (ev) => {
              ev.stopPropagation();
              copyToClipboard(clean, "URL");
            });
            if (!youtube || youtube.videoId) {
              actionTray.appendChild(unfurlBtn);
            }
            actionTray.appendChild(copyBtn);
            if (clean !== rawUrl) {
              const original = makeEl("button", "btn btn-xs btn-secondary", "Copy original");
              original.type = "button";
              original.addEventListener("click", () => copyToClipboard(rawUrl, "Original link"));
              actionTray.appendChild(original);
            }
            if (linkSpan.nextSibling) {
              parent.insertBefore(actionTray, linkSpan.nextSibling);
            } else {
              parent.appendChild(actionTray);
            }
          });
          parent.appendChild(linkSpan);
          linkSpan.addEventListener("keydown", (ev) => {
            if (ev.key === "Enter" || ev.key === " ") {
              ev.preventDefault();
              linkSpan.click();
            }
          });
          if (trimmedSuffix) {
            plainBuf += trimmedSuffix;
          }
          pos = endIdx;
          continue;
        }
      }

      // 3. Bold **...**
      if (text.startsWith("**", pos)) {
        const closeBold = text.indexOf("**", pos + 2);
        if (closeBold > pos + 2) {
          flushPlain();
          const strong = makeEl("strong", "md-bold");
          appendInlineFormatted(strong, text.slice(pos + 2, closeBold), messageId);
          parent.appendChild(strong);
          pos = closeBold + 2;
          continue;
        }
      }

      // 4. Italic *...*
      if (ch === "*" && text.charAt(pos + 1) !== "*" && text.charAt(pos + 1) !== " ") {
        const closeItal = text.indexOf("*", pos + 1);
        if (closeItal > pos + 1 && text.charAt(closeItal - 1) !== " ") {
          flushPlain();
          const content = text.slice(pos + 1, closeItal);
          parent.appendChild(WBG_CODE_START.exec(content)?.[0] === content
            ? compactWbgCode(content) : makeEl("em", "md-italic", content));
          pos = closeItal + 1;
          continue;
        }
      }

      plainBuf += ch;
      pos += 1;
    }

    flushPlain();
  }

  function renderFormattedBody(container, rawText, messageId) {
    container.replaceChildren();
    const source = String(rawText || "");
    if (!source) {
      return;
    }

    const lines = source.split("\n");
    let idx = 0;

    while (idx < lines.length) {
      const line = lines[idx];
      const trimmed = line.trim();

      // Fenced code block ```lang
      if (trimmed.startsWith("```")) {
        const afterTicks = trimmed.slice(3).trim();
        // Single-line ```code``` fence check
        if (afterTicks.endsWith("```") && afterTicks.length > 3) {
          const singleCode = afterTicks.slice(0, afterTicks.length - 3).trim();
          container.appendChild(buildCodeBlockElement("code", singleCode));
          idx += 1;
          continue;
        }
        const lang = afterTicks || "code";
        idx += 1;
        const codeLines = [];
        while (idx < lines.length && !lines[idx].trim().startsWith("```")) {
          codeLines.push(lines[idx]);
          idx += 1;
        }
        if (idx < lines.length && lines[idx].trim().startsWith("```")) {
          idx += 1;
        }
        container.appendChild(buildCodeBlockElement(lang, codeLines.join("\n")));
        continue;
      }

      // Blockquote > ...
      if (line.startsWith("> ") || line === ">") {
        const quoteEl = makeEl("blockquote", "md-blockquote");
        let firstQuoteLine = true;
        while (
          idx < lines.length &&
          (lines[idx].startsWith("> ") || lines[idx] === ">")
        ) {
          if (!firstQuoteLine) {
            quoteEl.appendChild(document.createElement("br"));
          }
          const qContent = choose(
            lines[idx].startsWith("> "),
            lines[idx].slice(2),
            ""
          );
          appendInlineFormatted(quoteEl, qContent, messageId);
          firstQuoteLine = false;
          idx += 1;
        }
        container.appendChild(quoteEl);
        continue;
      }

      // Empty separator line
      if (!trimmed) {
        idx += 1;
        continue;
      }

      // Paragraph of consecutive normal lines
      const para = makeEl("div", "md-paragraph");
      let firstLine = true;
      while (
        idx < lines.length &&
        lines[idx].trim() !== "" &&
        !lines[idx].trim().startsWith("```") &&
        !lines[idx].startsWith("> ") &&
        lines[idx] !== ">"
      ) {
        if (!firstLine) {
          para.appendChild(document.createElement("br"));
        }
        appendInlineFormatted(para, lines[idx], messageId);
        firstLine = false;
        idx += 1;
      }
      container.appendChild(para);
    }
  }

  function buildCodeBlockElement(lang, codeText) {
    const token = codeText.trim();
    if (WBG_CODE_START.exec(token)?.[0] === token) {
      const line = makeEl("div", "md-paragraph");
      line.appendChild(compactWbgCode(token));
      return line;
    }
    const wrap = makeEl("div", "md-code-block");
    const header = makeEl("div", "md-code-header");
    header.appendChild(makeEl("span", "md-code-lang", lang || "code"));
    const copyBtn = makeEl("button", "md-copy-code-btn", "Copy Code");
    copyBtn.type = "button";
    copyBtn.addEventListener("click", () => {
      copyToClipboard(codeText, "code block");
      copyBtn.textContent = "Copied!";
      window.setTimeout(() => {
        copyBtn.textContent = "Copy Code";
      }, 1500);
    });
    header.appendChild(copyBtn);
    wrap.appendChild(header);

    const pre = makeEl("pre", "md-code-pre");
    const codeNode = document.createElement("code");
    codeNode.textContent = codeText;
    pre.appendChild(codeNode);
    wrap.appendChild(pre);
    return wrap;
  }

  let pendingDmsView = null;

  function clearPendingDms() {
    pendingDmsView?.controller.abort();
    pendingDmsView = null;
    el("pending-dms-list").replaceChildren();
    el("pending-dms-status").textContent = "";
    el("btn-older-pending-dms").classList.add("hidden");
  }

  async function openPendingDms(opener) {
    if (!state.unlocked) {
      return;
    }
    clearPendingDms();
    const view = {
      opener,
      controller: new AbortController(),
      before: null,
      next: null,
      receipts: new Map(),
      loading: false,
      refreshRequested: false,
    };
    pendingDmsView = view;
    openModal("modal-pending-dms");
    el("btn-close-pending-dms").focus();
    await loadPendingDms(view, null);
  }

  function refreshPendingDms(messageId = null, receipt = null) {
    const view = pendingDmsView;
    if (!view || !state.unlocked) {
      return;
    }
    if (messageId !== null) {
      const displayed = view.receipts.get(messageId);
      if ((!displayed && !view.loading) ||
          (displayed && receipt && maxReceiptState(displayed, receipt) === displayed)) {
        return;
      }
    }
    if (view.loading) {
      view.refreshRequested = true;
    } else {
      void loadPendingDms(view, view.before);
    }
  }

  async function loadPendingDms(view, before) {
    const isCurrent = () => state.unlocked && pendingDmsView === view;
    if (!view || !isCurrent() || view.loading) {
      return;
    }
    const list = el("pending-dms-list");
    const status = el("pending-dms-status");
    const refresh = el("btn-refresh-pending-dms");
    const older = el("btn-older-pending-dms");
    const previousFocus = document.activeElement;
    const restoreFocus = previousFocus === refresh || previousFocus === older || list.contains(previousFocus);
    view.before = before;
    view.loading = true;
    refresh.disabled = true;
    older.disabled = true;
    status.textContent = "Checking pending delivery…";
    try {
      const page = await apiRequest("POST", "/api/v1/dms/pending", { before }, view.controller.signal);
      if (!isCurrent() || view.refreshRequested) {
        return;
      }
      if (!Array.isArray(page.messages)) {
        throw new Error("Invalid pending delivery page");
      }
      const rows = [];
      view.receipts.clear();
      for (const message of page.messages) {
        const receipt = recordDmReceipt(message.message_id, message.receipt_state);
        if (RECEIPT_RANK[receipt] >= RECEIPT_RANK.DeliveredToRecipient) continue;
        view.receipts.set(message.message_id, receipt);
        rows.push(buildPendingDmRow(message, receipt, view, before));
      }
      list.replaceChildren(...rows);
      view.next = page.next_before || null;
      older.classList.toggle("hidden", !view.next);
      status.textContent = "";
      if (!rows.length) {
        status.textContent = view.next ? "No messages on this page are awaiting confirmation."
          : before ? "No older messages are awaiting confirmation."
          : "No messages are awaiting confirmation.";
      }
    } catch (_err) {
      if (isCurrent()) {
        status.textContent = "Could not check pending delivery. Try again.";
      }
    } finally {
      if (isCurrent()) {
        view.loading = false;
        if (view.refreshRequested) {
          view.refreshRequested = false;
          void loadPendingDms(view, before);
        } else {
          refresh.disabled = false;
          older.disabled = false;
          if (restoreFocus && (document.activeElement === previousFocus || document.activeElement === document.body)) {
            const focus = previousFocus === older && view.next ? older : refresh;
            focus.focus();
          }
        }
      }
    }
  }

  function buildPendingDmRow(message, receipt, view, before) {
    const row = makeEl("li", "pending-dm-item");
    const sent = new Date(message.created_at_ms).toLocaleString();
    const heading = makeEl("div");
    row.appendChild(bindRecipientLabel(heading, message.contact_id, () => {
      heading.textContent = recipientName(message.contact_id) + " · " + sent;
    }));
    const stage = receiptDetails(receipt, !message.retry, message.retry_held);
    const blocked = dmBlocked(message.contact_id);
    row.appendChild(makeEl("span", "receipt-badge receipt-" + receipt, stage.label));
    row.appendChild(makeEl("p", "muted-note", stage.hint +
      (blocked ? " DMs blocked. Queued sends are paused." :
        message.retry && !message.retry_held ? " This device will retry automatically." : "")));

    const actions = makeEl("div", "inline-row");
    const open = makeEl("button", "btn btn-xs btn-secondary", "Open message");
    open.type = "button";
    if (dmRemoved(message.contact_id)) {
      open.disabled = true;
      open.textContent = "Restore contact to open";
    }
    open.addEventListener("click", () => jumpToSearchResult({
      kind: "message", scopeKind: "dm", scopeId: message.contact_id, messageId: message.message_id,
    }));
    actions.appendChild(open);
    if (message.retry && !message.retry_held && !blocked) {
      const retry = makeEl("button", "btn btn-xs btn-secondary", "Retry delivery");
      retry.type = "button";
      labelDmRetry(retry, message.contact_id);
      retry.addEventListener("click", () => requestDmRetry(message.message_id, message.contact_id, retry, () => {
        if (pendingDmsView === view && el("pending-dms-list").contains(retry)) {
          return loadPendingDms(view, before);
        }
      }));
      actions.appendChild(retry);
    }
    row.appendChild(actions);
    return row;
  }

  async function requestDmRetry(messageId, contactId, button, refreshAfterRetry) {
    if (!state.unlocked || button.disabled || dmBlocked(contactId)) {
      return;
    }
    const session = state.mediaSession;
    const isCurrent = () => state.unlocked && state.mediaSession === session;
    button.disabled = true;
    try {
      const path = "/api/v1/messages/" + encodeURIComponent(messageId) + "/retry";
      const result = await apiRequest("POST", path, {});
      if (!isCurrent()) {
        return;
      }
      if (result.retry_scheduled) {
        showToast("Delivery retry requested. Waiting for the recipient to confirm.");
      }
      await refreshAfterRetry(result.retry_scheduled);
      if (isCurrent() && !result.retry_scheduled) {
        showToast("There is no pending retry for this message.");
      }
    } catch (err) {
      if (isCurrent()) {
        if (["relay_tunnel_required", "router_only_hold", "dm_contact_blocked"].includes(err.code)) showToast(err.message, "error");
        else showToast(err.status === 409 ? "A delivery retry was just requested." : "Could not request a delivery retry.", "info");
      }
    } finally {
      button.disabled = false;
    }
  }

  // Bind disclosure to one reviewed revision in this unlocked conversation.
  // Avoid serializing the message object, which includes attachment capabilities.
  const OFFLINE_DM_PREFIX = "WBG-DM1:";
  let offlineDm = null;
  let offlineDmContactId = null;

  function offlineDmContact() {
    const contact = state.offlineDmCodes && state.account?.account_id && dmBlockContact();
    return contact?.verified && !dmBlocked(contact.contact_id) ? contact : null;
  }

  function offlineDmKind(msg) {
    if (!msg || msg.scope_kind !== "dm" || msg.deleted || msg.edited_at_ms != null ||
        msg.reply_to_id || msg.embed || msg.attachments.length || !msg.body.trim() ||
        Date.now() - msg.created_at_ms >= 7 * 86400000 || new TextEncoder().encode(msg.body).length > 32768) return null;
    const delivered = RECEIPT_RANK[msg.receipt_state] >= RECEIPT_RANK.DeliveredToRecipient;
    if (msg.sender_id === msg.scope_id && delivered) return "receipt";
    return msg.sender_id === state.account?.account_id && !delivered && msg.retry_pending && !msg.retry_held
      ? "message" : null;
  }

  function appendOfflineDmAction(actions, msg) {
    if (!offlineDmContactId || msg?.scope_id !== offlineDmContactId) return;
    const kind = offlineDmKind(msg);
    if (!kind) return;
    const receipt = kind === "receipt";
    const button = makeEl("button", "msg-action-btn", receipt ? "Receipt code" : "DM code");
    button.type = "button";
    button.dataset.offlineDm = kind;
    button.title = receipt ? "Export delivery receipt" : "Export offline DM";
    button.setAttribute("aria-label", button.title);
    button.setAttribute("aria-haspopup", "dialog");
    button.addEventListener("click", () => openOfflineDm(msg, kind));
    actions.appendChild(button);
  }

  function renderOfflineDmControls() {
    const id = offlineDmContact()?.contact_id ?? null;
    if (offlineDm && !currentOfflineDm(offlineDm)) closeModals();
    if (id === offlineDmContactId) return;
    offlineDmContactId = id;
    el("btn-import-offline-dm").classList.toggle("hidden", !id);
    // A trust change should not restart media players or discard an edit.
    const timeline = el("message-timeline");
    for (const button of timeline.querySelectorAll("[data-offline-dm]")) button.remove();
    if (!id || state.dmHistory?.contactId !== id) return;
    const messages = state.messagesByScope.get(scopeKey("dm", id)) || [];
    const byId = new Map(messages.map(msg => [msg.message_id, msg]));
    for (const card of timeline.children) {
      const actions = card.querySelector(".msg-actions");
      if (actions) appendOfflineDmAction(actions, byId.get(card.dataset.messageId));
    }
  }

  function currentOfflineDm(view) {
    if (!view || view.session !== state.mediaSession || view.accountId !== state.account?.account_id ||
        view.contactId !== offlineDmContact()?.contact_id) return false;
    if (!view.id) return true;
    const msg = state.messagesByScope.get(scopeKey("dm", view.contactId))?.find(m => m.message_id === view.id);
    return offlineDmKind(msg) === view.kind;
  }

  function clearOfflineDm() {
    offlineDm = null;
    el("offline-dm-code").value = "";
    el("offline-dm-contact").textContent = "";
    el("offline-dm-help").textContent = "";
    el("offline-dm-status").textContent = "";
  }

  function openOfflineDm(msg, kind) {
    const contact = offlineDmContact();
    if (!contact || (msg && msg.scope_id !== contact.contact_id)) return;
    const view = { session: state.mediaSession, accountId: state.account.account_id,
      contactId: contact.contact_id, id: msg?.message_id, kind };
    if (!currentOfflineDm(view)) return;
    clearOfflineDm();
    offlineDm = view;
    el("offline-dm-contact").textContent = contact.alias + " (" + shortId(contact.contact_id) + ")";
    el("offline-dm-title").textContent = !msg ? "Import offline DM or receipt" :
      kind === "receipt" ? "Export delivery receipt" : "Export offline DM";
    el("offline-dm-help").textContent = !msg
      ? "Paste one complete code from this contact. Importing saves the message or updates delivery in this chat."
      : kind === "receipt" ? "Create a code to return to the sender. It won’t reveal whether you read the message."
      : "Create a code for this queued text. It stays queued until delivery is confirmed. Deleting it cannot recall a shared code.";
    const field = el("offline-dm-code");
    field.classList.toggle("hidden", Boolean(msg));
    field.readOnly = Boolean(msg);
    el("offline-dm-copy").classList.add("hidden");
    el("offline-dm-import").classList.toggle("hidden", Boolean(msg));
    el("offline-dm-export").classList.toggle("hidden", !msg);
    const action = el(msg ? "offline-dm-export" : "offline-dm-import");
    action.disabled = false;
    openModal("modal-offline-dm");
    (msg ? action : field).focus();
  }

  function validOfflineDmSealed(value) {
    // Allow one extra character in the field so an overlong paste cannot silently become valid.
    if (typeof value !== "string" || !value.length || value.length > 180 * 1024) return false;
    try {
      return btoa(atob(value)) === value;
    } catch {
      return false;
    }
  }

  async function exchangeOfflineDm(importing) {
    const view = offlineDm;
    if (!view || view.busy || view.done || importing === Boolean(view.id)) return;
    if (!currentOfflineDm(view)) return closeModals();
    const status = el("offline-dm-status");
    const field = el("offline-dm-code");
    const action = el(importing ? "offline-dm-import" : "offline-dm-export");
    const body = { consent: true, contact_id: view.contactId };
    if (importing) {
      // A terminal may include its one final line break. Textarea values normalize CRLF to LF.
      const code = field.value.replace(/\n$/, "");
      body.sealed = code.slice(OFFLINE_DM_PREFIX.length);
      if (!code.startsWith(OFFLINE_DM_PREFIX) || !validOfflineDmSealed(body.sealed)) {
        status.textContent = "Paste one complete WBG-DM1: code on a single line, without spaces.";
        field.focus();
        return;
      }
    } else {
      body.message_id = view.id;
      body.receipt = view.kind === "receipt";
    }
    view.busy = true;
    action.disabled = true;
    field.readOnly = true;
    status.textContent = importing ? "Checking code…" : "Creating code…";
    const current = () => offlineDm === view && currentOfflineDm(view);
    try {
      const result = await apiRequest("POST", "/api/v1/android/dm-file/" + (importing ? "import" : "export"), body);
      if (!current()) return;
      if (importing) {
        if (!["message", "receipt"].includes(result.kind) || !result.message_id) throw new Error();
        field.value = "";
        field.classList.add("hidden");
        status.textContent = result.kind === "message"
          ? "Message imported. Choose Receipt code on the message to confirm delivery to the sender."
          : "Delivery confirmed. Read status is unchanged.";
      } else {
        if (!validOfflineDmSealed(result.sealed)) throw new Error();
        field.value = OFFLINE_DM_PREFIX + result.sealed;
        field.classList.remove("hidden");
        el("offline-dm-copy").classList.remove("hidden");
        el("offline-dm-copy").focus();
        status.textContent = "Code ready. Nothing has been copied or sent.";
      }
      view.done = true;
      action.classList.add("hidden");
      if (importing) el("modal-offline-dm").focus();
    } catch (err) {
      if (!current()) return;
      status.textContent = err.code === "router_only_hold" ? err.message :
        err.status === 403 ? "Use Offline mode with strict routing off. Check that you both verified each other and already have a DM session." :
        err.status === 409 ? "Already imported or no longer awaiting delivery. Check this chat." :
        err.status === 400 ? "Check the contact, code and both clocks. Only recent, unedited plain text is eligible." :
        "Could not confirm the exchange. Check this chat before trying again.";
      action.disabled = false;
      field.readOnly = !importing;
    } finally {
      view.busy = false;
      if (offlineDm === view && !currentOfflineDm(view)) closeModals();
    }
  }

  async function copyOfflineDm() {
    const view = offlineDm;
    if (!view?.id || !view.done) return;
    if (!currentOfflineDm(view)) return closeModals();
    const field = el("offline-dm-code");
    const current = () => offlineDm === view && currentOfflineDm(view);
    try {
      await navigator.clipboard.writeText(field.value);
      if (current()) el("offline-dm-status").textContent = "Code copied. Share it only with this contact.";
    } catch {
      if (!current()) return;
      el("offline-dm-status").textContent = "Clipboard unavailable. Copy the selected code manually.";
      field.focus();
      field.select();
    }
  }

  let dmReport = null;

  function isReceivedDm(msg) {
    return state.unlocked && state.account?.account_id && msg?.scope_kind === "dm" &&
      !msg.deleted && msg.sender_id === msg.scope_id && msg.sender_id !== state.account.account_id;
  }

  function currentReportMessage(view) {
    const scope = currentScope();
    if (!view || view.session !== state.mediaSession || scope?.kind !== "dm" || scope.id !== view.contactId) return null;
    const msg = state.messagesByScope.get(scopeKey("dm", scope.id))?.find(m => m.message_id === view.id);
    return isReceivedDm(msg) && msg.body === view.body && msg.edited_at_ms === view.editedAt ? msg : null;
  }

  function clearDmReport() {
    dmReport = null;
    el("dm-report-include-text").checked = false;
    el("dm-report-preview").value = "";
    el("dm-report-status").textContent = "";
  }

  function renderDmReport() {
    const msg = currentReportMessage(dmReport);
    if (!msg) {
      if (dmReport) closeModals();
      return;
    }
    const include = el("dm-report-include-text");
    include.disabled = !msg.body;
    const report = {
      type: "Wobbegong DM report (unverified)",
      sender_id: msg.sender_id,
      message_id: msg.message_id,
      edited: Boolean(msg.edited_at_ms),
    };
    if (msg.body && include.checked) report.body = msg.body;
    el("dm-report-preview").value = JSON.stringify(report, null, 2);
    el("dm-report-status").textContent = "";
  }

  function openDmReport(msg, opener) {
    const view = { session: state.mediaSession, contactId: msg.scope_id, id: msg.message_id,
      body: msg.body, editedAt: msg.edited_at_ms, opener };
    if (!currentReportMessage(view)) return;
    clearDmReport();
    dmReport = view;
    openModal("modal-dm-report");
    renderDmReport();
    el("dm-report-preview").focus();
  }

  async function copyDmReport() {
    const view = dmReport;
    if (!view) return;
    if (!currentReportMessage(view)) return closeModals();
    const preview = el("dm-report-preview");
    const text = preview.value;
    const current = () => dmReport === view && text === preview.value && currentReportMessage(view);
    try {
      await navigator.clipboard.writeText(text);
      if (current()) el("dm-report-status").textContent = "Report copied. Nothing was sent.";
    } catch {
      if (!current()) return;
      el("dm-report-status").textContent = "Clipboard unavailable. Select and copy the preview manually.";
      preview.focus();
      preview.select();
    }
  }

  let dmDeletion = null;

  function currentDmDeletion({ session, review }, requireVisible = true) {
    const scope = currentScope();
    if (session !== state.mediaSession || state.account?.account_id !== review.account_id ||
        (requireVisible && (scope?.kind !== "dm" || scope.id !== review.contact_id))) return false;
    const msg = findMessageById(review.message_id);
    return isReceivedDm(msg) && msg.scope_id === review.contact_id &&
      msg.created_at_ms === review.created_at_ms && msg.edited_at_ms === review.edited_at_ms;
  }

  function clearDmDeletion() {
    dmDeletion = null;
    el("delete-for-me-context").textContent = "";
    el("delete-for-me-confirm").disabled = true;
  }

  function openDmDeletion(msg, accountId, opener) {
    if (!opener.isConnected || findMessageById(msg.message_id) !== msg) return;
    const review = { account_id: accountId, contact_id: msg.scope_id, message_id: msg.message_id,
      created_at_ms: msg.created_at_ms, edited_at_ms: msg.edited_at_ms };
    const view = { session: state.mediaSession, review, opener };
    if (!currentDmDeletion(view)) return;
    dmDeletion = view;
    el("delete-for-me-context").textContent =
      resolveAuthorLabel(msg.sender_id, msg.sender_alias) + " · " + formatTimestamp(msg.created_at_ms);
    el("delete-for-me-confirm").disabled = false;
    openModal("modal-delete-for-me");
    el("delete-for-me-cancel").focus();
  }

  async function confirmDmDeletion() {
    const view = dmDeletion;
    const confirm = el("delete-for-me-confirm");
    if (!view || confirm.disabled) return;
    if (!currentDmDeletion(view)) return closeModals();
    confirm.disabled = true;
    const { review } = view;
    try {
      const result = await apiRequest("POST",
        "/api/v1/messages/" + encodeURIComponent(review.message_id) + "/delete-for-me",
        { confirm: true, review });
      if (result?.message_id !== review.message_id || result.deleted !== true || result.local_only !== true) {
        throw new Error("Deletion not confirmed");
      }
      // After a confirmed write, clear the matching cached DM even if the user changed chats.
      if (!currentDmDeletion(view, false)) return;
      applyMessageChange({ message_id: review.message_id, scope_kind: "dm", scope_id: review.contact_id }, true);
    } catch (err) {
      if (view !== dmDeletion || !currentDmDeletion(view)) return;
      closeModals();
      showToast(err.status === 409 ? "The message changed. Review it again before deleting." :
        err.status === 404 ? "This message is no longer available." :
        err.status === 403 ? "Open the original vault and choose a message you received." :
        "Could not confirm deletion. Check the conversation before trying again.", "error");
    }
  }

  function threadLink(channelId, rootId, count) {
    const button = makeEl("button", "thread-open-pill",
      count + " thread " + choose(count === 1, "reply", "replies") + " →");
    button.type = "button";
    button.addEventListener("click", () => openThread(rootId, channelId));
    return button;
  }

  function setDmReceiptBadge(badge, msg) {
    const unconfirmed = msg.sender_id === state.account?.account_id &&
      RECEIPT_RANK[msg.receipt_state] < RECEIPT_RANK.DeliveredToRecipient;
    const stage = receiptDetails(msg.receipt_state, unconfirmed && msg.retry_pending === false, unconfirmed && msg.retry_held);
    badge.className = "receipt-badge receipt-" + msg.receipt_state;
    badge.textContent = stage.label;
    badge.title = stage.hint;
    badge.setAttribute("aria-label", stage.label + ". " + stage.hint);
    return unconfirmed;
  }

  // A receipt changes only the badge and delivery actions. Leave playing
  // media and editors attached, and coalesce changes while the tab is hidden.
  function refreshDmReceipt(msg, cards = null) {
    if (offlineDm?.id === msg.message_id && !currentOfflineDm(offlineDm)) closeModals();
    const history = state.dmHistory;
    if (msg.deleted || msg.scope_kind !== "dm" || state.navMode !== "dm" ||
        state.activeContactId !== msg.scope_id || history?.contactId !== msg.scope_id ||
        !history.messageIds.has(msg.message_id)) return;
    if (document.hidden) {
      (history.deferredReceipts ??= new Set()).add(msg.message_id);
      return;
    }
    const card = cards ? cards.get(msg.message_id) :
      Array.from(el("message-timeline").children).find(node => node.dataset.messageId === msg.message_id);
    const badge = card?.querySelector(".receipt-badge");
    if (!badge) return;
    if (!setDmReceiptBadge(badge, msg)) card.querySelector("[data-dm-retry]")?.remove();
    if (offlineDmContactId === msg.scope_id) {
      const actions = card.querySelector(".msg-actions");
      const previous = actions?.querySelector("[data-offline-dm]");
      if (actions && previous?.dataset.offlineDm !== offlineDmKind(msg)) {
        previous?.remove();
        appendOfflineDmAction(actions, msg);
      }
    }
  }

  function resumeDmReceipts() {
    const history = state.dmHistory;
    if (!history?.deferredReceipts || state.navMode !== "dm" || history.contactId !== state.activeContactId) return;
    const pending = history.deferredReceipts;
    history.deferredReceipts = null;
    const cards = new Map(Array.from(el("message-timeline").children, card => [card.dataset.messageId, card]));
    for (const msg of state.messagesByScope.get(scopeKey("dm", history.contactId)) || []) {
      if (pending.has(msg.message_id)) refreshDmReceipt(msg, cards);
    }
  }

  const dmExpiryTime = new Intl.DateTimeFormat(undefined, {
    year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit",
  });

  function buildMessageCard(msg, allMessages, options) {
    const inThreadDrawer = Boolean(options && options.inThreadDrawer);
    const listId = !inThreadDrawer ? "message-timeline" :
      msg.thread_root_id ? "thread-replies-list" : "thread-root-container";
    const myId = state.account && state.account.account_id;
    const isMine = Boolean(myId && msg.sender_id === myId);
    const isHighlighted = state.highlightedMessageId === msg.message_id;

    const card = makeEl(
      "article",
      "msg-card" +
        choose(isMine, " msg-card-mine", "") +
        choose(msg.deleted, " msg-card-tombstone", "") +
        choose(isHighlighted, " msg-highlight-flash", "")
    );
    card.dataset.messageId = msg.message_id;

    if (!msg.deleted && msg.reply_to_id) {
      const parent = allMessages.find((m) => m.message_id === msg.reply_to_id);
      let snippet = "Reply to " + shortId(msg.reply_to_id);
      if (parent?.deleted) {
        snippet = "Message deleted";
      } else if (parent) {
        snippet =
          resolveAuthorLabel(parent.sender_id, parent.sender_alias) +
          ": " +
          (parent.body || "[attachment]").slice(0, 60);
      }
      const reference = makeEl("div", "msg-reply-ref", "↳ " + snippet);
      if (msg.scope_kind === "dm" && !parent?.deleted) {
        const open = makeEl("button", "btn btn-xs btn-secondary", "Open reply target");
        open.type = "button";
        open.addEventListener("click", () => jumpToSearchResult({
          kind: "message", scopeKind: "dm", scopeId: msg.scope_id, messageId: msg.reply_to_id,
        }));
        reference.appendChild(open);
      }
      card.appendChild(reference);
    }

    const header = makeEl("div", "msg-header");
    const authorRow = makeEl("div", "msg-author-row");
    authorRow.appendChild(
      makeEl("span", "msg-author", resolveAuthorLabel(msg.sender_id, msg.sender_alias))
    );
    authorRow.appendChild(makeEl("span", "msg-time", formatTimestamp(msg.created_at_ms)));

    const edit = state.messageEdit;
    const editingHere = isMine && edit?.messageId === msg.message_id && edit.listId === listId;
    if (msg.scope_kind === "channel" && !msg.deleted && !editingHere) {
      const info = makeEl("details", "msg-edit-info");
      if (msg.edited_at_ms === null) {
        info.appendChild(makeEl("summary", "", msg.post_verified ? "Signed post" : "Unconfirmed post"));
        info.appendChild(makeEl("p", "", msg.post_verified ?
          "The author’s account signed the text, original alias, time, Space, channel, thread and reply links, attachment details and link preview. This does not verify reactions, anyone’s real identity or the accuracy of the post." :
          "Wobbegong could not verify the author’s signature on this post. Older posts may have no signature."));
      } else {
        const when = "Edited at " + formatTimestamp(msg.edited_at_ms);
        const signed = hasVerifiedEdit(msg);
        info.appendChild(makeEl("summary", "", signed ? "Signed edit" : "Unconfirmed edit"));
        info.appendChild(makeEl("p", "", when + ". " + (signed ?
          "The signature covers only the edited text. It does not confirm attachments, the original sender’s approval or anyone’s identity." :
          "Wobbegong could not verify a signature for this edited text.")));
      }
      authorRow.appendChild(info);
    } else if (msg.scope_kind === "dm" && msg.edited_at_ms && !msg.deleted) {
      const editedBadge = makeEl("span", "msg-edited-badge", "(edited)");
      editedBadge.title = "Edited at " + formatTimestamp(msg.edited_at_ms);
      authorRow.appendChild(editedBadge);
    }

    if (msg.scope_kind === "dm" && !msg.deleted) {
      if (msg.localExpiry) {
        const date = new Date(msg.localExpiry.at);
        const deadline = makeEl("time", "msg-local-expiry",
          "Auto-delete in this vault only · " + dmExpiryTime.format(date));
        deadline.dateTime = date.toISOString();
        deadline.title = "Local time. If the vault is locked, deletion waits until the next unlock.";
        authorRow.appendChild(deadline);
      }
      const badge = makeEl("span");
      const unconfirmed = setDmReceiptBadge(badge, msg);
      authorRow.appendChild(badge);
      if (unconfirmed && msg.retry_pending === true && !msg.retry_held) {
        const retry = makeEl("button", "btn btn-xs btn-secondary", "Retry delivery");
        retry.type = "button";
        retry.dataset.dmRetry = "";
        labelDmRetry(retry, msg.scope_id);
        retry.classList.toggle("hidden", dmBlocked(msg.scope_id));
        retry.addEventListener("click", () => requestDmRetry(msg.message_id, msg.scope_id, retry, (scheduled) => {
          if (!scheduled) {
            return refreshDmHistory(msg.scope_id);
          }
        }));
        authorRow.appendChild(retry);
      }
    }
    header.appendChild(authorRow);

    if (!msg.deleted) {
      const actions = makeEl("div", "msg-actions");
      const replyBtn = makeEl("button", "msg-action-btn", "Reply");
      replyBtn.type = "button";
      replyBtn.addEventListener("click", () => {
        const scope = currentScope();
        const draft = activeComposeDraft();
        if (!draft || msg.scope_kind !== scope?.kind || msg.scope_id !== scope.id) {
          return;
        }
        const current = findMessageById(msg.message_id);
        if (!current || current.deleted || current.scope_id !== scope.id || current.scope_kind !== scope.kind) return;
        draft.reply = current;
        renderComposeStaging();
        el("compose-input").focus();
      });
      actions.appendChild(replyBtn);
      appendOfflineDmAction(actions, msg);

      if (isReceivedDm(msg)) {
        const report = makeEl("button", "msg-action-btn", "Report");
        report.type = "button";
        report.title = "Review a private report of this message";
        report.addEventListener("click", () => openDmReport(msg, report));
        actions.appendChild(report);
        const remove = makeEl("button", "msg-action-btn msg-action-danger", "Delete for me");
        remove.type = "button";
        remove.title = "Remove this message from this vault only";
        remove.addEventListener("click", () => openDmDeletion(msg, myId, remove));
        actions.appendChild(remove);
      }

      if (msg.scope_kind === "channel" && !inThreadDrawer) {
        const threadBtn = makeEl("button", "msg-action-btn", "Thread");
        threadBtn.type = "button";
        threadBtn.addEventListener("click", () => {
          openThread(msg.thread_root_id || msg.message_id, msg.scope_id);
        });
        actions.appendChild(threadBtn);
      }

      if (isMine) {
        const editBtn = makeEl("button", "msg-action-btn msg-edit-trigger", "Edit");
        editBtn.type = "button";
        editBtn.addEventListener("click", () => {
          if (!state.unlocked || msg.deleted || !editBtn.isConnected) return;
          const current = state.messageEdit;
          if (current?.messageId === msg.message_id) {
            current.listId = listId;
          } else {
            state.messageEdit = { messageId: msg.message_id, listId, text: msg.body || "", saving: false };
          }
          renderTimeline();
          renderThreadDrawer();
          el(listId).querySelector?.(".msg-edit-textarea")?.focus();
        });
        actions.appendChild(editBtn);
      }

      const isSpaceOwner = myId && msg.scope_kind === "channel" && state.spaces.some(space =>
        space.owner_id === myId && space.channels.some(channel => channel.channel_id === msg.scope_id));
      if (isMine || isSpaceOwner) {
        const delBtn = makeEl("button", "msg-action-btn msg-action-danger", "Delete");
        delBtn.type = "button";
        delBtn.title = "Delete this message. Others may have saved copies.";
        delBtn.addEventListener("click", () => {
          if (findMessageById(msg.message_id) === msg && !msg.deleted) return deleteMessage(msg.message_id);
        });
        actions.appendChild(delBtn);
      }

      header.appendChild(actions);
    }
    card.appendChild(header);

    if (msg.deleted) {
      card.appendChild(
        makeEl("div", "msg-tombstone-text", "Message deleted")
      );
      if (options.threadCount) card.appendChild(threadLink(msg.scope_id, msg.message_id, options.threadCount));
      return card;
    }

    if (editingHere) {
      const editBox = makeEl("div", "msg-edit-box");
      const editArea = makeEl("textarea", "field-textarea msg-edit-textarea");
      editArea.setAttribute("aria-label", "Edit message");
      editArea.rows = 2;
      editArea.value = edit.text;
      editArea.addEventListener("input", () => {
        edit.text = editArea.value;
      });
      const cancel = () => {
        if (state.messageEdit !== edit) return;
        state.messageEdit = null;
        renderTimeline();
        renderThreadDrawer();
        focusEditTrigger(edit);
      };
      editArea.addEventListener("keydown", (ev) => {
        if (ev.defaultPrevented || composingKey(ev)) return;
        if (ev.key === "Enter" && !ev.shiftKey) {
          ev.preventDefault();
          if (!ev.repeat) return submitMessageEdit(edit);
        } else if (ev.key === "Escape") {
          ev.stopPropagation();
          cancel();
        }
      });
      editBox.appendChild(editArea);

      const editActions = makeEl("div", "msg-edit-actions");
      const saveBtn = makeEl("button", "btn btn-xs btn-emerald", "Save");
      saveBtn.type = "button";
      saveBtn.addEventListener("click", () => submitMessageEdit(edit));
      const cancelBtn = makeEl("button", "btn btn-xs btn-secondary", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", cancel);
      editActions.appendChild(saveBtn);
      editActions.appendChild(cancelBtn);
      editBox.appendChild(editActions);
      card.appendChild(editBox);
    } else if (msg.body) {
      const bodyEl = makeEl("div", "msg-body");
      renderFormattedBody(bodyEl, msg.body, msg.message_id);
      card.appendChild(bodyEl);
    }

    const activeEmbed = msg.embed || state.consentedMessageEmbeds.get(msg.message_id);
    if (activeEmbed) {
      card.appendChild(renderEmbedElement(activeEmbed));
    } else {
      const raw = extractFirstUrl(msg.body);
      const detectedUrl = raw && withoutLinkTracking(raw);
      if (detectedUrl) {
        const consentBar = makeEl("div", "consent-unfurl-box");
        consentBar.appendChild(
          makeEl("span", "", "Link detected (" + detectedUrl.slice(0, 48) + ") — never auto-fetched.")
        );
        const unfurlBtn = makeEl("button", "btn btn-xs btn-primary");
        setLinkPreviewAction(unfurlBtn, detectedUrl, youtubeLink(detectedUrl));
        unfurlBtn.type = "button";
        unfurlBtn.addEventListener("click", () => {
          consentAndUnfurlUrl(raw, msg.message_id);
        });
        consentBar.appendChild(unfurlBtn);
        card.appendChild(consentBar);
      }
    }

    if (Array.isArray(msg.attachments) && msg.attachments.length > 0) {
      const attWrap = makeEl("div", "msg-attachments");
      for (const [index, att] of msg.attachments.entries()) {
        attWrap.appendChild(renderAttachmentElement(att, msg, index));
      }
      card.appendChild(attWrap);
    }

    const footer = makeEl("div", "msg-footer-bar");
    const pickerAnchor = makeEl("div", "emoji-picker-anchor");
    const pickerBtn = makeEl("button", "reaction-picker-btn", "+");
    pickerBtn.type = "button";
    pickerBtn.title = "Open 16-emoji reaction picker";
    pickerBtn.setAttribute("aria-label", "Choose a reaction");
    pickerBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (!pickerBtn.isConnected || !state.unlocked) return;
      const alreadyOpen = state.openEmojiPickerMsgId === msg.message_id;
      closeEmojiPicker();
      if (!alreadyOpen) {
        state.openEmojiPickerMsgId = msg.message_id;
        refreshReactionCards(msg);
      }
    });
    pickerAnchor.appendChild(pickerBtn);
    footer.appendChild(pickerAnchor);
    renderReactionControls(footer, msg);

    if (options.threadCount) {
      footer.appendChild(threadLink(msg.scope_id, msg.message_id, options.threadCount));
    }

    card.appendChild(footer);
    return card;
  }

  // Keep the media, editor, thread link and focused reaction button attached.
  // The same root can be visible in both the channel and the thread drawer.
  function refreshReactionCards(msg = null) {
    const scope = currentScope();
    const pending = state.deferredReactions;
    if (!state.unlocked || !scope) return pending.clear();
    if (msg) {
      if (msg.deleted || msg.scope_kind !== scope.kind || msg.scope_id !== scope.id) return;
      pending.add(msg.message_id);
    }
    if (document.hidden || !pending.size) return;
    const updates = new Map();
    if (msg && pending.size === 1) {
      updates.set(msg.message_id, msg);
    } else {
      for (const item of state.messagesByScope.get(scopeKey(scope.kind, scope.id)) || []) {
        if (!item.deleted && pending.has(item.message_id)) updates.set(item.message_id, item);
      }
    }
    pending.clear();
    const lists = ["message-timeline"];
    if (scope.kind === "channel" && state.activeThreadRootId) lists.push("thread-root-container", "thread-replies-list");
    for (const id of lists) {
      for (const card of el(id).children) {
        const item = updates.get(card.dataset.messageId);
        if (!item) continue;
        const footer = card.querySelector(".msg-footer-bar");
        if (footer) renderReactionControls(footer, item);
      }
    }
  }

  function renderReactionControls(footer, msg) {
    const children = Array.from(footer.children);
    const anchor = children.find(node => node.classList.contains("emoji-picker-anchor"));
    const [picker, popover] = anchor.children;
    const reactions = new Map(normalizeReactions(msg.reactions).map(r => [r.emoji, r]));
    const chips = new Map(children.filter(node => node.classList.contains("reaction-chip"))
      .map(node => [node.dataset.emoji, node]));
    const button = (emoji, option) => {
      const btn = makeEl("button", option ? "emoji-option-btn" : "reaction-chip", emoji);
      btn.type = "button";
      btn.dataset.emoji = emoji;
      btn.title = "Toggle " + emoji;
      btn.addEventListener("click", event => {
        if (!btn.isConnected) return;
        if (option) event.stopPropagation();
        const request = toggleReaction(msg, emoji, btn.getAttribute("aria-pressed") === "true");
        if (option) closeEmojiPicker();
        return request;
      });
      return btn;
    };
    for (const emoji of new Set([...reactions.keys(), ...QUICK_EMOJIS])) {
      const r = reactions.get(emoji);
      const chip = chips.get(emoji) || footer.insertBefore(button(emoji, false), anchor);
      chips.delete(emoji);
      const text = r ? emoji + " " + r.count : "+ " + emoji;
      if (chip.textContent !== text) chip.textContent = text;
      chip.classList.toggle("active", Boolean(r?.reactedByMe));
      chip.setAttribute("aria-pressed", String(Boolean(r?.reactedByMe)));
    }
    for (const chip of chips.values()) {
      if (chip === document.activeElement) picker.focus({ preventScroll: true });
      chip.remove();
    }
    const open = state.openEmojiPickerMsgId === msg.message_id;
    picker.setAttribute("aria-expanded", String(open));
    if (!open) {
      if (popover?.contains(document.activeElement)) picker.focus({ preventScroll: true });
      popover?.remove();
      return;
    }
    const options = popover || anchor.appendChild(makeEl("div", "emoji-picker-popover"));
    if (!popover) {
      for (const emoji of ALL_REACTION_EMOJIS) options.appendChild(button(emoji, true));
    }
    for (const option of options.children) {
      option.setAttribute("aria-pressed", String(Boolean(reactions.get(option.dataset.emoji)?.reactedByMe)));
    }
  }

  function renderDmHistoryControls(history) {
    const older = el("btn-dm-history-older");
    const latest = el("btn-dm-history-latest");
    const unread = el("btn-dm-history-unread");
    const canLoadOlder = Boolean(history?.next);
    const canLoadLatest = Boolean(history?.anchor || history?.failed);
    const canOpenUnread = Boolean(history && state.dmUnreadCounts.get(history.contactId));
    el("dm-history-controls").classList.toggle("hidden", !canLoadOlder && !canLoadLatest && !canOpenUnread);
    older.classList.toggle("hidden", !canLoadOlder);
    latest.classList.toggle("hidden", !canLoadLatest);
    unread.classList.toggle("hidden", !canOpenUnread);
    unread.disabled = Boolean(history?.loading || history?.firstUnreadLoading);
    latest.textContent = history?.failed && !history.anchor ? "Reload history" : "Go to latest";
    older.disabled = latest.disabled = Boolean(history?.loading);
  }

  function focusEditTrigger({ listId, messageId }) {
    const card = Array.from(el(listId).children).find(node => node.dataset.messageId === messageId);
    card?.querySelector?.(".msg-edit-trigger")?.focus();
  }

  function replaceMessageCards(list, cards) {
    // Keep the editor attached during incoming messages and receipt updates.
    // Refocusing a new textarea would interrupt the user's input method.
    const edit = state.messageEdit;
    const box = edit?.listId === list.id && list.querySelector?.(".msg-edit-box");
    const replacement = box && cards.find(card => card.dataset.messageId === edit.messageId);
    const nextBox = replacement && replacement.querySelector(".msg-edit-box");
    if (!nextBox || box.parentNode.dataset.messageId !== edit.messageId) {
      list.replaceChildren(...cards);
      return;
    }
    // Rebuild all other content, including changed references and permissions.
    function replaceAround(kept, placeholder, siblings) {
      const parent = kept.parentNode;
      for (const old of Array.from(parent.children)) {
        if (old !== kept) old.remove();
      }
      let before = kept;
      for (const child of siblings) {
        if (child === placeholder) before = null;
        else parent.insertBefore(child, before);
      }
    }
    const card = box.parentNode;
    card.className = replacement.className;
    replaceAround(box, nextBox, Array.from(replacement.children));
    replaceAround(card, replacement, cards);
  }

  function renderTimeline(prepending = false) {
    if (state.videoExport && !state.videoExport.current()) cancelVideoExport();
    if (dmReport && !currentReportMessage(dmReport)) closeModals();
    if (dmDeletion && !currentDmDeletion(dmDeletion)) closeModals();
    if (offlineDm && !currentOfflineDm(offlineDm)) closeModals();
    const timeline = el("message-timeline");
    const height = timeline.scrollHeight;
    const top = timeline.scrollTop;
    const nearBottom = height - top - (timeline.clientHeight || 0) < 32;
    const scope = currentScope();
    const history = scope?.kind === "dm" ? state.dmHistory : null;
    if (history) {
      history.deferredMessages = false;
      history.deferredReceipts = null;
    }
    const view = scope ? JSON.stringify([scope.kind, scope.id, history?.anchor ?? null]) : "";
    const sameView = scope?.kind === "dm" && timeline.dataset.view === view;
    if (!sameView) clearDmSeedHints();
    dmSeedNotes.clear();
    if (timeline.dataset.view !== view) {
      cancelVideoExport();
      // Invalidate pending results too, even if the user later returns to this chat.
      state.relayRecoveryNotes = new Map();
    }
    timeline.dataset.view = view;
    renderDmHistoryControls(history);

    if (!scope) {
      timeline.replaceChildren(
        makeEl(
          "div",
          "empty-timeline-card",
          "Choose a contact or channel to start a conversation."
        )
      );
      return;
    }

    const allMsgs = state.messagesByScope.get(scopeKey(scope.kind, scope.id)) || [];
    const threadCounts = new Map();
    const roots = new Set();
    if (scope.kind === "channel") {
      for (const msg of allMsgs) {
        const root = msg.thread_root_id;
        if (root) threadCounts.set(root, (threadCounts.get(root) || 0) + 1);
        else roots.add(msg.message_id);
      }
    }
    const visibleMsgs = allMsgs.filter(msg => {
      if (scope.kind === "dm") return !msg.thread_root_id && history?.messageIds.has(msg.message_id);
      if (!msg.thread_root_id) return true;
      // The first surviving reply anchors a single placeholder for a missing
      // root. Never treat a gap in the loaded history as proof of deletion.
      if (roots.has(msg.thread_root_id)) return false;
      roots.add(msg.thread_root_id);
      return true;
    });

    if (visibleMsgs.length === 0) {
      const empty = history?.loading ? "Loading saved messages…" :
        history?.failed ? "Could not open saved messages." : "No messages yet.";
      timeline.replaceChildren(makeEl("div", "empty-timeline-card", empty));
      return;
    }

    const cards = visibleMsgs.map(msg => {
      if (msg.thread_root_id) {
        const missing = makeEl("article", "msg-card");
        missing.appendChild(makeEl("p", "muted-note", "Original message unavailable"));
        missing.appendChild(threadLink(scope.id, msg.thread_root_id, threadCounts.get(msg.thread_root_id)));
        return missing;
      }
      return buildMessageCard(msg, allMsgs, { threadCount: threadCounts.get(msg.message_id) });
    });
    const editingHere = state.messageEdit?.listId === timeline.id && timeline.contains(document.activeElement);
    replaceMessageCards(timeline, cards);
    if (prepending && sameView) {
      timeline.scrollTop = top + timeline.scrollHeight - height;
    } else {
      timeline.scrollTop = editingHere || (sameView && !nearBottom) ? top : timeline.scrollHeight;
    }
  }

  function renderComposeConnection() {
    const direct = state.unlocked && currentScope()?.kind === "dm";
    const noPeers = direct && state.streamConnected && state.peerCount === 0;
    const reconnecting = direct && !state.streamConnected;
    // A single local connection can carry an approved two-router route.
    // A network-wide failure is not proof of a problem with this contact.
    const issue = direct && state.relayAddr && currentRoutingIssue(state.network?.diagnostics);
    const message = noPeers && phoneOnlyNetwork() ? "Messages stay on this phone. Open Chats to set up a router."
      : noPeers && state.network?.active_mode === "offline" ? "Mesh connections are off. Messages queue here while offline."
      : noPeers && state.network?.active_mode === "relay_only" ? "Router only is active. Connect to a trusted router in Mesh. Queued messages will retry when a route is available."
      : noPeers ? "No peers connected. Encrypted DMs queue here and retry when a route is available."
      : reconnecting ? "Live updates are reconnecting. Delivery status may be delayed."
      : issue ? "Pending DMs · " + issue : "";
    el("compose-connection").classList.toggle("hidden", !message);
    el("btn-compose-pending-dms").classList.toggle("hidden", !noPeers && (!issue || reconnecting));
    const status = el("compose-connection-status");
    if (status.textContent !== message) {
      status.textContent = message;
    }
  }

  function draftVideoChoices(staged) {
    const uploads = staged.filter(entry => entry.draftScope?.kind === "dm" &&
      !entry.source && !entry.reusedAttachment && supportsVideoRanges(entry.attachment) && !entry.attachment.commons_source);
    // Store the exact choice on the smaller draft only. Removing either
    // file retires the association, including after another picker opens.
    const taken = new Set();
    for (const entry of uploads) {
      if (!entry.smallerVideoFor) continue;
      const original = uploads.find(file => file.attachment.blob_cid === entry.smallerVideoFor);
      if (!original || taken.has(entry) || taken.has(original) || !canPairVideos(entry.attachment, original.attachment)) {
        delete entry.smallerVideoFor;
      } else {
        taken.add(entry);
        taken.add(original);
      }
    }
    return uploads.flatMap(entry => {
      if (taken.has(entry) && !entry.smallerVideoFor) return [];
      const originals = uploads.filter(file => (!taken.has(file) || file.attachment.blob_cid === entry.smallerVideoFor) &&
        canPairVideos(entry.attachment, file.attachment));
      return originals.length ? [{ entry, originals }] : [];
    });
  }

  function renderDraftVideoChoices(container, staged) {
    for (const { entry, originals } of draftVideoChoices(staged)) {
      const file = entry.attachment;
      const label = makeEl("label", "video-choice");
      label.appendChild(makeEl("span", "", "Offer “" + file.filename + "”" + videoSizeLabel(file) + " as a smaller version"));
      const select = makeEl("select", "field-input");
      const empty = makeEl("option", "", "Keep as a separate video");
      empty.value = "";
      select.appendChild(empty);
      for (const { attachment } of originals) {
        const option = makeEl("option", "", "Pair with " + attachment.filename + videoSizeLabel(attachment));
        option.value = attachment.blob_cid;
        select.appendChild(option);
      }
      select.value = entry.smallerVideoFor || "";
      select.disabled = Boolean(entry.sending);
      select.addEventListener("change", () => {
        if (!state.unlocked || entry.sending || !container.contains(select) ||
            !stagedAttachmentsForScope(currentScope()).includes(entry)) return;
        entry.smallerVideoFor = select.value;
        renderComposeStaging();
      });
      label.appendChild(select);
      label.appendChild(makeEl("span", "muted-note", "Both files use storage and upload quota. Pair only versions of the same video."));
      container.appendChild(label);
    }
  }

  function renderComposeStaging() {
    renderComposeConnection();
    const draft = activeComposeDraft();
    const scope = currentScope();
    el("btn-send-message").disabled = Boolean(draft?.sending) ||
      (scope?.kind === "dm" && dmSendRestricted(scope.id));
    const replyBanner = el("compose-reply-banner");
    if (draft?.reply) {
      replyBanner.classList.remove("hidden");
      el("compose-reply-text").textContent =
        "Replying to " +
        resolveAuthorLabel(draft.reply.sender_id) +
        ": " +
        (draft.reply.body || "[encrypted media]").slice(0, 64);
    } else {
      replyBanner.classList.add("hidden");
      el("compose-reply-text").textContent = "";
    }

    const attWrap = el("compose-attachments-list");
    attWrap.replaceChildren();
    const staged = stagedAttachmentsForScope(currentScope());
    if (staged.length === 0) {
      attWrap.classList.add("hidden");
    } else {
      attWrap.classList.remove("hidden");
      staged.forEach((entry) => {
        const att = entry.attachment;
        const pill = makeEl("span", "staged-attachment-pill");
        pill.appendChild(
          document.createTextNode(
            "🔒 " + (att.filename || "media") + " (" + formatByteSize(att.total_bytes) + ")"
          )
        );
        if (entry.relayNotice) {
          const availability = makeEl("span", "muted-note", " · " + entry.relayNotice);
          pill.appendChild(availability);
        }
        const rmBtn = makeEl("button", "banner-close", "×");
        rmBtn.type = "button";
        rmBtn.disabled = Boolean(entry.sending);
        rmBtn.setAttribute("aria-label", "Remove " + (att.filename || "attachment") + " from draft");
        rmBtn.addEventListener("click", () => removeDraftAttachment(entry));
        pill.appendChild(rmBtn);
        if (att.mime?.startsWith("image/")) {
          const item = makeEl("div", "staged-image");
          const label = makeEl("label", "staged-image-alt");
          const alt = makeEl("input", "field-input");
          alt.type = "text";
          alt.maxLength = 256;
          alt.value = entry.altText ?? att.alt_text ?? "";
          alt.disabled = Boolean(entry.sending);
          alt.setAttribute("aria-label", "Alt text for " + (att.filename || "image"));
          alt.addEventListener("input", () => {
            entry.altText = alt.value;
          });
          label.appendChild(makeEl("span", "", "Alt text (optional)"));
          label.appendChild(alt);
          item.appendChild(pill);
          item.appendChild(label);
          attWrap.appendChild(item);
        } else {
          attWrap.appendChild(pill);
        }
      });
    }

    if (scope?.kind === "dm" && staged.length) renderDraftVideoChoices(attWrap, staged);
    const embedWrap = el("compose-embed-preview");
    embedWrap.replaceChildren();
    if (draft?.embed) {
      embedWrap.classList.remove("hidden");
      const card = renderEmbedElement(draft.embed);
      const rmEmbed = makeEl("button", "btn btn-xs btn-secondary", "Remove Preview");
      rmEmbed.type = "button";
      rmEmbed.style.marginTop = "6px";
      rmEmbed.addEventListener("click", () => {
        draft.embed = null;
        renderComposeStaging();
      });
      card.appendChild(rmEmbed);
      embedWrap.appendChild(card);
    } else {
      embedWrap.classList.add("hidden");
    }

    updateComposeUrlDetection();
  }

  function updateComposeUrlDetection() {
    const draft = activeComposeDraft();
    const bar = el("compose-unfurl-bar");
    const text = el("compose-input").value;
    const foundUrl = extractFirstUrl(text);
    if (draft && foundUrl && !draft.embed && draft.dismissedUrl !== foundUrl) {
      bar.classList.remove("hidden");
      const clean = withoutLinkTracking(foundUrl);
      el("compose-detected-url").textContent = clean;
      el("btn-clean-compose-url").classList.toggle("hidden", clean === foundUrl);
      el("btn-copy-original-url").classList.toggle("hidden", clean === foundUrl);
      const youtube = youtubeLink(clean);
      const action = el("btn-consent-compose-unfurl");
      action.classList.toggle("hidden", Boolean(youtube && !youtube.videoId));
      setLinkPreviewAction(action, clean, youtube);
    } else {
      bar.classList.add("hidden");
      el("compose-detected-url").textContent = "";
    }
    renderCommonsLinkPreview();
  }

  function commonsFileTitle(url) {
    try {
      const title = decodeURIComponent(url.pathname.slice("/wiki/File:".length));
      return /[/\\|?#\p{Cc}]/u.test(title) ? "" : title.replace(/_/g, " ").normalize("NFC");
    } catch (_err) {
      return "";
    }
  }

  function commonsFileFormat(title) {
    const extension = /\.(gif|webm|png|jpe?g)$/i.exec(title)?.[1].toLowerCase();
    const type = {
      gif: ["image/gif", "", "GIF"], webm: ["video/webm", "/video", "video"],
      png: ["image/png", "/png", "image"], jpg: ["image/jpeg", "/jpeg", "image"],
      jpeg: ["image/jpeg", "/jpeg", "image"],
    }[extension];
    if (!type) {
      return null;
    }
    const [mime, path, label] = type;
    return { mime, label, endpoint: "/api/v1/media/commons" + path };
  }

  function commonsComposerLink() {
    const scope = currentScope();
    const draft = activeComposeDraft();
    const raw = extractFirstUrl(el("compose-input").value);
    if (scope?.kind !== "dm" || !draft || !raw || raw === draft.dismissedUrl) {
      return null;
    }
    const url = commonsFileUrl(withoutLinkTracking(raw));
    const title = url ? commonsFileTitle(url) : "";
    const format = commonsFileFormat(title);
    if (!format) {
      return null;
    }
    return { url: url.href, title, ...format,
      contactId: scope.id, session: state.mediaSession };
  }

  function commonsLinkIsCurrent(preview, link = commonsComposerLink()) {
    return commonsLinkPreview === preview && sameCommonsLink(preview, link);
  }

  function sameCommonsLink(left, right) {
    return Boolean(left && right && left.url === right.url &&
      left.contactId === right.contactId && left.session === right.session);
  }

  function savedCommonsLinkIsCurrent(lookup) {
    return savedCommonsLink === lookup && sameCommonsLink(lookup, commonsComposerLink());
  }

  function sameCommonsRevision(left, right) {
    return Boolean(left && right && left.page_id === right.page_id && left.revision === right.revision);
  }

  function savedCommonsCopyKey(entry) {
    return entry.message_id + ":" + entry.attachment_index;
  }

  async function findSavedCommonsCopy(link, currentDm, isCurrent, {
    source = null, includeRelayCandidates = true, skipped = null,
  } = {}) {
    const filter = currentDm ? { current_contact_id: link.contactId } : {
      exclude_contact_id: link.contactId, include_relay_candidates: includeRelayCandidates,
    };
    let after = null;
    let relayCandidate = null;
    const seen = new Set();
    while (isCurrent()) {
      const page = await apiRequest("POST", "/api/v1/media/list-local", {
        after, commons_filter: { url: link.url, ...filter },
      });
      if (!isCurrent()) {
        return null;
      }
      const entries = (page.entries || []).filter((entry) =>
        (!source || sameCommonsRevision(entry.commons_source, source)) &&
        !skipped?.has(savedCommonsCopyKey(entry)));
      const match = currentDm ? entries.find((entry) => entry.from_current_dm === true) :
        entries.find((entry) => entry.stored_bytes > 0);
      if (match) {
        return match;
      }
      if (!currentDm && includeRelayCandidates) {
        relayCandidate ||= entries[0] || null;
      }
      if (!page.next) {
        return relayCandidate;
      }
      const cursor = JSON.stringify([page.next.row_id, page.next.index]);
      if (seen.has(cursor)) throw new Error("Repeated saved media page");
      seen.add(cursor);
      after = page.next;
    }
    return null;
  }

  // A reference can outlive its bytes. Search only the unlocked vault here,
  // then require a second action before staging a fresh, separately keyed copy.
  function offerAlternateCommonsCopy(container, source, contactId, focusKey = "", unavailable = null) {
    if (!commonsAttribution(source) || !Number.isSafeInteger(source.page_id) || source.page_id <= 0 ||
        !/^[a-f0-9]{40}$/i.test(source.revision)) return;
    const picker = Boolean(focusKey);
    const root = el(picker ? "gif-results" : "commons-file-alternate");
    const session = state.mediaSession;
    const link = { url: source.page_url, contactId };
    const panel = makeEl("div", "commons-alternate");
    const note = makeEl("small", "muted-note");
    note.setAttribute("role", "status");
    const button = makeEl("button", "btn btn-xs btn-secondary", "Find another copy");
    button.type = "button";
    if (picker) button.dataset.gifFocus = focusKey + ":alternate";
    const title = commonsFileTitle(commonsFileUrl(source.page_url));
    const findLabel = "Find another copy of " + title + " in your other DMs";
    button.setAttribute("aria-label", findLabel);
    panel.appendChild(note);
    panel.appendChild(button);
    container.appendChild(panel);
    // Keep failed references only for this search, never across DMs or locks.
    const skipped = new Set();
    if (unavailable) skipped.add(savedCommonsCopyKey(unavailable));
    let copy = null;
    let busy = false;
    const current = () => {
      const scope = currentScope();
      return state.unlocked && state.mediaSession === session && scope?.kind === "dm" &&
        scope.id === contactId && root.contains(button);
    };
    // A double-click or held Enter on Find must not also grant permission.
    button.addEventListener("keydown", event => {
      if (event.key === "Enter" && event.repeat) event.preventDefault();
    });
    button.addEventListener("click", async event => {
      if (event.detail > 1 || busy || !current()) return;
      busy = true;
      button.setAttribute("aria-disabled", "true");
      try {
        if (!copy) {
          note.textContent = "Checking your other DMs for this version…";
          const includeRelayCandidates = !picker ||
            (!el("gif-offline-only").checked && el("gif-include-relays").checked);
          const match = await findSavedCommonsCopy(link, false, current, { source, includeRelayCandidates, skipped });
          if (!current()) return;
          if (!match) {
            note.textContent = skipped.size && includeRelayCandidates ?
              "No other copy found. Search again to retry the unavailable copies." : includeRelayCandidates ?
              "No matching copy found. If the last copy is gone, ask the sender to share it again." :
              "No matching local copy. Enable relay copies in the picker to look for other sources.";
            skipped.clear();
            return;
          }
          copy = match;
          const relay = copy.stored_bytes === 0;
          note.textContent = (relay ? "Try a relay copy from " : "Use the saved copy from ") +
            copy.conversation + ". Wobbegong will encrypt it with a new key for this DM’s draft.";
          button.textContent = relay ? "I have permission. Try relay" : "I have permission. Add copy";
          button.setAttribute("aria-label", button.textContent + " for " + title + " from " + copy.conversation);
          return;
        }
        note.textContent = "Verifying and encrypting a separate copy…";
        const res = await requestSavedCommonsCopy(link, copy);
        await finishComposerMediaPick(res, current, session, picker);
      } catch (err) {
        if (!current()) return;
        if (copy && err.status === 404) {
          skipped.add(savedCommonsCopyKey(copy));
          copy = null;
          button.textContent = "Find another copy";
          button.setAttribute("aria-label", findLabel);
          note.textContent = "That copy is unavailable. Check your other DMs for the same version.";
          return;
        }
        note.textContent = mediaReadBusy(err) ? err.message :
          err.status === 507 ? showMediaQuotaNotice(err.code) :
          copy ? "Could not add this copy. Try again." :
            "Could not check your saved copies. Try again.";
      } finally {
        busy = false;
        button.removeAttribute("aria-disabled");
      }
    });
  }

  async function lookupSavedCommonsLink(lookup) {
    const isCurrent = () => savedCommonsLinkIsCurrent(lookup);
    try {
      lookup.entry = await findSavedCommonsCopy(lookup, true, isCurrent) ||
        await findSavedCommonsCopy(lookup, false, isCurrent);
    } catch (_err) {
      lookup.entry = null;
      lookup.failed = true;
      lookup.note = "Could not check saved copies. Retry or choose to contact Wikimedia.";
    } finally {
      if (isCurrent()) {
        renderCommonsLinkPreview();
      }
    }
  }

  function startSavedCommonsLookup(lookup) {
    window.clearTimeout(lookup.timer);
    lookup.request ??= lookupSavedCommonsLink(lookup);
    return lookup.request;
  }

  async function savedCommonsReady(link, allowFailed = false) {
    if (findCommonsLinkInDm(link)) return true;
    const lookup = updateSavedCommonsLookup(link, null);
    const override = allowFailed && lookup.failed;
    await startSavedCommonsLookup(lookup);
    return savedCommonsLinkIsCurrent(lookup) && (!lookup.failed || override);
  }

  function updateSavedCommonsLookup(link, existing) {
    if (sameCommonsLink(savedCommonsLink, link)) {
      return savedCommonsLink;
    }
    if (savedCommonsLink) window.clearTimeout(savedCommonsLink.timer);
    savedCommonsLink = null;
    if (!link || existing) {
      return null;
    }
    const lookup = { ...link, entry: null, review: false, busy: false, note: "" };
    savedCommonsLink = lookup;
    lookup.timer = window.setTimeout(() => startSavedCommonsLookup(lookup), 250);
    return lookup;
  }

  function usableSavedCommonsLink(lookup, choice) {
    const source = lookup?.entry?.commons_source;
    return source && (!choice || sameCommonsRevision(source, choice.source)) ? lookup : null;
  }

  function findCommonsLinkInDm(link, choice) {
    if (choice) {
      return findCommonsInDm(link.contactId, choice.source, link.mime);
    }
    const messages = state.messagesByScope.get(scopeKey("dm", link.contactId)) || [];
    for (let index = messages.length - 1; index >= 0; index -= 1) {
      const message = messages[index];
      if (message.deleted) {
        continue;
      }
      const attachment = message.attachments.find((item) => {
        if (item.mime !== link.mime || !item.commons_source) {
          return false;
        }
        const url = commonsFileUrl(item.commons_source.page_url);
        return url && commonsFileTitle(url) === link.title;
      });
      if (attachment) {
        return { attachment, messageId: message.message_id };
      }
    }
    return null;
  }

  function renderCommonsLinkPreview() {
    const link = commonsComposerLink();
    if (commonsLinkPreview && !commonsLinkIsCurrent(commonsLinkPreview, link)) {
      commonsLinkPreview = null;
    }
    const active = commonsLinkPreview;
    const choice = active?.choice;
    const existing = link && findCommonsLinkInDm(link, choice);
    const saved = usableSavedCommonsLink(updateSavedCommonsLookup(link, existing), choice);
    const sameDm = existing || saved?.entry.from_current_dm;
    const relayCopy = saved?.entry.stored_bytes === 0;
    const source = choice?.source || existing?.attachment.commons_source || saved?.entry.commons_source;
    const staged = source && stagedAttachmentsForScope(currentScope()).some(({ attachment }) =>
      matchesCommonsSource(attachment, source, link.mime));
    const details = el("commons-file-details");
    const sourceRow = el("commons-file-source");
    const alternate = el("commons-file-alternate");
    const unavailable = !sameDm && saved?.unavailable ? saved.entry : null;
    if ((!sameDm && !unavailable) || staged) {
      alternateCommonsLink = null;
      alternate.replaceChildren();
    } else if (!sameCommonsLink(alternateCommonsLink, link) ||
               alternateCommonsLink.unavailable !== unavailable ||
               !sameCommonsRevision(alternateCommonsLink.source, source)) {
      alternateCommonsLink = { ...link, source, unavailable };
      alternate.replaceChildren();
      offerAlternateCommonsCopy(alternate, source, link.contactId, "", unavailable);
    }
    sourceRow.replaceChildren();
    el("compose-commons-file").classList.toggle("hidden", !link || Boolean(staged));
    if (!link || staged) {
      details.textContent = "";
      return;
    }
    const duration = Number.isFinite(choice?.duration) ? " · " + Math.ceil(choice.duration) + " sec" : "";
    details.textContent = active?.note || savedCommonsLink?.note || (sameDm ?
      "Reuse the original attachment. If the last encrypted copy is gone, this reference can’t open the file." :
      saved ? (saved.review ?
        (relayCopy ? "Try connected relays for the saved file and add a new encrypted copy to this draft." :
          "Add a new encrypted copy to this DM's draft.") :
        (relayCopy ? "A file shared in " + saved.entry.conversation + " may still be on a relay." :
          "Saved copy from " + saved.entry.conversation + ".")) :
      choice ? `${choice.title} · ${formatByteSize(choice.size)}${duration}` :
        "Checking the file size and reuse label sends the file page and your IP address to Wikimedia Commons.");
    const attribution = source && commonsAttribution(source);
    if (attribution) {
      sourceRow.appendChild(attribution);
    }
    const check = el("btn-check-commons-file");
    check.classList.toggle("hidden", Boolean(choice));
    check.disabled = Boolean(active?.busy || saved?.busy);
    el("btn-retry-commons-local").classList.toggle("hidden", !savedCommonsLink?.failed || Boolean(choice));
    check.textContent = savedCommonsLink?.failed ? "Check Wikimedia anyway" :
      sameDm || saved ? "Check current Commons revision" :
      "Check Commons " + link.label;
    const attach = el("btn-attach-commons-file");
    attach.classList.toggle("hidden", !choice && !existing && !saved);
    attach.disabled = Boolean(active?.busy || saved?.busy);
    attach.textContent = sameDm ? "Reuse from this DM" :
      saved ? (relayCopy ? (saved.review ? "I have permission. Try relay" : "Try relay copy") :
        (saved.review ? "I have permission. Add copy" : "Add saved copy")) : "Attach selected version";
  }

  async function checkCommonsLink() {
    const link = commonsComposerLink();
    if (!link || commonsLinkPreview?.busy || !(await savedCommonsReady(link, true)) ||
        !sameCommonsLink(link, commonsComposerLink()) || commonsLinkPreview?.busy) {
      return;
    }
    const preview = { ...link, busy: true, note: "Checking the Commons file…" };
    commonsLinkPreview = preview;
    renderCommonsLinkPreview();
    try {
      const { choice } = await apiRequest("POST", preview.endpoint + "/preview", {
        contact_id: preview.contactId, url: preview.url, user_consented: true,
      });
      preview.choice = choice;
      preview.note = "";
    } catch (err) {
      preview.note = err.status === 403 ? "This file is outside the import limits or has no supported reuse label." :
        "Could not check this Commons file.";
    } finally {
      preview.busy = false;
      if (commonsLinkIsCurrent(preview)) {
        renderCommonsLinkPreview();
      }
    }
  }

  async function attachCommonsLink() {
    const link = commonsComposerLink();
    const preview = commonsLinkPreview;
    if (!link || (preview && (preview.busy || !commonsLinkIsCurrent(preview, link)))) {
      return;
    }
    const existing = findCommonsLinkInDm(link, preview?.choice);
    if (existing) {
      stageDmAttachment(existing.attachment, { contactId: link.contactId, messageId: existing.messageId });
      el("compose-input").focus();
      return;
    }
    const saved = sameCommonsLink(savedCommonsLink, link) &&
      usableSavedCommonsLink(savedCommonsLink, preview?.choice);
    if (saved?.entry.from_current_dm) {
      stageSavedDmReference(saved.entry, currentScope(), link);
      renderComposeStaging();
      el("compose-input").focus();
      return;
    }
    if (saved) {
      await attachSavedCommonsLink(saved);
      return;
    }
    if (!preview?.choice) {
      return;
    }
    const source = preview.choice.source;
    preview.busy = true;
    preview.note = "Adding and encrypting the selected file…";
    renderCommonsLinkPreview();
    try {
      const res = await apiRequest("POST", preview.endpoint + "/acquire", {
        contact_id: preview.contactId, page_id: source.page_id, revision: source.revision, user_consented: true,
      });
      if (commonsLinkIsCurrent(preview)) {
        stageUploadedAttachment(res, currentScope());
        renderComposeStaging();
        el("compose-input").focus();
      } else if (state.mediaSession === preview.session) {
        await releaseDraftCopy(res.attachment.blob_cid, res.draft_release_token);
      }
      preview.note = "";
    } catch (err) {
      if (err.status === 409) {
        preview.choice = null;
        preview.note = "The Commons file changed. Check its current version.";
      } else {
        preview.note = err.status === 507 && commonsLinkIsCurrent(preview) ? showMediaQuotaNotice(err.code) :
          "Could not attach this Commons file.";
      }
    } finally {
      preview.busy = false;
      if (commonsLinkIsCurrent(preview)) {
        renderCommonsLinkPreview();
      }
    }
  }

  async function attachSavedCommonsLink(lookup) {
    if (lookup.busy || !savedCommonsLinkIsCurrent(lookup)) {
      return;
    }
    if (!lookup.review) {
      lookup.review = true;
      renderCommonsLinkPreview();
      el("btn-attach-commons-file").focus();
      return;
    }
    lookup.busy = true;
    const entry = lookup.entry;
    const allowRelay = entry.stored_bytes === 0;
    lookup.note = allowRelay ? "Looking for a verified copy on connected relays…" :
      "Encrypting a copy from this device…";
    renderCommonsLinkPreview();
    try {
      const res = await requestSavedCommonsCopy(lookup, entry);
      if (savedCommonsLinkIsCurrent(lookup)) {
        stageUploadedAttachment(res, currentScope());
        lookup.note = "";
        renderComposeStaging();
        el("compose-input").focus();
      } else if (state.mediaSession === lookup.session) {
        await releaseDraftCopy(res.attachment.blob_cid, res.draft_release_token);
      }
    } catch (err) {
      if (mediaReadBusy(err)) {
        lookup.note = err.message;
      } else if (err.status === 404) {
        lookup.unavailable = true;
        lookup.review = false;
        lookup.note = "This copy is unavailable. Retry it or find another copy in your DMs.";
      } else {
        lookup.note = err.status === 507 && savedCommonsLinkIsCurrent(lookup) ? showMediaQuotaNotice(err.code) :
          "Could not add the saved copy.";
      }
    } finally {
      lookup.busy = false;
      if (savedCommonsLinkIsCurrent(lookup)) {
        renderCommonsLinkPreview();
      }
    }
  }

  function requestSavedCommonsCopy(link, entry, allowRelay = entry.stored_bytes === 0) {
    const path = "/api/v1/messages/" + encodeURIComponent(entry.message_id) +
      "/attachments/" + entry.attachment_index + "/stage-saved-commons";
    const { page_id, revision } = entry.commons_source;
    return apiRequest("POST", path, {
      url: link.url, contact_id: link.contactId, user_consented: true,
      allow_relay: allowRelay, expected_revision: { page_id, revision },
    });
  }

  /* Composer media picker */
  function clearComposerMediaPicker() {
    commonsMediaSearch = null;
    composerMediaKind = "gif";
    resetSavedMediaSearch();
    el("gif-query").value = "";
    el("gif-offline-only").checked = false;
    el("gif-include-relays").checked = false;
    el("gif-results").replaceChildren();
    el("gif-status").textContent = "";
  }

  function openComposerMediaPicker(kind) {
    const scope = currentScope();
    if (!state.unlocked || !scope || (kind !== "gif" && scope.kind !== "dm")) {
      return;
    }
    clearComposerMediaPicker();
    composerMediaKind = kind;
    const name = COMMONS_PICKER_FORMATS[kind].name;
    el("gif-picker-title").textContent = "Find " + (kind === "image" ? "an " : "a ") + name;
    el("gif-query").setAttribute("aria-label", "Search " + name + "s");
    openModal("modal-gifs");
    updateComposerMediaQuery();
    el("gif-query").focus();
  }

  function resetSavedMediaSearch() {
    if (savedMediaSearchTimer !== null) {
      window.clearTimeout(savedMediaSearchTimer);
      savedMediaSearchTimer = null;
    }
    savedMediaSearch = null;
    clearSavedImagePreview();
    clearSavedVideoPreview();
  }

  function clearSavedVideoPreview(restoreFocus = false) {
    const preview = savedVideoPreview;
    if (!preview) {
      return;
    }
    playbackNotice(preview);
    savedVideoPreview = null;
    window.clearInterval(preview.storageTimer);
    preview.player.pause();
    preview.player.removeAttribute("src");
    preview.player.load();
    el("saved-video-player").replaceChildren();
    el("saved-video-title").textContent = "";
    el("saved-video-status").textContent = "";
    el("saved-video-storage-status").textContent = "";
    el("saved-video-preview").classList.add("hidden");
    if (restoreFocus) {
      const results = el("gif-results");
      const button = Array.from(results.querySelectorAll("[data-gif-focus]"))
        .find((control) => control.dataset.gifFocus === preview.buttonKey);
      (button || el("gif-query")).focus();
    }
  }

  async function playSavedVideo(entry, search, name, buttonKey, stored) {
    clearSavedVideoPreview();
    const player = makeEl("video", "attachment-media-video");
    player.controls = true;
    player.playsInline = true;
    player.preload = "metadata";
    player.tabIndex = 0;
    player.setAttribute("aria-label", name);
    const note = el("saved-video-status");
    const autoSave = !stored && autoSaveDmVideos();
    const preview = {
      player, search, entry, messageId: entry.message_id, buttonKey, offline: stored,
      localOnly: stored,
      rangeUrl: videoRangeUrl(entry.message_id, entry.attachment_index) + (stored ? "/local" : ""),
      storage: null, storagePending: autoSave, storageChecking: false, storageRevision: 0,
      storageTimer: null, storageNote: "",
    };
    savedVideoPreview = preview;
    bindPlaybackRecovery(player, () => savedVideoPreview === preview ? preview : null);
    player.addEventListener("loadedmetadata", () => {
      if (savedVideoPreview === preview) return restoreWatchPlayback(preview);
    });
    note.textContent = "";
    el("saved-video-title").textContent = name;
    el("saved-video-player").replaceChildren(player);
    el("saved-video-preview").classList.remove("hidden");
    renderSavedVideoStorage(preview);
    if (autoSave) {
      const isCurrent = () => savedVideoPreview === preview && state.unlocked;
      const storage = await startAutomaticVideoSave(entry.message_id, entry.attachment_index, isCurrent);
      if (!isCurrent()) {
        return;
      }
      preview.storagePending = false;
      if (storage) {
        applySavedVideoStorage(preview, storage);
      }
      renderSavedVideoStorage(preview);
    }
    player.src = preview.rangeUrl;
    player.focus();
    void player.play().catch((err) => {
      if (savedVideoPreview === preview && err.name === "NotAllowedError") {
        note.textContent = "Press Play on the video to start.";
      }
    });
    void refreshSavedVideoStorage(preview);
  }

  function renderSavedVideoStorage(preview) {
    const { storage, offline, storagePending, storageNote } = preview;
    const saving = storage?.saving_while_playing === true;
    const failed = storage?.save_failure;
    const progress = el("btn-saved-video-retain");
    const keep = el("btn-saved-video-keep");
    progress.classList.toggle("hidden", offline);
    progress.disabled = storagePending;
    progress.textContent = saving ? "Cancel save as you watch" : "Save as you watch";
    keep.classList.toggle("hidden", offline);
    keep.disabled = storagePending;
    keep.textContent = failed ? "Retry saving offline" : "Keep offline";
    const status = el("saved-video-storage-status");
    const message = offline ? "Available offline on this device." :
      storagePending ? "Updating the encrypted copy…" :
      storageNote || (failed === "disk_full" ? DISK_FULL :
        failed === "quota" ? "Free a local copy or raise the Wobbegong media limit, then retry saving offline." :
        failed ? "Could not verify or save the offline copy." :
        saving ? "Saving as you watch. " + storage.available_chunks + " of " + storage.total_chunks + " parts available." : "");
    if (status.textContent !== message) status.textContent = message;
    if (!document.hidden && saving && !offline && !failed) {
      preview.storageTimer ??= window.setInterval(() => refreshSavedVideoStorage(preview), 2000);
    } else if (preview.storageTimer !== null) {
      window.clearInterval(preview.storageTimer);
      preview.storageTimer = null;
    }
  }

  function markSavedVideoOffline(preview) {
    if (preview.offline) {
      return;
    }
    preview.offline = true;
    if (savedMediaSearchIsCurrent(preview.search)) {
      preview.search.offlineCids.add(preview.entry.blob_cid);
      renderMediaPickerResults();
    }
    if ([el("btn-saved-video-keep"), el("btn-saved-video-retain")].includes(document.activeElement)) {
      preview.player.focus();
    }
  }

  function applySavedVideoStorage(preview, storage) {
    preview.storage = storage;
    if (storage.total_chunks > 0 && storage.saved_chunks === storage.total_chunks) {
      markSavedVideoOffline(preview);
    }
  }

  async function refreshSavedVideoStorage(preview) {
    if (document.hidden || savedVideoPreview !== preview || preview.offline || preview.storagePending || preview.storageChecking) {
      return;
    }
    const revision = preview.storageRevision;
    preview.storageChecking = true;
    try {
      const path = "/api/v1/messages/" + encodeURIComponent(preview.messageId) +
        "/attachments/" + preview.entry.attachment_index + "/video-copy-status";
      const storage = await apiRequest("GET", path);
      if (savedVideoPreview === preview && revision === preview.storageRevision) {
        applySavedVideoStorage(preview, storage);
        renderSavedVideoStorage(preview);
      }
    } catch (_err) {
      // Playback can continue while the local save status is unavailable.
    } finally {
      preview.storageChecking = false;
    }
  }

  async function updateSavedVideoStorage(keepOffline) {
    const preview = savedVideoPreview;
    if (!preview || preview.offline || preview.storagePending) {
      return;
    }
    const action = !keepOffline ? "video-save-while-playing" :
      preview.storage?.save_failure ? "retry-video-save" : "keep-offline";
    const body = action === "keep-offline" ? { user_consented: true } :
      action === "video-save-while-playing" ? { enabled: preview.storage?.saving_while_playing !== true } : {};
    preview.storageRevision += 1;
    preview.storagePending = true;
    preview.storageNote = "";
    renderSavedVideoStorage(preview);
    try {
      const result = await postVideoCopyAction(preview.messageId, preview.entry.attachment_index, action, body);
      if (savedVideoPreview !== preview) {
        return;
      }
      if (action === "keep-offline") {
        if (result.available_offline !== true) {
          throw new Error("Could not confirm offline copy");
        }
        markSavedVideoOffline(preview);
      } else {
        applySavedVideoStorage(preview, result);
      }
    } catch (err) {
      if (savedVideoPreview === preview) {
        preview.storageNote = mediaReadBusy(err) ? err.message :
          err.status === 507 ? showMediaQuotaNotice(err.code) :
          "Could not update the offline copy. Try again.";
      }
    } finally {
      preview.storagePending = false;
      if (savedVideoPreview === preview) {
        renderSavedVideoStorage(preview);
      }
    }
  }

  function clearSavedImagePreview() {
    const preview = savedImagePreview;
    savedImagePreview = null;
    if (preview) {
      if (preview.url) {
        URL.revokeObjectURL(preview.url);
      }
      preview.hide();
    }
  }

  function savedImagePreviewIsCurrent(preview) {
    return savedImagePreview === preview && savedMediaSearchIsCurrent(preview.search) &&
      el("gif-results").contains(preview.card);
  }

  function savedMediaSearchIsCurrent(search) {
    const scope = currentScope();
    const offlineOnly = el("gif-offline-only").checked;
    return Boolean(search) && state.unlocked && savedMediaSearch === search &&
      search.session === state.mediaSession && composerMediaKind === search.kind &&
      scope?.kind === "dm" && scope.id === search.contactId &&
      el("gif-query").value.trim() === search.query &&
      offlineOnly === search.offlineOnly &&
      (!offlineOnly && el("gif-include-relays").checked) === search.includeRelayCandidates;
  }

  function updateComposerMediaQuery() {
    commonsMediaSearch = null;
    searchSavedMedia();
  }

  function searchSavedMedia() {
    resetSavedMediaSearch();
    const scope = currentScope();
    if (state.unlocked && scope?.kind === "dm") {
      const offlineOnly = el("gif-offline-only").checked;
      const search = {
        kind: composerMediaKind, contactId: scope.id, query: el("gif-query").value.trim(),
        offlineOnly, includeRelayCandidates: !offlineOnly && el("gif-include-relays").checked,
        entries: [], offlineCids: new Set(), next: null, busy: true, note: "",
        session: state.mediaSession, cursors: new Set(),
      };
      savedMediaSearch = search;
      savedMediaSearchTimer = window.setTimeout(() => {
        savedMediaSearchTimer = null;
        return loadSavedMediaPage(search);
      }, 250);
    }
    renderMediaPickerResults();
  }

  function loadSavedMediaPage(search) {
    if (!search.request) {
      search.request = readSavedMediaPage(search).finally(() => { search.request = null; });
    }
    return search.request;
  }

  async function readSavedMediaPage(search) {
    if (!savedMediaSearchIsCurrent(search)) {
      return;
    }
    search.busy = true;
    search.note = "";
    search.failed = false;
    renderMediaPickerResults();
    try {
      const page = await apiRequest("POST", "/api/v1/media/list-local", {
        after: search.next,
        [search.kind + "_filter"]: {
          query: search.query,
          current_contact_id: search.contactId,
          include_relay_candidates: search.includeRelayCandidates,
          offline_only: search.offlineOnly,
        },
      });
      if (savedMediaSearchIsCurrent(search)) {
        if (!Array.isArray(page.entries)) throw new Error("Invalid saved media page");
        if (page.next) {
          const cursor = JSON.stringify([page.next.row_id, page.next.index]);
          if (search.cursors.has(cursor)) throw new Error("Repeated saved media page");
          search.cursors.add(cursor);
        }
        const resultKey = (entry) => JSON.stringify([Boolean(entry.from_current_dm), entry.blob_cid]);
        const seen = new Set(search.entries.map(resultKey));
        for (const entry of page.entries || []) {
          const key = resultKey(entry);
          if (!seen.has(key)) {
            seen.add(key);
            search.entries.push(entry);
          }
        }
        search.next = page.next || null;
      }
    } catch (_err) {
      search.failed = true;
      search.note = "Could not search saved " + COMMONS_PICKER_FORMATS[search.kind].name + "s.";
    } finally {
      search.busy = false;
      if (savedMediaSearchIsCurrent(search)) {
        renderMediaPickerResults();
      }
    }
  }

  function keepImageOfflineButton(path, name, focusKey, status, isCurrent, onSaved, type = "GIF") {
    const keep = makeEl("button", "btn btn-xs btn-secondary", "Keep offline");
    keep.type = "button";
    keep.dataset.gifFocus = focusKey + ":keep";
    keep.setAttribute("aria-label", "Keep " + name + " offline");
    let saving = false;
    keep.addEventListener("click", async () => {
      if (saving || keep.disabled || !isCurrent()) {
        return;
      }
      saving = true;
      keep.setAttribute("aria-disabled", "true");
      status.textContent = "Saving an encrypted copy…";
      try {
        const result = await apiRequest("POST", path + "/keep-offline", { user_consented: true });
        if (result.available_offline !== true) {
          throw new Error("The daemon did not confirm the saved copy");
        }
        onSaved();
      } catch (err) {
        if (isCurrent()) {
          if (mediaReadBusy(err)) {
            status.textContent = err.message;
          } else if (err.status === 507) {
            status.textContent = showMediaQuotaNotice(err.code,
              "Wobbegong media limit reached. Open Vault → Manage local copies to free space.");
          } else if (err.status === 404) {
            status.textContent = "No verified " + type + " copy is available.";
          } else {
            status.textContent = "Could not keep this " + type + " offline. Try again.";
          }
        }
      } finally {
        saving = false;
        keep.removeAttribute("aria-disabled");
      }
    });
    return keep;
  }

  function savedImageControls(card, entry, search, { name, path, focusKey, status, hasLocalCopy }) {
    const gif = search.kind === "gif";
    const type = gif ? "GIF" : "image";
    const mime = gif ? "image/gif" : entry.mime;
    const relayPreview = !hasLocalCopy && search.includeRelayCandidates;
    const canPreview = hasLocalCopy || relayPreview || (gif && entry.from_current_dm === true);
    const active = () => savedMediaSearchIsCurrent(search) && el("gif-results").contains(card);
    const keep = keepImageOfflineButton(path, name, focusKey, status, () => active() && !search.offlineOnly, () => {
      if (savedMediaSearchIsCurrent(search)) {
        search.offlineCids.add(entry.blob_cid);
        renderMediaPickerResults(document.activeElement === keep ? focusKey + ":preview" : null);
      }
    }, type);
    keep.classList.toggle("hidden", hasLocalCopy || search.offlineOnly);
    keep.disabled = hasLocalCopy || search.offlineOnly;
    if (!canPreview) {
      return { keep };
    }
    const previewText = relayPreview ? "Preview from relay" : "Preview";
    const previewLabel = relayPreview ? "Preview " + name + " from relay" : "Preview saved " + name;
    const preview = makeEl("button", "btn btn-xs btn-secondary", previewText);
    preview.type = "button";
    preview.dataset.gifFocus = focusKey + ":preview";
    preview.setAttribute("aria-label", previewLabel);
    const imageArea = makeEl("div");
    const bindPreview = (opened) => {
      opened.card = card;
      opened.show = () => {
        preview.setAttribute("aria-disabled", String(!opened.image));
        if (!opened.image) {
          return;
        }
        imageArea.replaceChildren(opened.image);
        preview.textContent = "Hide preview";
        preview.setAttribute("aria-label", "Hide preview of " + name);
        if (!hasLocalCopy && opened.fromRelay) {
          status.textContent = opened.availableOffline ? "Available offline" : "Open for this session";
        }
      };
      opened.hide = () => {
        imageArea.replaceChildren();
        preview.setAttribute("aria-disabled", "false");
        preview.textContent = previewText;
        preview.setAttribute("aria-label", previewLabel);
      };
      opened.reportError = (err) => {
        if (mediaReadBusy(err)) {
          status.textContent = err.message;
        } else if (err.status === 404) {
          status.textContent = relayPreview ? "No verified " + type + " copy is available from connected relays." :
            "No offline copy on this device.";
          if (!search.offlineOnly) {
            keep.classList.remove("hidden");
            keep.disabled = false;
          }
        } else {
          status.textContent = "This " + type + " could not be opened. Try again.";
        }
      };
      opened.show();
    };
    if (savedImagePreview?.search === search && savedImagePreview.entry === entry) {
      bindPreview(savedImagePreview);
    }
    preview.addEventListener("click", async () => {
      if (!active() || preview.getAttribute("aria-disabled") === "true") {
        return;
      }
      const alreadyOpen = imageArea.children.length;
      clearSavedImagePreview();
      if (alreadyOpen) {
        return;
      }
      const opened = {
        search, entry, fromRelay: relayPreview, url: null, image: null, availableOffline: false,
      };
      savedImagePreview = opened;
      bindPreview(opened);
      const suffix = gif ? (relayPreview ? "/preview-relay-gif" : "/preview-saved-gif") : "/preview-image";
      const request = gif ? (relayPreview ? { user_consented: true } : undefined) : {
        blob_cid: entry.blob_cid, allow_relay: relayPreview, user_consented: relayPreview,
      };
      try {
        const res = await apiRequest("POST", path + suffix, request);
        if (savedImagePreviewIsCurrent(opened)) {
          if (res.mime !== mime) {
            throw new Error("The attachment type changed");
          }
          const blob = new Blob([base64ToBytes(res.data_b64)], { type: mime });
          opened.url = URL.createObjectURL(blob);
          const description = entry.alt_text?.trim();
          opened.image = gif ? gifPreview(opened.url, { blob, name, focusKey, description }) :
            previewImage(opened.url, description);
          opened.availableOffline = res.available_offline === true;
          opened.show();
        }
      } catch (err) {
        if (savedImagePreviewIsCurrent(opened)) {
          clearSavedImagePreview();
          opened.reportError(err);
        }
      }
    });
    return { preview, keep, imageArea };
  }

  function savedGifResult(entry, search, hasLocalCopy) {
    const card = makeEl("div", "gif-result");
    const name = entry.filename || "GIF";
    const sameDm = entry.from_current_dm === true;
    const relayCopy = !sameDm && !hasLocalCopy;
    const relayPreview = !hasLocalCopy && search.includeRelayCandidates;
    const focusKey = `saved:${entry.message_id}:${entry.attachment_index}`;
    const path = "/api/v1/messages/" + encodeURIComponent(entry.message_id) +
      "/attachments/" + entry.attachment_index;
    const add = makeEl("button", "btn btn-secondary", name);
    add.type = "button";
    add.dataset.gifFocus = focusKey + ":add";
    const action = relayCopy ? "Try relay copy of " : "Add saved ";
    add.setAttribute("aria-label", sameDm ? "Add " + name + " from this DM" :
      action + name + " from " + entry.conversation);
    const status = makeEl("small", "muted-note", sameDm ? "From this DM" : "From " + entry.conversation);
    if (hasLocalCopy) {
      status.textContent += " · Available offline";
    } else if (relayPreview) {
      status.textContent += " · May be on a relay";
    }
    status.setAttribute("role", "status");
    const review = makeEl("div", "stack-form hidden");
    const confirm = makeEl("button", "btn btn-xs btn-primary",
      relayCopy ? "I have permission. Try relay" : "I have permission. Add copy");
    confirm.type = "button";
    confirm.dataset.gifFocus = focusKey + ":confirm";
    confirm.disabled = true;
    review.appendChild(makeEl("p", "muted-note", relayCopy ?
      "Try connected relays and add a new encrypted copy to this DM's draft." :
      "Add a new encrypted copy to this DM's draft."));
    review.appendChild(confirm);
    const active = () => savedMediaSearchIsCurrent(search) && el("gif-results").contains(card);

    let offeredAlternate = false;
    add.addEventListener("click", () => {
      if (!active()) {
        return;
      }
      if (sameDm) {
        stageSavedDmReference(entry, currentScope());
        closeModals();
        renderComposeStaging();
        el("compose-input").focus();
      } else if (review.classList.contains("hidden")) {
        review.classList.remove("hidden");
        confirm.disabled = false;
        confirm.focus();
      }
    });
    confirm.addEventListener("click", async () => {
      if (!active() || confirm.disabled) {
        return;
      }
      confirm.disabled = true;
      const session = state.mediaSession;
      status.textContent = relayCopy ? "Looking for a verified relay copy…" : "Encrypting a new copy…";
      try {
        const res = await apiRequest("POST", path + "/stage-saved-gif", {
          contact_id: search.contactId, user_consented: true, allow_relay: relayCopy,
        });
        if (active()) {
          stageUploadedAttachment(res, currentScope());
          closeModals();
          renderComposeStaging();
          el("compose-input").focus();
        } else if (state.mediaSession === session) {
          await releaseDraftCopy(res.attachment.blob_cid, res.draft_release_token);
        }
      } catch (err) {
        if (active()) {
          if (mediaReadBusy(err)) {
            status.textContent = err.message;
          } else if (err.status === 507) {
            status.textContent = showMediaQuotaNotice(err.code);
          } else if (err.status === 404) {
            status.textContent = relayCopy ? "No verified copy was found on connected relays." :
              "This saved copy is no longer available.";
            if (!offeredAlternate) {
              offerAlternateCommonsCopy(card, entry.commons_source, search.contactId, focusKey, entry);
              offeredAlternate = true;
            }
          } else {
            status.textContent = "Could not add this saved GIF.";
          }
          confirm.disabled = false;
        }
      }
    });
    const { preview, keep, imageArea } = savedImageControls(card, entry, search, {
      name, path, focusKey, status, hasLocalCopy,
    });
    const children = !preview ? [add, status, keep, review]
      : [add, status, preview, keep, review, imageArea];
    for (const child of children) {
      card.appendChild(child);
    }
    if (sameDm && !hasLocalCopy) {
      offerAlternateCommonsCopy(card, entry.commons_source, search.contactId, focusKey);
    }
    return card;
  }

  function commonsFileUrl(raw) {
    let url;
    try {
      url = new URL(raw);
    } catch (_err) {
      return null;
    }
    if (url.origin !== "https://commons.wikimedia.org" || !url.pathname.startsWith("/wiki/File:") ||
        url.username || url.password || url.search || url.hash) {
      return null;
    }
    return url;
  }

  function commonsAttribution(source) {
    if (!["CC0", "Public domain"].includes(source?.license)) {
      return null;
    }
    const url = commonsFileUrl(source.page_url);
    if (!url) {
      return null;
    }
    const row = makeEl("div", "muted-note");
    const link = makeEl("a", "", "Wikimedia Commons");
    link.href = url.href;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    row.appendChild(link);
    row.appendChild(makeEl("span", "", " · " + source.license + (source.creator ? " · " + source.creator : "")));
    return row;
  }

  function commonsSearchIsCurrent(search) {
    return commonsMediaSearch === search && savedMediaSearchIsCurrent(search.saved) &&
      !search.saved.offlineOnly;
  }

  async function finishSavedLookup(saved) {
    // An explicit click can arrive before the typing delay expires. Run that
    // same local lookup now and share it with the pending picker render.
    if (savedMediaSearchTimer !== null) {
      window.clearTimeout(savedMediaSearchTimer);
      savedMediaSearchTimer = null;
      await loadSavedMediaPage(saved);
    } else if (saved.request) {
      await saved.request;
    }
    // A page scans a bounded set of messages, possibly with no matches.
    while (savedMediaSearchIsCurrent(saved) && !saved.failed &&
           !saved.entries.length && saved.next) {
      await loadSavedMediaPage(saved);
    }
    return savedMediaSearchIsCurrent(saved) && !saved.failed;
  }

  async function searchCommonsMedia(provider) {
    const scope = currentScope();
    const query = el("gif-query").value.trim();
    const openverse = provider === "openverse";
    const button = el(openverse ? "btn-search-openverse" : "btn-search-commons-gifs");
    const saved = savedMediaSearch;
    if (!state.unlocked || scope?.kind !== "dm" || !query || el("gif-offline-only").checked ||
        !savedMediaSearchIsCurrent(saved) || saved.pendingProvider ||
        button.disabled || (openverse && composerMediaKind === "video")) {
      return;
    }
    if (!saved.failed) {
      saved.pendingProvider = true;
      renderMediaPickerResults();
      const ready = await finishSavedLookup(saved);
      saved.pendingProvider = false;
      if (!ready) {
        if (savedMediaSearchIsCurrent(saved)) renderMediaPickerResults();
        return;
      }
    }
    if (!savedMediaSearchIsCurrent(saved)) return;
    const search = {
      kind: composerMediaKind, query, contactId: scope.id, provider, saved,
      providerLabel: openverse ? "Openverse" : "Wikimedia",
      choices: [], nextOffset: null, busy: false, note: "",
    };
    commonsMediaSearch = search;
    await loadCommonsSearchPage(search, 0);
  }

  async function loadCommonsSearchPage(search, offset) {
    if (!commonsSearchIsCurrent(search) || search.busy || search.adding) {
      return;
    }
    const format = COMMONS_PICKER_FORMATS[search.kind];
    search.busy = true;
    search.note = offset ? "Loading more " + search.providerLabel + " results…" :
      "Searching " + (search.provider === "openverse" ? "Openverse" : "Wikimedia Commons") + "…";
    renderMediaPickerResults();
    try {
      const result = await apiRequest("POST", format.endpoint + "/search", {
        query: search.query, offset, provider: search.provider, user_consented: true,
      });
      if (commonsSearchIsCurrent(search)) {
        const seen = new Set(search.choices.map((choice) => choice.source.page_id));
        const count = search.choices.length;
        for (const choice of Array.isArray(result.choices) ? result.choices : []) {
          if (choice?.source && !seen.has(choice.source.page_id)) {
            seen.add(choice.source.page_id);
            search.choices.push(choice);
          }
        }
        search.nextOffset = Number.isSafeInteger(result.next_offset) && result.next_offset > offset
          ? result.next_offset : null;
        if (search.choices.length > count) {
          search.note = search.provider === "openverse" ? "Openverse matches verified by Wikimedia Commons." :
            "Commons matches marked for reuse.";
        } else {
          search.note = "No new eligible Commons " + format.name + "s on this page.";
        }
      }
    } catch (_err) {
      search.note = offset ? "Could not load more " + search.providerLabel + " results. Try again." :
        search.providerLabel + " search is unavailable.";
    } finally {
      search.busy = false;
      if (commonsSearchIsCurrent(search)) {
        renderMediaPickerResults();
      }
    }
  }

  function matchesCommonsSource(attachment, source, mime) {
    return attachment.mime === mime && sameCommonsRevision(attachment.commons_source, source);
  }

  function findCommonsInDm(contactId, source, mime) {
    const messages = state.messagesByScope.get(scopeKey("dm", contactId)) || [];
    for (const message of messages) {
      if (message.deleted) {
        continue;
      }
      const attachment = message.attachments.find((att) => matchesCommonsSource(att, source, mime));
      if (attachment) {
        return { attachment, messageId: message.message_id };
      }
    }
    return null;
  }

  function commonsPickerFile(choice, kind) {
    const url = commonsFileUrl(choice.source.page_url);
    if (!url) {
      return null;
    }
    const format = kind === "image" ? commonsFileFormat(commonsFileTitle(url)) : COMMONS_PICKER_FORMATS[kind];
    if (!format || (kind === "image" && !["image/jpeg", "image/png"].includes(format.mime))) {
      return null;
    }
    return { url: url.href, mime: format.mime, endpoint: format.endpoint };
  }

  async function addCommonsMedia(choice, search, { copy = null, checkProvider = false } = {}) {
    const isCurrent = () => commonsSearchIsCurrent(search);
    if (!isCurrent() || search.busy || search.adding) {
      return;
    }
    const format = COMMONS_PICKER_FORMATS[search.kind];
    const selected = commonsPickerFile(choice, search.kind);
    if (!selected) {
      return;
    }
    const link = { ...selected, contactId: search.contactId };
    if (!copy && !checkProvider) {
      search.reuse = null;
      const existing = findCommonsInDm(search.contactId, choice.source, link.mime);
      if (existing) {
        if (stageDmAttachment(existing.attachment, { contactId: search.contactId, messageId: existing.messageId })) {
          closeModals();
          el("compose-input").focus();
        } else {
          el("gif-status").textContent = "This DM copy is unavailable. Search again to choose an available result.";
        }
        return;
      }
    }
    search.adding = true;
    const session = state.mediaSession;
    const source = choice.source;
    search.note = copy ? "Verifying and encrypting the saved " + format.name + "…" : checkProvider ?
      "Checking Wikimedia for the selected revision…" : "Checking saved copies for the selected revision…";
    renderMediaPickerResults();
    try {
      if (!copy && !checkProvider) {
        const saved = await findSavedCommonsCopy(link, true, isCurrent, { source });
        if (!isCurrent()) {
          return;
        }
        if (saved) {
          stageSavedDmReference(saved, currentScope(), link);
          closeModals();
          renderComposeStaging();
          el("compose-input").focus();
          return;
        }
        const includeRelayCandidates = el("gif-include-relays").checked;
        const other = await findSavedCommonsCopy(link, false, isCurrent, { source, includeRelayCandidates });
        if (!isCurrent()) {
          return;
        }
        if (other && (other.stored_bytes > 0 || el("gif-include-relays").checked)) {
          search.reuse = { choice, copy: other };
          search.note = "Choose how to add the selected " + format.name + ".";
          return;
        }
        search.note = "Adding the selected " + format.name + "…";
        el("gif-status").textContent = search.note;
      }
      const res = copy ? await requestSavedCommonsCopy(link, copy) :
        await apiRequest("POST", link.endpoint + "/acquire", {
          contact_id: search.contactId,
          page_id: source.page_id,
          revision: source.revision,
          user_consented: true,
        });
      await finishComposerMediaPick(res, isCurrent, session);
    } catch (err) {
      if (isCurrent()) {
        if (mediaReadBusy(err)) {
          search.note = err.message;
        } else if (err.status === 507) {
          search.note = showMediaQuotaNotice(err.code);
        } else if (copy && err.status === 404) {
          search.reuse = { choice, copy, unavailable: true };
          search.note = "This copy is unavailable. Retry it or find another copy in your DMs.";
        } else if (copy) {
          search.note = "Could not add the saved " + format.name + ". Retry or choose Check Wikimedia and add.";
        } else if (err.status === 409) {
          search.note = "The Commons file changed. Search again to select its current version.";
        } else {
          search.note = "Could not add this " + format.name + ". You can open its Commons page.";
        }
      }
    } finally {
      search.adding = false;
      if (isCurrent()) {
        renderMediaPickerResults();
      }
    }
  }

  function commonsMediaResult(choice, search) {
    const card = makeEl("div", "gif-result");
    const provenance = commonsAttribution(choice.source);
    const file = commonsPickerFile(choice, search.kind);
    if (!provenance || !file) {
      return null;
    }
    const existing = findCommonsInDm(search.contactId, choice.source, file.mime);
    const copy = search.reuse?.choice === choice ? search.reuse.copy : null;
    const showReview = copy && (copy.stored_bytes > 0 || el("gif-include-relays").checked);
    const focusKey = `commons:${choice.source.page_id}:${choice.source.revision}`;
    const pending = search.busy || search.adding;
    const add = makeEl("button", "btn btn-secondary", choice.title);
    add.type = "button";
    add.dataset.gifFocus = focusKey + ":add";
    add.setAttribute("aria-label", (existing ? "Reuse " : "Add ") + choice.title);
    add.disabled = Boolean(pending || showReview);
    add.addEventListener("click", () => addCommonsMedia(choice, search));
    card.appendChild(add);
    if (search.kind === "video" && Number.isFinite(choice.duration) && Number.isFinite(choice.size)) {
      card.appendChild(makeEl("small", "muted-note", Math.round(choice.duration) + " s · " + formatByteSize(choice.size)));
    } else if (search.kind === "image" && Number.isFinite(choice.width) &&
        Number.isFinite(choice.height) && Number.isFinite(choice.size)) {
      card.appendChild(makeEl("small", "muted-note",
        choice.width + " × " + choice.height + " · " + formatByteSize(choice.size)));
    }
    if (showReview) {
      const fromRelay = copy.stored_bytes === 0;
      const note = fromRelay ? "The copy shared in " + copy.conversation + " may still be on a relay." :
        "Use the saved copy from " + copy.conversation + ".";
      card.appendChild(makeEl("small", "muted-note", note));
      const review = makeEl("button", "btn btn-xs btn-primary",
        fromRelay ? "I have permission. Try relay" : "I have permission. Add copy");
      review.type = "button";
      review.dataset.gifFocus = focusKey + ":confirm";
      review.disabled = Boolean(pending);
      review.addEventListener("click", () => addCommonsMedia(choice, search, { copy }));
      const provider = makeEl("button", "btn btn-xs btn-secondary", "Check Wikimedia and add");
      provider.type = "button";
      provider.dataset.gifFocus = focusKey + ":provider";
      provider.disabled = Boolean(pending);
      provider.addEventListener("click", () => addCommonsMedia(choice, search, { checkProvider: true }));
      card.appendChild(review);
      if (!pending && search.reuse.unavailable) {
        offerAlternateCommonsCopy(card, choice.source, search.contactId, focusKey, copy);
      }
      card.appendChild(provider);
    } else {
      card.appendChild(makeEl("small", "muted-note", existing ? "Reuse from this DM" : "Looks for a saved copy first"));
      if (existing) offerAlternateCommonsCopy(card, choice.source, search.contactId, focusKey);
    }
    provenance.children[0].dataset.gifFocus = focusKey + ":source";
    card.appendChild(provenance);
    return card;
  }

  async function finishComposerMediaPick(res, isCurrent, session, closePicker = true) {
    if (isCurrent()) {
      stageUploadedAttachment(res, currentScope());
      if (closePicker) closeModals();
      renderComposeStaging();
      el("compose-input").focus();
    } else if (state.mediaSession === session) {
      await releaseDraftCopy(res.attachment.blob_cid, res.draft_release_token);
    }
  }

  function savedVisualMediaResult(entry, search) {
    const image = search.kind === "image";
    const type = image ? "image" : "video";
    const provenance = commonsAttribution(entry.commons_source);
    const name = entry.filename || "Saved " + type;
    const sameDm = entry.from_current_dm === true;
    const storedLocally = entry.stored_bytes > 0 || search.offlineCids.has(entry.blob_cid);
    const card = makeEl("div", "gif-result");
    const focusKey = "saved:" + entry.message_id + ":" + entry.attachment_index;
    const canAdd = provenance || (image ? ["image/png", "image/jpeg", "image/webp"].includes(entry.mime) :
      entry.uploaded_video === true);
    const pick = makeEl("button", "btn btn-secondary", provenance ? name : "Add to draft");
    pick.type = "button";
    pick.dataset.gifFocus = focusKey + ":add";
    pick.setAttribute("aria-label", "Add " + name + (sameDm ? " from this DM" : " from " + entry.conversation));
    const status = makeEl("small", "muted-note", (sameDm ? "From this DM" : "From " + entry.conversation) +
      (storedLocally ? " · Stored on this device" : " · Bytes may be on a relay"));
    status.setAttribute("role", "status");
    const active = () => savedMediaSearchIsCurrent(search) && el("gif-results").contains(card);
    pick.addEventListener("click", () => {
      if (!active() || search.adding) {
        return;
      }
      if (sameDm) {
        stageSavedDmReference(entry, currentScope(), provenance ? {
          url: entry.commons_source.page_url, mime: image ? entry.mime : "video/webm",
        } : undefined);
        closeModals();
        renderComposeStaging();
        el("compose-input").focus();
      } else {
        confirm.classList.remove("hidden");
        confirm.focus();
      }
    });
    const confirm = makeEl("button", "btn btn-xs btn-primary hidden",
      storedLocally ? "I have permission. Add copy" : "I have permission. Try relay");
    let offeredAlternate = false;
    confirm.type = "button";
    confirm.dataset.gifFocus = focusKey + ":confirm";
    confirm.addEventListener("click", async () => {
      if (!active() || search.adding) {
        return;
      }
      search.adding = true;
      confirm.disabled = true;
      const session = state.mediaSession;
      status.textContent = storedLocally ? "Verifying the saved " + type + "…" : "Looking for a verified relay copy…";
      try {
        const res = provenance
          ? await requestSavedCommonsCopy({
            url: entry.commons_source.page_url, contactId: search.contactId,
          }, entry, !storedLocally)
          : await requestSavedUploadCopy(entry, search.contactId, !storedLocally, type);
        await finishComposerMediaPick(res, active, session);
      } catch (err) {
        if (active()) {
          status.textContent = mediaReadBusy(err) ? err.message :
            err.status === 507 ? showMediaQuotaNotice(err.code) :
            "Could not add the saved " + type + ". Try another copy.";
          if (err.status === 404 && provenance && !offeredAlternate) {
            offerAlternateCommonsCopy(card, entry.commons_source, search.contactId, focusKey, entry);
            offeredAlternate = true;
          }
        }
      } finally {
        search.adding = false;
        confirm.disabled = false;
      }
    });
    if (provenance) {
      provenance.children[0].dataset.gifFocus = focusKey + ":source";
    } else {
      card.appendChild(makeEl("strong", "", name));
    }
    if (canAdd) {
      card.appendChild(pick);
      if (!sameDm) {
        card.appendChild(confirm);
      }
    }
    card.appendChild(status);
    if (sameDm && !storedLocally) {
      offerAlternateCommonsCopy(card, entry.commons_source, search.contactId, focusKey);
    }
    if (!image && (storedLocally || search.includeRelayCandidates)) {
      const play = makeEl("button", "btn btn-xs btn-secondary",
        storedLocally ? "Play saved video" : "Play from relay");
      play.type = "button";
      play.dataset.gifFocus = focusKey + ":play";
      play.setAttribute("aria-label", "Play " + name + (storedLocally ? " from this device" : " from relay"));
      play.addEventListener("click", async () => {
        if (active()) {
          await playSavedVideo(entry, search, name, play.dataset.gifFocus, storedLocally);
        }
      });
      card.appendChild(play);
    }
    if (image) {
      const path = "/api/v1/messages/" + encodeURIComponent(entry.message_id) +
        "/attachments/" + entry.attachment_index;
      const { preview, keep, imageArea } = savedImageControls(card, entry, search, {
        name, path, focusKey, status, hasLocalCopy: storedLocally,
      });
      if (preview) {
        card.appendChild(preview);
        card.appendChild(imageArea);
      }
      card.appendChild(keep);
    }
    if (provenance) {
      card.appendChild(provenance);
    }
    if (entry.contact_id && (image || !provenance)) {
      const original = makeEl("button", "btn btn-xs btn-secondary", "Open original message");
      original.type = "button";
      original.dataset.gifFocus = focusKey + ":open";
      original.setAttribute("aria-label", "Open original message for " + name);
      original.addEventListener("click", () => {
        if (active() && !search.adding) {
          return jumpToSearchResult({
            kind: "message", scopeKind: "dm", scopeId: entry.contact_id,
            messageId: entry.message_id, attachmentIndex: entry.attachment_index,
          });
        }
      });
      card.appendChild(original);
    }
    return card;
  }

  function requestSavedUploadCopy(entry, contactId, allowRelay, type) {
    const path = "/api/v1/messages/" + encodeURIComponent(entry.message_id) +
      "/attachments/" + entry.attachment_index + "/stage-saved-" + type;
    return apiRequest("POST", path, {
      blob_cid: entry.blob_cid, contact_id: contactId, user_consented: true, allow_relay: allowRelay,
    });
  }

  function previewImage(url, description = "") {
    const image = makeEl("img");
    if (url) {
      image.src = url;
    }
    image.alt = description;
    image.loading = "lazy";
    return image;
  }

  function bundledGifFrame(url) {
    let frame = bundledGifFrames.get(url);
    if (!frame) {
      frame = window.fetch(url).then(async (response) => {
        if (!response.ok) {
          throw new Error("GIF unavailable");
        }
        return window.createImageBitmap(await response.blob(), { resizeWidth: 160 });
      }).catch((err) => {
        bundledGifFrames.delete(url);
        throw err;
      });
      bundledGifFrames.set(url, frame);
    }
    return frame;
  }

  function pauseOpenGifs(event) {
    if (!event.matches) return;
    if (lightboxOpener?.closest(".gif-motion-preview")) closeModals();
    for (const panel of document.querySelectorAll(".gif-motion-preview")) {
      pauseGif.get(panel)?.();
    }
  }

  function gifPreview(url, { image = previewImage(), imageControl = image, blob, name, focusKey, description } = {}) {
    if (description) {
      image.alt = description;
    }
    // The saved-media picker can reattach the same preview after a refresh.
    // Keep its root stable and only decode a still when motion is reduced.
    const panel = makeEl("span", "gif-motion-preview");
    let stop;
    function pause() {
      const zoomFocused = imageControl !== image && document.activeElement === imageControl;
      image.removeAttribute("src");
      stop ??= addGifPlaybackControls(panel, url, { image, imageControl, blob, name, focusKey, description });
      const playButton = stop();
      if (zoomFocused) playButton?.focus();
    }
    pauseGif.set(panel, pause);
    if (reducedMotion?.matches) {
      pause();
    } else {
      image.src = url;
      panel.appendChild(imageControl);
    }
    return panel;
  }

  function addGifPlaybackControls(panel, url, { image, imageControl, blob, name, focusKey, description }) {
    const frame = makeEl("canvas", "gif-still-frame hidden");
    const status = makeEl("small", "muted-note hidden");
    const session = state.mediaSession;
    const isCurrent = () => panel.isConnected && state.mediaSession === session;
    let frameReady = false;
    let playing = false;
    image.classList.add("hidden");
    panel.append(frame, imageControl, status);
    const button = name ? makeEl("button", "btn btn-xs btn-secondary") : null;
    function updatePlayback() {
      frame.classList.toggle("hidden", playing || !frameReady);
      image.classList.toggle("hidden", !playing);
      if (imageControl !== image) imageControl.classList.toggle("hidden", !playing);
      status.classList.toggle("hidden", playing || !status.textContent);
      if (button) {
        button.textContent = playing ? "Stop animation" : "Play animation";
        button.setAttribute("aria-label", button.textContent + " for " + name);
      }
    }
    if (button) {
      frame.setAttribute("role", "img");
      frame.setAttribute("aria-label", description || "Still frame of " + name);
      button.type = "button";
      if (focusKey) {
        button.dataset.gifFocus = focusKey + ":animation";
      }
      button.addEventListener("click", () => {
        playing = !playing;
        if (playing) {
          image.src = url;
        } else {
          image.removeAttribute("src");
        }
        updatePlayback();
      });
      panel.appendChild(button);
    } else {
      frame.setAttribute("aria-hidden", "true");
      image.setAttribute("aria-hidden", "true");
    }

    async function drawStillFrame() {
      let bitmap;
      try {
        await Promise.resolve();
        if (!isCurrent()) {
          return;
        }
        bitmap = blob ? await window.createImageBitmap(blob) : await bundledGifFrame(url);
        if (isCurrent()) {
          const scale = Math.min(1, 640 / Math.max(bitmap.width, bitmap.height));
          frame.width = Math.max(1, Math.round(bitmap.width * scale));
          frame.height = Math.max(1, Math.round(bitmap.height * scale));
          frame.getContext("2d").drawImage(bitmap, 0, 0, frame.width, frame.height);
          frameReady = true;
          updatePlayback();
        }
      } catch (_err) {
        if (name && isCurrent()) {
          status.textContent = "Still preview unavailable.";
          updatePlayback();
        }
      } finally {
        if (blob) {
          bitmap?.close();
        }
      }
    }
    void drawStillFrame();
    return () => {
      playing = false;
      updatePlayback();
      return button;
    };
  }

  async function stageBundledGif(gif, scope) {
    const session = state.mediaSession;
    closeModals();
    el("compose-input").focus();
    try {
      const response = await window.fetch(gif.path);
      if (!response.ok) {
        throw new Error("GIF is unavailable");
      }
      const gifData = await response.blob();
      if (state.mediaSession === session) {
        await encryptAndStageFiles([new File([gifData], gif.path.slice(1), { type: "image/gif" })], scope);
      }
    } catch (_err) {
      if (state.mediaSession === session) {
        showToast("Could not load the bundled GIF.", "error");
      }
    }
  }

  function sharedGifResult(attachment, source, name, search, hasLocalCopy) {
    const card = makeEl("div", "gif-result");
    card.dataset.sourceMessage = source.messageId;
    const offlineOnly = search?.offlineOnly === true;
    const focusKey = `shared:${source.messageId}:${attachment.blob_cid}`;
    const add = makeEl("button", "btn btn-secondary", name);
    add.type = "button";
    add.dataset.gifFocus = focusKey + ":add";
    add.setAttribute("aria-label", "Add " + name + " from this DM");
    add.addEventListener("click", () => {
      if (stageDmAttachment(attachment, source)) {
        closeModals();
        el("compose-input").focus();
      }
    });

    const preview = makeEl("button", "btn btn-xs btn-secondary", "Preview");
    preview.type = "button";
    preview.dataset.gifFocus = focusKey + ":preview";
    preview.setAttribute("aria-label", "Preview " + name + " from this device");
    const imageArea = makeEl("div");
    const status = makeEl("small", "muted-note", "From this DM");
    status.setAttribute("role", "status");
    const session = state.mediaSession;
    let loading = false;
    const canPreview = () => state.unlocked && state.mediaSession === session &&
      dmAttachmentIsCurrent(currentScope(), source, attachment) && el("gif-results").contains(card);
    const path = "/api/v1/messages/" + encodeURIComponent(source.messageId) +
      "/attachments/" + source.attachmentIndex;
    const markOffline = () => {
      status.textContent = "From this DM · Available offline";
      keep.classList.add("hidden");
      keep.disabled = true;
    };
    const keep = keepImageOfflineButton(path, name, focusKey, status, () => !offlineOnly && canPreview(), () => {
      if (!search || !savedMediaSearchIsCurrent(search)) {
        return;
      }
      search.offlineCids.add(canonicalMediaCid(attachment.blob_cid));
      const cached = state.decryptedMediaCache.get(attachmentKey(attachment));
      if (cached) {
        cached.availableOffline = true;
      }
      if (canPreview()) {
        if (document.activeElement === keep) {
          preview.focus();
        }
        markOffline();
      } else {
        renderMediaPickerResults();
      }
    });
    if (hasLocalCopy || state.decryptedMediaCache.get(attachmentKey(attachment))?.availableOffline) {
      markOffline();
    }
    preview.addEventListener("click", async () => {
      if (loading || !canPreview()) {
        return;
      }
      if (imageArea.children.length) {
        imageArea.replaceChildren();
        preview.textContent = "Preview";
        preview.setAttribute("aria-label", "Preview " + name + " from this device");
        return;
      }
      loading = true;
      try {
        let entry = state.decryptedMediaCache.get(attachmentKey(attachment));
        if (!entry) {
          const res = await apiRequest("POST", "/api/v1/media/download", {
            attachment,
            local_only: true,
            cache_on_disk: false,
          });
          if (!canPreview()) {
            return;
          }
          entry = rememberDecryptedAttachment(attachment, res);
        }
        imageArea.replaceChildren(gifPreview(entry.url, {
          blob: entry.blob, name, focusKey, description: attachment.alt_text?.trim(),
        }));
        if (entry.availableOffline) {
          markOffline();
        }
        preview.textContent = "Hide preview";
        preview.setAttribute("aria-label", "Hide preview of " + name);
      } catch (err) {
        if (canPreview()) {
          status.textContent = err.status === 404 ? "No offline copy on this device." : "Could not open GIF.";
          if (err.status === 404 && !offlineOnly) {
            keep.classList.remove("hidden");
            keep.disabled = false;
          }
        }
      } finally {
        loading = false;
      }
    });
    card.appendChild(add);
    card.appendChild(status);
    card.appendChild(preview);
    card.appendChild(keep);
    card.appendChild(imageArea);
    if (!hasLocalCopy && !offlineOnly) {
      offerAlternateCommonsCopy(card, attachment.commons_source, source.contactId, focusKey);
    }
    return card;
  }

  function renderCommonsMediaChoices(results) {
    const search = commonsMediaSearch;
    if (!search || !commonsSearchIsCurrent(search)) {
      return false;
    }
    for (const choice of search.choices) {
      const card = commonsMediaResult(choice, search);
      if (card) {
        results.appendChild(card);
      }
    }
    if (search.nextOffset !== null) {
      const more = makeEl("button", "btn btn-secondary", "More " + search.providerLabel + " results");
      more.type = "button";
      more.dataset.gifFocus = "commons:more";
      more.setAttribute("aria-disabled", String(search.busy || Boolean(search.adding)));
      more.addEventListener("click", () => {
        if (results.contains(more)) {
          return loadCommonsSearchPage(search, search.nextOffset);
        }
      });
      results.appendChild(more);
    }
    el("gif-status").textContent = search.note;
    return true;
  }

  function finishMediaPickerRender(results, focusKey) {
    if (savedImagePreview && !results.contains(savedImagePreview.card)) {
      clearSavedImagePreview();
    }
    if (focusKey) {
      const restored = Array.from(results.querySelectorAll("[data-gif-focus]"))
        .find((control) => control.dataset.gifFocus === focusKey && !control.disabled);
      (restored || el("gif-query")).focus();
    }
  }

  function appendMoreSavedMedia(results, saved) {
    if (saved?.failed) {
      const retry = makeEl("button", "btn btn-secondary", "Retry saved search");
      retry.type = "button";
      retry.dataset.gifFocus = "retry-saved";
      retry.addEventListener("click", () => loadSavedMediaPage(saved));
      results.appendChild(retry);
      return;
    }
    if (!saved?.next) {
      return;
    }
    const more = makeEl("button", "btn btn-secondary", "More " + COMMONS_PICKER_FORMATS[saved.kind].name + "s");
    more.type = "button";
    more.dataset.gifFocus = "more";
    more.setAttribute("aria-disabled", String(saved.busy));
    more.addEventListener("click", () => {
      if (!saved.busy) {
        return loadSavedMediaPage(saved);
      }
    });
    results.appendChild(more);
  }

  function renderMediaPickerResults(replacementFocusKey) {
    const scope = currentScope();
    const inDm = scope?.kind === "dm";
    const gif = composerMediaKind === "gif";
    const offlineOnly = inDm && el("gif-offline-only").checked;
    const query = el("gif-query").value.trim().toLowerCase();
    const results = el("gif-results");
    const focused = document.activeElement;
    const focusKey = results.contains(focused) ? (replacementFocusKey || focused.dataset.gifFocus) : null;
    const status = el("gif-status");
    results.replaceChildren();
    el("gif-offline-filter").classList.toggle("hidden", !inDm);
    el("gif-relay-filter").classList.toggle("hidden", !inDm || offlineOnly);
    el("commons-gif-search").classList.toggle("hidden", !inDm || offlineOnly);
    const openverseAllowed = composerMediaKind !== "video";
    el("openverse-media-search").classList.toggle("hidden", !openverseAllowed);
    const searchingCommons = commonsMediaSearch && commonsSearchIsCurrent(commonsMediaSearch) &&
      (commonsMediaSearch.busy || commonsMediaSearch.adding);
    const saved = savedMediaSearchIsCurrent(savedMediaSearch) ? savedMediaSearch : null;
    const providerDisabled = !saved || offlineOnly || !query || Boolean(searchingCommons || saved.pendingProvider);
    el("btn-search-commons-gifs").textContent = saved?.failed ?
      "Search Wikimedia Commons anyway" : "Search Wikimedia Commons";
    el("btn-search-openverse").textContent = saved?.failed ?
      "Search Openverse anyway" : "Search Openverse";
    el("btn-search-commons-gifs").disabled = providerDisabled;
    el("btn-search-openverse").disabled = providerDisabled || !openverseAllowed;
    if (!gif) {
      for (const entry of saved?.entries || []) {
        results.appendChild(savedVisualMediaResult(entry, saved));
      }
      appendMoreSavedMedia(results, saved);
      if (!renderCommonsMediaChoices(results)) {
        const name = COMMONS_PICKER_FORMATS[composerMediaKind].name;
        status.textContent = saved?.busy ? "Searching saved " + name + "s…" :
          saved?.note || (!results.children.length ? "No saved " + name + "s match." : "");
      }
      finishMediaPickerRender(results, focusKey);
      return;
    }
    const localCids = new Set(saved?.offlineCids);
    for (const entry of saved?.entries || []) {
      if (entry.stored_bytes > 0) {
        localCids.add(entry.blob_cid);
      }
    }
    const sharedCids = new Set();
    let sharedLimitReached = false;
    if (inDm) {
      const messages = state.messagesByScope.get(scopeKey(scope.kind, scope.id)) || [];
      const seen = new Set();
      sharedMessages:
      for (let index = messages.length - 1; index >= 0; index -= 1) {
        const message = messages[index];
        if (message.deleted) {
          continue;
        }
        for (const [attachmentIndex, attachment] of message.attachments.entries()) {
          if (attachment?.mime !== "image/gif" || !attachment.blob_cid || !attachment.media_key) {
            continue;
          }
          const name = String(attachment.filename || "GIF");
          const key = attachmentKey(attachment);
          if (!name.toLowerCase().includes(query) || seen.has(key)) {
            continue;
          }
          const cid = canonicalMediaCid(attachment.blob_cid);
          if (offlineOnly && !localCids.has(cid)) {
            continue;
          }
          if (seen.size === MAX_SHARED_GIF_RESULTS) {
            sharedLimitReached = true;
            break sharedMessages;
          }
          results.appendChild(sharedGifResult(attachment, {
            contactId: scope.id,
            messageId: message.message_id,
            attachmentIndex,
          }, name, saved, localCids.has(cid)));
          seen.add(key);
          sharedCids.add(cid);
        }
      }
    }
    const relayCandidates = [];
    if (saved) {
      for (const entry of saved.entries) {
        const hasLocalCopy = localCids.has(entry.blob_cid);
        if (offlineOnly && !hasLocalCopy) {
          continue;
        }
        if (!entry.from_current_dm && !hasLocalCopy) {
          relayCandidates.push(entry);
        } else if (!entry.from_current_dm || !sharedCids.has(entry.blob_cid)) {
          results.appendChild(savedGifResult(entry, saved, hasLocalCopy));
        }
      }
    }
    for (const gif of GIFS.filter(({ name, tags }) => (name.toLowerCase() + " " + tags).includes(query))) {
      const pick = makeEl("button", "btn btn-secondary");
      pick.type = "button";
      pick.dataset.gifFocus = "bundled:" + gif.path;
      pick.appendChild(gifPreview(gif.path));
      pick.appendChild(makeEl("span", "", gif.name));
      pick.appendChild(makeEl("small", "muted-note", "Bundled"));
      pick.addEventListener("click", () => {
        if (state.unlocked && scope) {
          return stageBundledGif(gif, scope);
        }
      });
      results.appendChild(pick);
    }
    for (const entry of relayCandidates) {
      results.appendChild(savedGifResult(entry, saved, false));
    }
    appendMoreSavedMedia(results, saved);
    if (!renderCommonsMediaChoices(results)) {
      if (saved?.busy) {
        status.textContent = "Searching saved GIFs…";
      } else if (saved?.note) {
        status.textContent = saved.note;
      } else if (!results.children.length) {
        status.textContent = offlineOnly ? "No offline GIFs match your search." : "No GIFs match your search.";
      } else if (sharedLimitReached) {
        status.textContent = "Showing the latest shared matches. Search by name to find older GIFs.";
      } else {
        status.textContent = "";
      }
    }
    finishMediaPickerRender(results, focusKey);
  }

  function navigateMediaPickerResults(ev) {
    const query = el("gif-query");
    const buttons = Array.from(el("gif-results").querySelectorAll("button:enabled"));
    const current = buttons.indexOf(ev.target);
    let next;
    if (ev.key === "ArrowDown" || (ev.key === "ArrowRight" && current >= 0)) {
      next = current + 1;
    } else if (ev.key === "ArrowUp" || (ev.key === "ArrowLeft" && current >= 0)) {
      next = current < 0 ? buttons.length - 1 : current - 1;
    } else if (current >= 0 && ev.key === "Home") {
      next = 0;
    } else if (current >= 0 && ev.key === "End") {
      next = buttons.length - 1;
    } else {
      return;
    }
    ev.preventDefault();
    (buttons[next] || query).focus();
  }

  /* Personal Discord archives */
  const ZIP_END = 0x06054b50;
  const ZIP64_END = 0x06064b50;
  const ZIP64_LOCATOR = 0x07064b50;
  const ZIP_DIRECTORY_ENTRY = 0x02014b50;
  const ZIP_LOCAL_HEADER = 0x04034b50;
  const ZIP_32_LIMIT = 0xffffffff;
  const ZIP_CRC_TABLE = Uint32Array.from({ length: 256 }, (_, index) => {
    let crc = index;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
    return crc;
  });

  async function zipView(file, offset, length) {
    if (!Number.isSafeInteger(offset) || offset < 0 || length > file.size - offset) {
      throw new Error("The Discord ZIP has invalid file boundaries.");
    }
    return new DataView(await file.slice(offset, offset + length).arrayBuffer());
  }

  function zipNumber(view, offset) {
    const value = Number(view.getBigUint64(offset, true));
    if (!Number.isSafeInteger(value)) {
      throw new Error("The Discord ZIP exceeds supported file sizes.");
    }
    return value;
  }

  async function zipDirectory(file) {
    let tailStart = Math.max(0, file.size - 22);
    let tail = await zipView(file, tailStart, file.size - tailStart);
    if (tail.byteLength === 22 && (tail.getUint32(0, true) !== ZIP_END || tail.getUint16(20, true))) {
      tailStart = Math.max(0, file.size - (22 + 65535));
      tail = await zipView(file, tailStart, file.size - tailStart);
    }
    let end = tail.byteLength - 22;
    while (end >= 0 && (tail.getUint32(end, true) !== ZIP_END ||
      tail.getUint16(end + 20, true) !== tail.byteLength - end - 22)) {
      end -= 1;
    }
    if (end < 0 || tail.getUint16(end + 4, true) || tail.getUint16(end + 6, true)) {
      throw new Error("Choose a complete, single-file Discord ZIP.");
    }
    let boundary = tailStart + end;
    let count = tail.getUint16(end + 10, true);
    let size = tail.getUint32(end + 12, true);
    let offset = tail.getUint32(end + 16, true);
    // Some ZIP64 writers also put the actual small values in the legacy record.
    if (count === 0xffff || size === ZIP_32_LIMIT || offset === ZIP_32_LIMIT || offset + size !== boundary) {
      const locator = await zipView(file, boundary - 20, 20);
      if (locator.getUint32(0, true) !== ZIP64_LOCATOR ||
          locator.getUint32(4, true) || locator.getUint32(16, true) !== 1) {
        throw new Error("The Discord ZIP has an unsupported directory.");
      }
      const locatorOffset = boundary - 20;
      boundary = zipNumber(locator, 8);
      const record = await zipView(file, boundary, 56);
      if (record.getUint32(0, true) !== ZIP64_END || record.getUint32(16, true) ||
          record.getUint32(20, true) || zipNumber(record, 4) < 44 ||
          boundary + 12 + zipNumber(record, 4) !== locatorOffset ||
          zipNumber(record, 24) !== zipNumber(record, 32)) {
        throw new Error("The Discord ZIP has an unsupported directory.");
      }
      count = zipNumber(record, 32);
      size = zipNumber(record, 40);
      offset = zipNumber(record, 48);
    } else if (tail.getUint16(end + 8, true) !== count) {
      throw new Error("Choose a complete, single-file Discord ZIP.");
    }
    if (size > MAX_PACKAGE_DIRECTORY_BYTES || offset + size !== boundary || count * 46 > size) {
      throw new Error("The Discord ZIP directory is too large or invalid.");
    }
    return { bytes: await zipView(file, offset, size), count, offset };
  }

  function zipEntrySizes(bytes, first, end, values) {
    if (!values.includes(ZIP_32_LIMIT)) {
      return values;
    }
    for (let pos = first; pos + 4 <= end;) {
      const kind = bytes.getUint16(pos, true);
      const length = bytes.getUint16(pos + 2, true);
      const next = pos + 4 + length;
      if (next > end) {
        break;
      }
      if (kind === 1 && length >= 8 * values.filter((value) => value === ZIP_32_LIMIT).length) {
        let offset = pos + 4;
        return values.map((value) => {
          if (value !== ZIP_32_LIMIT) {
            return value;
          }
          const expanded = zipNumber(bytes, offset);
          offset += 8;
          return expanded;
        });
      }
      pos = next;
    }
    throw new Error("The Discord ZIP has an invalid large-file entry.");
  }

  function zipName(view, offset, length) {
    return new TextDecoder().decode(new Uint8Array(view.buffer, view.byteOffset + offset, length));
  }

  async function selectDiscordZipEntries(file, identify) {
    const { bytes, count, offset } = await zipDirectory(file);
    const files = new Map();
    let pos = 0;
    for (let i = 0; i < count; i += 1) {
      if (pos + 46 > bytes.byteLength || bytes.getUint32(pos, true) !== ZIP_DIRECTORY_ENTRY) {
        throw new Error("The Discord ZIP directory is invalid.");
      }
      const length = bytes.getUint16(pos + 28, true);
      const nameEnd = pos + 46 + length;
      const extraEnd = nameEnd + bytes.getUint16(pos + 30, true);
      const next = extraEnd + bytes.getUint16(pos + 32, true);
      if (next > bytes.byteLength) {
        throw new Error("The Discord ZIP directory is truncated.");
      }
      const name = zipName(bytes, pos + 46, length);
      const selected = identify(name);
      if (selected) {
        const { key, ...metadata } = selected;
        if (files.has(key) || bytes.getUint16(pos + 34, true) !== 0) {
          throw new Error("The Discord ZIP has duplicate or split entries.");
        }
        const [size, compressed, start] = zipEntrySizes(bytes, nameEnd, extraEnd, [
          bytes.getUint32(pos + 24, true), bytes.getUint32(pos + 20, true), bytes.getUint32(pos + 42, true),
        ]);
        files.set(key, { ...metadata, name, size, compressed, start,
          boundary: offset, flags: bytes.getUint16(pos + 8, true), method: bytes.getUint16(pos + 10, true),
          crc: bytes.getUint32(pos + 16, true) });
      }
      pos = next;
    }
    if (pos !== bytes.byteLength) {
      throw new Error("The Discord ZIP directory is inconsistent.");
    }
    return files;
  }

  function discordPackageEntry(name) {
    const match = /^(?:(?!\.{1,2}\/)[^/\\]+\/)?messages\/c?([1-9][0-9]{0,19})\/(channel|messages)\.json$/i.exec(name);
    if (!match) {
      return null;
    }
    const folder = name.slice(0, name.lastIndexOf("/"));
    const kind = match[2].toLowerCase();
    return { key: folder + "/" + kind, channelId: match[1], folder, kind };
  }

  function discordZipPath(name) {
    const path = name.split("/");
    if (name.length > 512 || name.includes("\\") || name.includes("\0") ||
        path.some((part) => !part || part === "." || part === "..")) {
      return null;
    }
    return path;
  }

  function discrubZipEntry(name) {
    const path = discordZipPath(name);
    if (!path || path.length < 2) {
      return null;
    }
    const filename = path.pop();
    const match = /^(.+?)(?:-page-([1-9][0-9]{0,8}))?\.json$/i.exec(filename);
    if (!match || (!match[2] && path.at(-1) !== "threads")) {
      return null;
    }
    return { key: name, group: [...path, match[1]].join("/"), page: Number(match[2] || 1) };
  }

  async function readDiscordZipEntry(file, entry, maxBytes) {
    if (entry.size > maxBytes || entry.compressed > maxBytes + 65536 ||
        (entry.method === 0 && entry.compressed !== entry.size)) {
      throw new Error("This Discord ZIP entry exceeds the import size limit.");
    }
    if ((entry.flags & ~0x080e) !== 0 || ![0, 8].includes(entry.method)) {
      throw new Error("Choose an unencrypted Discord ZIP with standard compression.");
    }
    const header = await zipView(file, entry.start, 30);
    if (header.getUint32(0, true) !== ZIP_LOCAL_HEADER ||
        header.getUint16(6, true) !== entry.flags || header.getUint16(8, true) !== entry.method) {
      throw new Error("The Discord ZIP entry header does not match the directory.");
    }
    const length = header.getUint16(26, true);
    const start = entry.start + 30 + length + header.getUint16(28, true);
    if (length !== new TextEncoder().encode(entry.name).byteLength || start + entry.compressed > entry.boundary ||
        zipName(await zipView(file, entry.start + 30, length), 0, length) !== entry.name) {
      throw new Error("The Discord ZIP entry does not match its path.");
    }
    let stream = file.slice(start, start + entry.compressed).stream();
    if (entry.method === 8) {
      try {
        stream = stream.pipeThrough(new DecompressionStream("deflate-raw"));
      } catch (_err) {
        throw new Error("This browser cannot read compressed Discord ZIP entries.");
      }
    }
    const reader = stream.getReader();
    const output = new Uint8Array(entry.size);
    let count = 0;
    let crc = 0xffffffff;
    try {
      for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) {
        if (count + chunk.value.length > output.length) {
          throw new Error("The Discord ZIP entry expands past its declared size.");
        }
        for (const byte of chunk.value) {
          crc = (crc >>> 8) ^ ZIP_CRC_TABLE[(crc ^ byte) & 0xff];
        }
        output.set(chunk.value, count);
        count += chunk.value.length;
      }
    } finally {
      await reader.cancel().catch(() => {});
    }
    if (count !== output.length || ((crc ^ 0xffffffff) >>> 0) !== entry.crc) {
      throw new Error("The Discord ZIP entry failed its size or checksum check.");
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(output);
  }

  function discordSourceId(id) {
    const text = Number.isSafeInteger(id) ? String(id) : id;
    return typeof text === "string" && /^[1-9][0-9]{0,19}$/.test(text) &&
      BigInt(text) <= 0xffffffffffffffffn ? text : null;
  }

  function parseDiscordExportJson(raw) {
    return JSON.parse(raw, (key, value, context) =>
      ["id", "ID", "guild_id", "channel_id", "message_id"].includes(key) && typeof value === "number" &&
      /^[0-9]+$/.test(context?.source || "") ? context.source : value);
  }

  async function inspectDiscordPackage(file, isCurrent) {
    const entries = await selectDiscordZipEntries(file, discordPackageEntry);
    if (entries.size === 0) {
      return null;
    }
    const descriptors = Array.from(entries.values()).filter((entry) => entry.kind === "channel" &&
      entries.has(entry.folder + "/messages"));
    if (descriptors.length > MAX_PACKAGE_DESCRIPTORS) {
      throw new Error("The Discord ZIP exceeds 2,048 channel descriptors.");
    }
    const channels = new Map();
    for (const entry of descriptors) {
      if (!isCurrent()) {
        return null;
      }
      const descriptor = parseDiscordExportJson(await readDiscordZipEntry(file, entry, MAX_CHANNEL_DESCRIPTOR_BYTES));
      const id = discordSourceId(descriptor?.id);
      const guild = descriptor?.guild;
      const guildId = discordSourceId(guild?.id ?? (typeof guild === "string" ? guild : descriptor?.guild_id));
      const type = PACKAGE_CHANNEL_TYPES.get(String(descriptor?.type));
      if (id !== entry.channelId || !guildId || !type || descriptor?.recipients?.length) {
        continue;
      }
      if (channels.has(id)) {
        throw new Error("The Discord ZIP has duplicate server channels.");
      }
      channels.set(id, {
        guild: { id: guildId, name: typeof guild?.name === "string" ? guild.name.slice(0, 100) : undefined },
        channel: { id, type, name: typeof descriptor.name === "string" ? descriptor.name.slice(0, 100) : undefined },
        entry: entries.get(entry.folder + "/messages"),
      });
    }
    const transcripts = Array.from(entries.values()).filter((entry) => entry.kind === "messages").length;
    return { kind: "package", file, channels, skipped: transcripts - channels.size };
  }

  function discordChannelZipEntry(name) {
    if (discordZipPath(name) && /\.json$/i.test(name)) {
      return { key: name };
    }
    return null;
  }

  function packageAttachmentReferences(value) {
    const urls = typeof value === "string" ? value.trim().split(/\s+/) : value;
    return Array.isArray(urls) ? urls.slice(0, 16).flatMap((item) => {
      const url = discordAttachmentUrl(typeof item === "string" ? item : item?.url);
      return url ? [{ url }] : [];
    }) : [];
  }

  function discordAttachmentUrl(url) {
    return typeof url === "string" && url.startsWith("https://") && url.length <= 2048 && !/\s/.test(url)
      ? url : undefined;
  }

  function setDiscrubZip(zip) {
    discrubZip = zip;
    el("discord-discrub-zip-picker").classList.toggle("hidden", !zip);
    const select = el("discord-discrub-zip-group");
    const prompt = makeEl("option", "", "Choose a page group");
    prompt.value = "";
    prompt.disabled = true;
    select.replaceChildren(prompt);
    for (const [group, pages] of zip?.groups || []) {
      const option = makeEl("option", "", `${group} (${pages.length} ${pages.length === 1 ? "page" : "pages"})`);
      option.value = group;
      select.appendChild(option);
    }
    select.value = "";
  }

  async function openDiscrubFiles(files) {
    if (!state.unlocked || !discordArchive?.channel_type || !files.length) {
      return;
    }
    setDiscrubZip(null);
    const zips = files.filter((file) => /\.zip$/i.test(file.name));
    if (!zips.length) {
      await addDiscrubPages(files);
      return;
    }
    const load = ++discordArchiveLoad;
    const status = el("discord-archive-status");
    el("discord-archive-consent").checked = false;
    el("btn-save-discord-archive").disabled = true;
    if (files.length !== 1) {
      status.textContent = "Choose one Discrub ZIP or select JSON pages separately.";
      return;
    }
    status.textContent = "Finding page groups in the Discrub ZIP…";
    const file = zips[0];
    const isCurrent = () => state.unlocked && discordArchiveLoad === load;
    try {
      const entries = await selectDiscordZipEntries(file, discrubZipEntry);
      if (!isCurrent()) {
        return;
      }
      const groups = new Map();
      for (const entry of entries.values()) {
        if (!groups.has(entry.group)) {
          groups.set(entry.group, []);
        }
        groups.get(entry.group).push(entry);
      }
      if (!groups.size) {
        throw new Error("The ZIP has no supported Discrub JSON page groups. You can choose extracted JSON pages instead.");
      }
      if (groups.size > MAX_DISCRUB_GROUPS) {
        throw new Error("The Discrub ZIP exceeds 2,048 page groups.");
      }
      setDiscrubZip({ file, groups });
      status.textContent = "Choose the page group for the open server channel.";
    } catch (err) {
      if (isCurrent()) {
        status.textContent = err.message;
      }
    }
  }

  async function previewDiscrubZipGroup() {
    const zip = discrubZip;
    const group = zip?.groups.get(el("discord-discrub-zip-group").value);
    if (!group) {
      return;
    }
    const pages = group.slice().sort((first, second) => first.page - second.page);
    if (new Set(pages.map((entry) => entry.page)).size !== pages.length) {
      el("discord-archive-consent").checked = false;
      el("btn-save-discord-archive").disabled = true;
      el("discord-archive-status").textContent = "This Discrub ZIP group has duplicate page numbers.";
      return;
    }
    await addDiscrubPages(pages.map((entry) => ({
      size: entry.size,
      text: () => readDiscordZipEntry(zip.file, entry, MAX_DISCORD_ARCHIVE_BYTES),
    })));
  }

  async function addDiscrubPages(files) {
    const selected = discordArchive;
    if (!state.unlocked || !selected?.channel_type || !files.length) {
      return;
    }
    const previousSource = discordArchiveSource;
    const messageId = discordArchiveMessageId;
    const load = ++discordArchiveLoad;
    const isCurrent = () => state.unlocked && discordArchiveLoad === load;
    const status = el("discord-archive-status");
    setDiscordArchive(null, null, { keepQuery: true, keepDiscrubZip: true });
    status.textContent = "Reading Discrub JSON pages…";
    try {
      if (files.length > MAX_DISCRUB_PAGES ||
          files.reduce((bytes, file) => bytes + file.size, 0) > MAX_DISCORD_ARCHIVE_BYTES) {
        throw new Error("Choose at most 64 Discrub JSON pages totaling up to 16 MiB.");
      }
      const messages = new Map();
      let rowCount = 0;
      for (const file of files) {
        const raw = await file.text();
        if (!isCurrent()) {
          return;
        }
        const rows = parseDiscordExportJson(raw);
        if (!Array.isArray(rows) || !rows.length) {
          throw new Error("Choose nonempty message JSON pages from the Discrub export.");
        }
        rowCount += rows.length;
        if (rowCount > MAX_DISCORD_MESSAGES) {
          throw new Error("Choose Discrub pages with at most 20,000 total messages.");
        }
        for (const row of rows) {
          const message = discrubMessage(row, selected);
          // Keep distinct observations of one ID in page order. The shared
          // preview groups versions and enforces the per-message limit.
          messages.set(JSON.stringify(message), message);
        }
      }
      const normalized = JSON.stringify({
        wobbegong_source: "discrub_json",
        guild: { id: selected.guild_id, name: selected.server },
        channel: {
          id: selected.channel_id, type: selected.channel_type, name: selected.channel,
          categoryId: selected.parent_id, category: selected.parent,
        },
        messages: Array.from(messages.values()),
      });
      if (new TextEncoder().encode(normalized).length > MAX_DISCORD_ARCHIVE_BYTES) {
        throw new Error("The selected transcript exceeds the 16 MiB import limit.");
      }
      const preview = parseDiscordArchive(JSON.parse(normalized));
      preview.sourceMessageCount = rowCount;
      setDiscordArchive(preview, normalized, { keepDiscrubZip: true });
    } catch (err) {
      if (isCurrent()) {
        setDiscordArchive(selected, previousSource, { keepQuery: true, messageId, keepDiscrubZip: true });
        status.textContent = err instanceof SyntaxError ? "A Discrub page is not valid JSON." : err.message;
      }
    }
  }

  function discrubMessage(row, selected) {
    const id = discordSourceId(row?.id);
    if (!id || typeof row.content !== "string" || typeof row.timestamp !== "string") {
      throw new Error("A Discrub page contains an unsupported message.");
    }
    const channelId = discordSourceId(row.channel_id);
    const guildId = discordSourceId(row.guild_id);
    if (channelId !== selected.channel_id || (row.guild_id != null && guildId !== selected.guild_id)) {
      throw new Error("Every Discrub message must belong to the open server channel.");
    }
    const name = row.author?.global_name || row.author?.username;
    const nickname = row.member?.nick;
    const sourceReference = row.message_reference;
    const messageId = discordSourceId(sourceReference?.message_id);
    const referenceChannel = discordSourceId(sourceReference?.channel_id);
    const referenceGuild = discordSourceId(sourceReference?.guild_id);
    const reference = messageId && (sourceReference.channel_id == null || referenceChannel) &&
      (sourceReference.guild_id == null || referenceGuild)
      ? { messageId, channelId: referenceChannel, guildId: referenceGuild || undefined } : undefined;
    const attachments = Array.isArray(row.attachments) ? row.attachments.slice(0, 16).map((item) => ({
      fileName: typeof item?.filename === "string" ? item.filename.slice(0, 200) : undefined,
      url: discordAttachmentUrl(item?.url),
    })).filter((item) => item.fileName || item.url) : [];
    return {
      id, channel_id: channelId, guild_id: guildId, content: row.content, timestamp: row.timestamp,
      timestampEdited: typeof row.edited_timestamp === "string" ? row.edited_timestamp : undefined,
      author: { name: typeof name === "string" ? name.slice(0, 100) : undefined,
        nickname: typeof nickname === "string" ? nickname.slice(0, 100) : undefined },
      reference,
      attachments,
    };
  }

  async function packageChannelSource(file, { guild, channel, entry }) {
    const raw = await readDiscordZipEntry(file, entry, MAX_DISCORD_ARCHIVE_BYTES);
    const rows = parseDiscordExportJson(raw);
    if (!Array.isArray(rows) || rows.length > MAX_DISCORD_MESSAGES) {
      throw new Error("Choose a Discord channel transcript with at most 20,000 messages.");
    }
    const messages = rows.map((row) => ({
      id: discordSourceId(row?.ID),
      timestamp: row?.Timestamp,
      content: row?.Contents,
      attachments: packageAttachmentReferences(row?.Attachments),
    }));
    const normalized = JSON.stringify({ guild, channel, messages, wobbegong_source: "discord_data_package" });
    if (new TextEncoder().encode(normalized).length > MAX_DISCORD_ARCHIVE_BYTES) {
      throw new Error("The selected channel exceeds the 16 MiB import limit.");
    }
    return normalized;
  }

  function isDiscordServerChannelExport(archive) {
    const { guild, channel, messages } = archive || {};
    return typeof guild?.id === "string" && discordSourceId(guild.id) !== null &&
      typeof channel?.id === "string" && discordSourceId(channel.id) !== null &&
      DISCORD_CHANNEL_TYPES.has(channel.type) && !channel.recipients?.length && Array.isArray(messages);
  }

  function parseDiscordArchive(archive, split = false) {
    if (Array.isArray(archive)) {
      throw new Error("For Discrub JSON pages, first open the matching server channel, then add the pages there.");
    }
    const { guild, channel, messages } = archive || {};
    const validId = (id) => typeof id === "string" && discordSourceId(id);
    if (!isDiscordServerChannelExport(archive)) {
      throw new Error("Choose a Discord server text-channel JSON export.");
    }
    if (messages.length > MAX_DISCORD_MESSAGES) {
      throw new Error("This archive exceeds 20,000 messages. Choose a smaller date range.");
    }
    const entries = [];
    const sourceFormat = archive.wobbegong_source;
    if (split && sourceFormat !== undefined && sourceFormat !== "channel_json") {
      throw new Error("Choose JSON parts from a single Discord channel export.");
    }
    const fromPackage = sourceFormat === "discord_data_package";
    const fromDiscrub = sourceFormat === "discrub_json";
    if (fromDiscrub && !messages.length) {
      throw new Error("Choose Discrub pages with messages from the selected server channel.");
    }
    for (const message of messages) {
      if (!validId(message?.id) || typeof message.content !== "string" ||
          (message.wobbegongSourceRemoved !== undefined && typeof message.wobbegongSourceRemoved !== "boolean") ||
          typeof message.timestamp !== "string") {
        throw new Error("This archive has an unsupported message format.");
      }
      if ((message.guild_id != null && message.guild_id !== guild.id) ||
          ((fromDiscrub || message.channel_id != null) && message.channel_id !== channel.id)) {
        throw new Error("Every message must belong to the selected Discord server channel.");
      }
      const author = message.author?.nickname || message.author?.name;
      const reference = message.reference;
      const hasReference = !fromPackage && validId(reference?.messageId) &&
        (reference.channelId == null || validId(reference.channelId)) &&
        (reference.guildId == null || validId(reference.guildId));
      const attachments = Array.isArray(message.attachments)
        ? message.attachments.slice(0, 16).map((item) => ({
            fileName: typeof item?.fileName === "string" ? Array.from(item.fileName).slice(0, 200).join("") : undefined,
            url: discordAttachmentUrl(item?.url),
          })).filter((item) => item.fileName !== undefined || item.url)
        : [];
      entries.push({
        id: message.id,
        source_removed: (sourceFormat === undefined || sourceFormat === "channel_json") &&
          message.wobbegongSourceRemoved === true,
        author: fromPackage ? "Package owner" :
          typeof author === "string" && author.trim() ? Array.from(author).slice(0, 100).join("") : "Unknown author",
        timestamp: message.timestamp,
        text: message.content,
        source_format: fromPackage || fromDiscrub ? sourceFormat : undefined,
        edited_at: !fromPackage && typeof message.timestampEdited === "string" ? message.timestampEdited : undefined,
        reference: hasReference ? {
          messageId: reference.messageId, channelId: reference.channelId ?? undefined, guildId: reference.guildId ?? undefined,
        } : undefined,
        attachments,
      });
    }
    return {
      guild_id: guild.id,
      channel_id: channel.id,
      channel_type: channel.type,
      server: typeof guild.name === "string" ? guild.name.slice(0, 100) : "Discord server",
      channel: typeof channel.name === "string" ? channel.name.slice(0, 100) : "Imported channel",
      parent: typeof channel.category === "string" ? channel.category.slice(0, 100) : null,
      parent_id: validId(channel.categoryId) ? channel.categoryId : null,
      sourceMessageCount: messages.length,
      entries: split ? entries : groupDiscordPreviewVersions(entries),
    };
  }

  function parseDiscordSnapshot(snapshot) {
    const archive = snapshot.archive;
    const validId = (id) => typeof id === "string" && discordSourceId(id);
    if (snapshot.version !== 1 || !validId(archive?.guild_id) || !validId(archive.channel_id) ||
        !DISCORD_CHANNEL_TYPES.has(archive.channel_type) || typeof archive.server !== "string" ||
        typeof archive.channel !== "string" || (archive.parent != null && typeof archive.parent !== "string") ||
        (archive.parent_id != null && !validId(archive.parent_id)) ||
        !Array.isArray(archive.entries) || archive.entries.length > MAX_DISCORD_MESSAGES) {
      throw new Error("Choose a Wobbegong version 1 server channel export with at most 20,000 messages.");
    }
    const contents = (message) => {
      if (typeof message?.author !== "string" || typeof message.timestamp !== "string" ||
          typeof message.text !== "string" || !Array.isArray(message.attachments) ||
          message.attachments.length > 16 || message.attachments.some((item) => !item || typeof item !== "object")) {
        throw new Error("This Wobbegong export has an unsupported message format.");
      }
      const { author, timestamp, text, source_format } = message;
      const optionalString = (value) => typeof value === "string" ? value : null;
      const reference = message.reference && {
        messageId: optionalString(message.reference.messageId),
        channelId: optionalString(message.reference.channelId),
        guildId: optionalString(message.reference.guildId),
      };
      return {
        author, timestamp, text, source_format: optionalString(source_format) ?? undefined,
        edited_at: optionalString(message.edited_at), reference: reference || null,
        attachments: message.attachments.map(({ fileName, url }) => ({
          fileName: optionalString(fileName),
          url: optionalString(url),
        })),
      };
    };
    const ids = new Set();
    const entries = archive.entries.map((entry) => {
      if (!validId(entry?.id) || ids.has(entry.id) ||
          (entry.source_removed !== undefined && typeof entry.source_removed !== "boolean") ||
          !Array.isArray(entry.previous_versions) || entry.previous_versions.length >= MAX_DISCORD_MESSAGE_VERSIONS) {
        throw new Error("This Wobbegong export has an invalid message ID or version history.");
      }
      ids.add(entry.id);
      return { id: entry.id, ...contents(entry), source_removed: entry.source_removed === true || undefined,
        previous_versions: entry.previous_versions.map(contents) };
    });
    const { guild_id, channel_id, channel_type, server, channel, parent_id, parent } = archive;
    return { guild_id, channel_id, channel_type, server, channel, parent_id, parent, entries };
  }

  function groupDiscordPreviewVersions(entries) {
    const groups = new Map();
    // A removal report applies to the message ID, independent of its observed text versions.
    for (const { source_removed, ...entry } of entries) {
      if (!groups.has(entry.id)) {
        groups.set(entry.id, { seen: new Set(), versions: [], removed: false });
      }
      const group = groups.get(entry.id);
      group.removed ||= source_removed === true;
      const { seen, versions } = group;
      const content = JSON.stringify(entry);
      if (seen.has(content)) {
        continue;
      }
      if (versions.length >= MAX_DISCORD_MESSAGE_VERSIONS) {
        throw new Error("A Discord message has more than 16 versions in this selection.");
      }
      seen.add(content);
      versions.push(entry);
    }
    return Array.from(groups.values(), ({ versions, removed }) =>
      ({ ...versions.at(-1), source_removed: removed || undefined, previous_versions: versions.slice(0, -1) }));
  }

  function clearDiscordArchive() {
    discordArchiveLoad += 1;
    discordArchiveRead = null;
    discordArchiveSave = null;
    setDiscordBundle(null);
    el("discord-archive-file").value = "";
    setDiscordArchive(null);
  }

  function clearDiscordSearchFields() {
    el("discord-archive-query").value = "";
    for (const id of DISCORD_SEARCH_FILTERS) {
      el(id).value = "";
    }
    el("discord-search-latest").checked = false;
    el("discord-search-filters").open = false;
  }

  function discordSearchRequest() {
    const [guildId, channelId] = el("discord-search-channel").value.split("/");
    return {
      query: el("discord-archive-query").value.trim(),
      exact_phrase: el("discord-search-phrase").value.trim() || undefined,
      exclude_terms: el("discord-search-exclude").value.trim() || undefined,
      author: el("discord-search-author").value.trim() || undefined,
      attachment_name: el("discord-search-attachment").value.trim() || undefined,
      message_ref: el("discord-search-message").value.trim() || undefined,
      channel: guildId && channelId ? { guild_id: guildId, channel_id: channelId } : undefined,
      sent_from: el("discord-search-from").value || undefined,
      sent_through: el("discord-search-through").value || undefined,
      latest_only: el("discord-search-latest").checked,
    };
  }

  function hasDiscordSearchCriteria(criteria) {
    return Boolean(criteria.query || criteria.exact_phrase || criteria.exclude_terms || criteria.author ||
      criteria.channel || criteria.attachment_name || criteria.message_ref || criteria.sent_from || criteria.sent_through);
  }

  function setDiscordArchive(archive, source = null,
    { keepQuery = false, messageId = null, keepDiscrubZip = false } = {}) {
    if (!keepDiscrubZip) {
      setDiscrubZip(null);
    }
    discordArchive = archive;
    discordHistory = archive && discordHistoryCoverage(archive);
    discordArchiveSource = source;
    discordSavedSearch = null;
    discordArchiveMessageId = messageId;
    if (!keepQuery) {
      clearDiscordSearchFields();
    }
    el("discord-archive-consent").checked = false;
    el("discord-archive-consent").disabled = false;
    el("discord-archive-export").open = false;
    el("discord-archive-remove").open = false;
    renderDiscordArchive();
  }

  function discordArchiveIsOpen(archive) {
    return state.unlocked && discordArchive === archive &&
      !el("modal-discord-archive").classList.contains("hidden");
  }

  // Keep sub-millisecond precision and normalize offsets. Date.parse alone
  // would merge distinct edits and assign a local zone to ambiguous times.
  function discordEditInstant(raw) {
    const match = /^(\d{4}-\d{2}-\d{2})T([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/.exec(raw);
    if (!match) return null;
    const [, day, hour, minute, second, fraction, zone] = match;
    const instant = Date.parse(day + "T" + hour + ":" + minute + ":" + second + zone);
    if (!Number.isFinite(instant) || new Date(day).toISOString().slice(0, 10) !== day) return null;
    return instant + "/" + (fraction || "").padEnd(9, "0");
  }

  function discordHistoryCoverage(archive) {
    // Compute against the entire selection once, before search, paging or
    // the 50-row display limit. Focused views contain only partial history.
    const ids = new Set(archive.entries.map(({ id }) => id));
    const conflicts = new Set();
    const missing = new Set();
    let edited = 0;
    for (const message of archive.entries) {
      const byTime = new Map();
      let invalidTime = false;
      let reportedEdit = false;
      let differentText = false;
      for (const version of [message, ...(message.previous_versions || [])]) {
        const ref = version.reference;
        const target = discordSourceId(ref?.messageId);
        if (!archive.focused_message && target && !ids.has(target) &&
            (ref.guildId ?? archive.guild_id) === archive.guild_id &&
            (ref.channelId ?? archive.channel_id) === archive.channel_id) {
          missing.add(target);
        }
        // A reported edit can explain a change from the original text.
        // Author labels, URL changes and duplicate imports are not votes.
        const time = version.edited_at ? discordEditInstant(version.edited_at) : "original";
        if (time === null) invalidTime = true;
        else if (time !== "original") reportedEdit = true;
        if (version.text !== message.text) differentText = true;
        if (byTime.has(time) && byTime.get(time) !== version.text) conflicts.add(message.id);
        byTime.set(time, version.text);
      }
      if (invalidTime && differentText) conflicts.add(message.id);
      if (reportedEdit) edited += 1;
    }
    const notes = [archive.focused_message ? "Partial view · reply gaps unknown" : "Unconfirmed history"];
    if (edited) notes.push(edited + " with reported edits");
    if (conflicts.size) notes.push(conflicts.size + " with conflicting text");
    if (missing.size) notes.push(missing.size + (missing.size === 1 ? " reply target missing here" : " reply targets missing here") +
      " (deletion unknown)");
    if (archive.entries.some((entry) => entry.previous_versions?.length)) {
      notes.push("Import order cannot prove edit order. Copies add no independent witnesses.");
    }
    return { ids, conflicts, summary: notes.join(" · ") };
  }

  function discordReplyControl(archive, message) {
    const ids = [archive.guild_id, archive.channel_id, message.id].map(discordSourceId);
    if (message.source_removed || ids.includes(null)) return null;
    const url = "https://discord.com/channels/" + ids.join("/");
    const details = makeEl("details");
    details.appendChild(makeEl("summary", "", "Reply in Discord"));
    details.appendChild(makeEl("p", "muted-note",
      "Opening the link shares the server, channel and message IDs and your connection with Discord. Your clipboard may sync. Reply only with your own account and current permission to post."));
    const status = makeEl("p", "muted-note");
    status.setAttribute("role", "status");
    details.appendChild(status);
    const actions = makeEl("div");
    details.appendChild(actions);
    let request;
    const close = () => {
      if (closeDiscordReply !== close) return;
      closeDiscordReply = null;
      request.abort();
      if (manualCodeCopy?.button && actions.contains(manualCodeCopy.button)) clearManualCodeCopy();
      actions.replaceChildren();
      details.open = false;
    };
    details.addEventListener("toggle", async () => {
      if (!details.open) return close();
      if (!details.isConnected || !discordArchiveIsOpen(archive) || document.hidden) return;
      closeDiscordReply?.();
      closeDiscordReply = close;
      request = new AbortController();
      const { signal } = request;
      const current = () => !signal.aborted && details.isConnected && details.open && !document.hidden &&
        discordArchiveIsOpen(archive) && discordArchiveSource === null && !discordSavedSearch;
      status.textContent = "Checking the saved message in this vault…";
      try {
        const saved = await apiRequest("POST", DISCORD_ARCHIVE_API + "/open-message", {
          guild_id: ids[0], channel_id: ids[1], message_id: ids[2], context: 0,
        }, signal);
        if (!current()) return;
        const row = saved?.entries?.[0];
        if (saved?.guild_id !== ids[0] || saved.channel_id !== ids[1] ||
            saved.focused_message?.message_id !== ids[2] || !Array.isArray(saved.entries) ||
            saved.entries.length !== 1 || row?.id !== ids[2] ||
            (row.source_removed !== undefined && row.source_removed !== false)) {
          status.textContent = "The saved message changed or a removal was reported. Reopen the channel.";
          return;
        }
      } catch (_err) {
        if (current()) status.textContent = "Could not confirm the saved message. Reopen the saved channel and try again.";
        return;
      }
      status.textContent = "Checked locally. Only Discord can confirm your access.";
      const addAction = (label, action) => {
        const button = makeEl("button", "btn btn-xs btn-secondary", label);
        button.type = "button";
        button.addEventListener("click", () => {
          if (current() && button.isConnected) return action(button);
        });
        actions.appendChild(button);
      };
      if (!androidWebView) {
        addAction("Open in Discord to reply", () => window.open(url, "_blank", "noopener,noreferrer"));
      }
      addAction("Copy Discord link", (button) => copyCompactCode(button, url, "Discord link", current));
    });
    return details;
  }

  function discordReferenceControl(reference, navigation) {
    const fallback = makeEl("p", "muted-note", "References message " + reference.messageId);
    if (!navigation) {
      return fallback;
    }
    const { archive, messageIds, savedKeys } = navigation;
    const guildId = discordSourceId(reference.guildId ?? archive.guild_id);
    const channelId = discordSourceId(reference.channelId ??
      (guildId === archive.guild_id ? archive.channel_id : null));
    const messageId = discordSourceId(reference.messageId);
    const key = guildId + "/" + channelId;
    const sameChannel = guildId === archive.guild_id && channelId === archive.channel_id;
    const canOpen = sameChannel ? (archive.focused_message || messageIds.has(messageId)) : savedKeys.has(key);
    if (!guildId || !channelId || !messageId || !canOpen) {
      fallback.textContent += " · unavailable in saved archives";
      return fallback;
    }
    const open = makeEl("button", "btn btn-xs btn-secondary", "Open referenced message");
    open.type = "button";
    open.addEventListener("click", () => {
      if (!discordArchiveIsOpen(archive)) {
        return;
      }
      if (!sameChannel || archive.focused_message) {
        return openSavedDiscordArchive(key, messageId, archive);
      }
      discordArchiveLoad += 1;
      discordArchiveMessageId = messageId;
      renderDiscordArchive();
      focusDiscordArchiveMessage();
    });
    return open;
  }

  function focusDiscordArchiveMessage() {
    const rows = el("discord-archive-results").children;
    const row = Array.from(rows).find((entry) => entry.dataset.discordFocus) || rows[0];
    if (row) {
      row.tabIndex = -1;
      row.focus();
    }
  }

  function appendDiscordRemovalNote(row, reported) {
    if (reported === true) {
      row.appendChild(makeEl("p", "muted-note",
        "Source removal reported in the file. This is unverified and does not erase saved copies."));
    }
  }

  function discordMessageRow(message, showVersions = false, navigation = null,
    { skipVersion = null, versionLabel = null, removed = message.source_removed } = {}) {
    const row = makeEl("article");
    if (versionLabel) {
      row.appendChild(makeEl("p", "muted-note", versionLabel));
    }
    row.appendChild(makeEl("strong", "", message.author + " · " + message.timestamp));
    if (message.id && discordHistory?.conflicts.has(message.id)) {
      row.appendChild(makeEl("p", "muted-note", "Conflicting text · edit times cannot explain these differences. Compare the versions below."));
    }
    appendDiscordRemovalNote(row, removed);
    if (message.source_format === "discord_data_package") {
      row.appendChild(makeEl("p", "muted-note", "Discord Data Package"));
    } else if (message.source_format === "discrub_json") {
      row.appendChild(makeEl("p", "muted-note", "Discrub JSON"));
    }
    row.appendChild(makeEl("div", "", message.text || "(No message text)"));
    if (message.edited_at) {
      row.appendChild(makeEl("p", "muted-note", (discordEditInstant(message.edited_at) === null ?
        "Unclear edit time in file · " : "Reported source edit · ") + message.edited_at));
    }
    if (message.reference?.messageId) {
      row.appendChild(discordReferenceControl(message.reference, navigation));
    }
    if (message.attachments?.length) {
      const details = makeEl("details");
      details.appendChild(makeEl("summary", "", "Attachment references"));
      for (const item of message.attachments) {
        details.appendChild(makeEl("p", "code-break", [item.fileName, item.url].filter(Boolean).join(" · ")));
      }
      row.appendChild(details);
    }
    const otherVersions = message.previous_versions?.filter((_version, index) => index !== skipVersion) || [];
    if (otherVersions.length) {
      const details = makeEl("details");
      details.open = showVersions;
      details.appendChild(makeEl("summary", "", "Earlier observed versions"));
      for (const version of otherVersions) {
        details.appendChild(discordMessageRow(version, false, navigation));
      }
      row.appendChild(details);
    }
    return row;
  }

  function discordPreviewSummary(archive, filtered) {
    const extra = archive.entries.reduce((count, entry) => count + (entry.previous_versions?.length || 0), 0);
    const rows = archive.sourceMessageCount;
    const counts = [];
    // Snapshots already group versions and don't record the original input row count.
    if (rows !== undefined) {
      counts.push(rows + (rows === 1 ? " input row" : " input rows"));
    }
    counts.push(extra + (extra === 1 ? " additional version" : " additional versions"));
    if (rows !== undefined) {
      const repeats = rows - archive.entries.length - extra;
      counts.push(repeats + (repeats === 1 ? " repeated row" : " repeated rows"));
    }
    return " · " + counts.join(" · ") + ". Private chats and media files are excluded. " +
      "Missing messages may be outside this export." +
      (filtered ? " Saving includes messages hidden by this filter." : "");
  }

  function renderDiscordArchive() {
    const results = el("discord-archive-results");
    const status = el("discord-archive-status");
    clearDiscordExcerptCopy();
    const excerptActions = el("discord-excerpt-actions");
    excerptActions.replaceChildren();
    excerptActions.classList.add("hidden");
    results.replaceChildren();
    status.textContent = "";
    const criteria = discordSearchRequest();
    el("btn-search-saved-discord").disabled = !state.unlocked || !hasDiscordSearchCriteria(criteria) ||
      Boolean(discordSavedSearch?.busy);
    const { before, next_cursor: next, busy } = discordSavedSearch || {};
    el("discord-search-pages").classList.toggle("hidden", !state.unlocked || !(before || next));
    el("btn-discord-newest-matches").disabled = !before || busy;
    el("btn-discord-older-matches").disabled = !next || busy;
    el("discord-archive-save").classList.toggle("hidden", discordArchiveSource === null || Boolean(discordSavedSearch));
    const consent = el("discord-archive-consent");
    el("btn-save-discord-archive").disabled = !consent.checked || consent.disabled;
    const showSavedChannelActions = Boolean(state.unlocked && discordArchive?.guild_id &&
      discordArchiveSource === null && !discordSavedSearch);
    el("btn-show-discord-channel").classList.toggle("hidden", !showSavedChannelActions || !discordArchiveMessageId);
    const focused = discordArchive?.focused_message;
    const showingContext = Boolean(discordArchiveMessageId && focused?.context);
    const contextButton = el("btn-show-discord-context");
    contextButton.classList.toggle("hidden", !showSavedChannelActions || !discordArchiveMessageId ||
      !focused?.context_limit || (!showingContext && focused.channel_message_count <= 1));
    contextButton.textContent = showingContext ? "Show only this message" : "Show nearby messages";
    const parent = el("btn-open-discord-parent");
    parent.classList.add("hidden");
    el("discord-archive-export").classList.toggle("hidden", !showSavedChannelActions);
    if (androidWebView && showSavedChannelActions) {
      el("btn-export-discord-archive").textContent = "Save channel JSON in Android";
    }
    el("discord-archive-remove").classList.toggle("hidden", !showSavedChannelActions);
    const canAddDiscrub = Boolean(discordArchive?.channel_type && !discordSavedSearch);
    el("discord-discrub-picker").classList.toggle("hidden", !canAddDiscrub);
    el("discord-discrub-help").textContent = canAddDiscrub
      ? "Choose a ZIP or JSON pages for #" + discordArchive.channel + "." +
        (discordArchiveSource ? " This replaces the unsaved preview. Save it first to keep both." : "") : "";
    if (discordSavedSearch) {
      renderSavedDiscordSearch(status, results, discordSavedSearch);
      return;
    }
    if (!discordArchive) {
      return;
    }
    const terms = criteria.query.toLowerCase().split(/\s+/);
    const entries = discordArchive.entries;
    let navigation = null;
    if (showSavedChannelActions) {
      const savedKeys = new Set(Array.from(el("discord-saved-channel").children, (option) => option.value));
      navigation = { archive: discordArchive, messageIds: discordHistory.ids, savedKeys };
      const parentId = discordSourceId(discordArchive.parent_id);
      const parentKey = discordArchive.guild_id + "/" + parentId;
      if (parentId && parentId !== discordArchive.channel_id && savedKeys.has(parentKey) &&
          ["GuildPublicThread", "GuildNewsThread"].includes(discordArchive.channel_type)) {
        parent.classList.remove("hidden");
      }
    }
    const matches = showingContext ? entries :
      discordArchiveMessageId ? entries.filter((message) => message.id === discordArchiveMessageId) :
      entries.filter((message) => [message, ...(message.previous_versions || [])].some(({ author, text }) => {
        const searchable = (author + " " + text).toLowerCase();
        return terms.every((term) => searchable.includes(term));
      }));
    let first = null;
    let last = null;
    for (const message of entries) {
      const date = /^\d{4}-\d{2}-\d{2}/.exec(message.timestamp)?.[0];
      if (date) {
        first = !first || date < first ? date : first;
        last = !last || date > last ? date : last;
      }
    }
    const dates = first ? " · " + first + " to " + last : "";
    const channelPath = [discordArchive.server, discordArchive.parent, "#" + discordArchive.channel].filter(Boolean);
    const parts = Array.isArray(discordArchiveSource) ? " · " + discordArchiveSource.length + " JSON parts" : "";
    const summary = discordArchive.import_summary;
    const importNote = summary ?
      ` · ${summary.new_messages} new message${summary.new_messages === 1 ? "" : "s"}, ` +
      `${summary.new_versions} additional version${summary.new_versions === 1 ? "" : "s"}, ` +
      `${summary.unchanged_messages} already saved` +
      (summary.new_removal_reports ? ` · ${summary.new_removal_reports} new removal report` +
        (summary.new_removal_reports === 1 ? "" : "s") : "") +
      (summary.erased_messages_skipped ? ` · ${summary.erased_messages_skipped} previously erased` : "") +
      (Number.isSafeInteger(summary.resumed_observations) ? ` · Resumed ${summary.resumed_observations} observation` +
        (summary.resumed_observations === 1 ? "" : "s") : "") : "";
    status.textContent = channelPath.join(" / ") + dates + parts + " · " +
      (showingContext ? "Showing " + matches.length + " saved messages around the selection" :
        discordArchiveMessageId && !matches.length ? "Message is no longer in this saved channel." :
        matches.length + " of " + (focused?.channel_message_count ?? entries.length) +
        " messages" + (matches.length > 50 ? " · showing 50" : "")) +
      (discordArchiveSource ? discordPreviewSummary(discordArchive, matches.length < entries.length) : importNote) +
      " · " + discordHistory.summary;
    for (const message of matches.slice(-50).reverse()) {
      const anchor = message.id === discordArchiveMessageId;
      const index = anchor ? focused?.matched_previous_index : null;
      const earlier = Number.isInteger(index) ? message.previous_versions?.[index] : null;
      if (earlier) {
        const earlierRow = discordMessageRow(earlier, false, navigation, {
          versionLabel: "Matched earlier observed version", removed: message.source_removed,
        });
        earlierRow.dataset.discordFocus = "true";
        results.appendChild(earlierRow);
      }
      const row = discordMessageRow(message, anchor, navigation, {
        skipVersion: index, versionLabel: earlier ? "Latest observed version" :
          showingContext && anchor ? "Selected message" : null,
      });
      if (anchor && !earlier) {
        row.dataset.discordFocus = "true";
      }
      if (showSavedChannelActions) {
        const reply = discordReplyControl(discordArchive, message);
        if (reply) row.appendChild(reply);
        row.appendChild(discordMessageErasureControl(discordArchive, message.id));
      }
      results.appendChild(row);
    }
  }

  function renderSavedDiscordSearch(status, results, search) {
    if (!search.hits) {
      status.textContent = search.note;
      return;
    }
    const matchLabel = search.total === 1 ? "match" : "matches";
    const channelLabel = search.channels_searched === 1 ? "channel" : "channels";
    status.textContent = search.note ||
      `${search.total} ${matchLabel} across ${search.channels_searched} saved ${channelLabel}` +
      (search.before || search.next_cursor ? ` · ${search.hits.length} on this page` : "");
    const canSelect = state.unlocked && !search.busy && !search.note && search.hits.length > 0;
    const selected = new Set();
    const copy = makeEl("button", "btn btn-sm btn-secondary", "Copy selected excerpts as JSON");
    copy.type = "button";
    copy.disabled = true;
    for (const hit of search.hits) {
      const row = makeEl("article");
      row.appendChild(makeEl("strong", "", hit.channel_label));
      row.appendChild(makeEl("p", "muted-note", hit.author + " · " + hit.timestamp +
        (hit.previous_version ? " · Earlier observed version" : "")));
      appendDiscordRemovalNote(row, hit.source_removed);
      row.appendChild(makeEl("div", "", hit.excerpt || "(No message text)"));
      if (hit.attachment_file_name) {
        row.appendChild(makeEl("p", "code-break", hit.attachment_file_name));
      }
      const open = makeEl("button", "btn btn-xs btn-secondary", "Open message");
      open.type = "button";
      open.addEventListener("click", () => openSavedDiscordArchive(
        hit.guild_id + "/" + hit.channel_id, hit.message_id, null, { observationId: hit.observation_id }));
      row.appendChild(open);
      if (canSelect) {
        const label = makeEl("label", "inline-row");
        const checkbox = makeEl("input");
        checkbox.type = "checkbox";
        checkbox.addEventListener("change", () => {
          clearDiscordExcerptCopy();
          if (checkbox.checked) {
            selected.add(hit);
          } else {
            selected.delete(hit);
          }
          copy.disabled = selected.size === 0;
        });
        label.appendChild(checkbox);
        label.appendChild(makeEl("span", "", "Select excerpt"));
        row.appendChild(label);
      }
      results.appendChild(row);
    }
    if (canSelect) {
      const actions = el("discord-excerpt-actions");
      copy.addEventListener("click", () => {
        if (!state.unlocked || discordSavedSearch !== search || !actions.contains(copy) || copy.disabled ||
            el("modal-discord-archive").classList.contains("hidden")) {
          return;
        }
        const excerpts = search.hits.filter((hit) => selected.has(hit)).map(({
          guild_id, channel_id, message_id, observation_id, channel_label,
          author, timestamp, excerpt, previous_version, source_removed,
        }) => ({
          guild_id, channel_id, message_id, observation_id, channel_label,
          author, timestamp, excerpt, previous_version, source_removed: source_removed === true || undefined,
        }));
        return copyCompactCode(copy, JSON.stringify({
          format: "wobbegong.discord-search-excerpts",
          version: 1,
          excerpts,
        }), "archive excerpts");
      });
      actions.appendChild(copy);
      actions.classList.remove("hidden");
    }
  }

  function clearDiscordExcerptCopy() {
    closeDiscordReply?.();
    const button = manualCodeCopy?.button;
    if (button && el("discord-excerpt-actions").contains(button)) {
      clearManualCodeCopy();
    }
  }

  async function searchSavedDiscordArchives(before = null) {
    const criteria = discordSearchRequest();
    if (!state.unlocked || !hasDiscordSearchCriteria(criteria) || discordSavedSearch?.busy) {
      return;
    }
    if (criteria.sent_from && criteria.sent_through && criteria.sent_from > criteria.sent_through) {
      el("discord-archive-status").textContent = "The starting date must be on or before the ending date.";
      return;
    }
    const load = ++discordArchiveLoad;
    const paging = Boolean(before || discordSavedSearch?.before);
    const search = { ...discordSavedSearch, busy: true, note: "Searching saved channels…" };
    discordSavedSearch = search;
    renderDiscordArchive();
    try {
      const request = before ? { ...criteria, before } : criteria;
      Object.assign(search, await apiRequest("POST", DISCORD_ARCHIVE_API + "/search", request), { before, note: "" });
    } catch (err) {
      search.note = err.status === 409 ? "Saved channels changed or a search is already running. Search again." :
        err.status === 400 && criteria.message_ref ? "Check the Discord server message link or ID and the other filters." :
        err.status === 400 ? "Check the filters. Search and exclusion fields each allow up to 12 terms in 200 characters." :
        "Could not search saved channels.";
    } finally {
      search.busy = false;
      if (state.unlocked && load === discordArchiveLoad && discordSavedSearch === search) {
        renderDiscordArchive();
        if (paging && !search.note && !el("modal-discord-archive").classList.contains("hidden")) {
          el("discord-archive-status").focus();
        }
      }
    }
  }

  async function inspectDiscordChannelFiles(files, isCurrent) {
    if (files.length > MAX_DISCORD_EXPORT_PARTS ||
        files.reduce((bytes, file) => bytes + file.size, 0) > MAX_DISCORD_BUNDLE_BYTES) {
      throw new Error("Choose up to 64 JSON files totaling up to 64 MiB.");
    }
    const channels = new Map();
    let skipped = 0;
    for (const file of files) {
      if (!isCurrent()) {
        return null;
      }
      let parsed;
      if (file.size <= MAX_DISCORD_ARCHIVE_BYTES) {
        try {
          parsed = JSON.parse(await file.text());
        } catch (_err) {
          // A damaged or unrelated file must not hide the eligible channels.
        }
      }
      if (!isCurrent()) {
        return null;
      }
      if (parsed?.format === DISCORD_SNAPSHOT_FORMAT) {
        throw new Error("Choose one Wobbegong channel export on its own.");
      }
      if (!isDiscordServerChannelExport(parsed) ||
          (parsed.wobbegong_source !== undefined && parsed.wobbegong_source !== "channel_json")) {
        skipped += 1;
        continue;
      }
      const { guild, channel } = parsed;
      const key = guild.id + "/" + channel.id;
      const group = channels.get(key);
      if (group) {
        if (group.channel.type !== channel.type) {
          throw new Error("JSON parts disagree on the type of a Discord server channel.");
        }
        group.files.push(file);
      } else {
        channels.set(key, {
          guild: { id: guild.id, name: typeof guild.name === "string" ? guild.name.slice(0, 100) : undefined },
          channel: { id: channel.id, type: channel.type,
            name: typeof channel.name === "string" ? channel.name.slice(0, 100) : undefined },
          files: [file],
        });
      }
    }
    return { kind: "channels", channels, skipped };
  }

  async function readDiscordChannelFiles(files, isCurrent, selected = null) {
    const split = files.length > 1;
    const collectParts = split || selected !== null;
    if (split && files.reduce((bytes, file) => bytes + file.size, 0) > MAX_DISCORD_ARCHIVE_BYTES) {
      throw new Error("Choose JSON parts totaling up to 16 MiB per channel.");
    }
    if (!split && files[0].size > MAX_DISCORD_SNAPSHOT_FILE_BYTES) {
      throw new Error("Choose a Discord JSON file up to 16 MiB or a Wobbegong export up to 64 MiB.");
    }
    const rawParts = [];
    const entries = [];
    let preview = null;
    let messageCount = 0;
    for (const file of files) {
      const raw = await file.text();
      if (!isCurrent()) {
        return null;
      }
      const parsed = JSON.parse(raw);
      if (parsed?.format === DISCORD_SNAPSHOT_FORMAT && !split && !selected) {
        const archive = parseDiscordSnapshot(parsed);
        return { archive, source: { format: DISCORD_SNAPSHOT_FORMAT, version: 1, archive } };
      }
      if (file.size > MAX_DISCORD_ARCHIVE_BYTES) {
        throw new Error("Choose a Discord JSON file up to 16 MiB.");
      }
      const part = parseDiscordArchive(parsed, collectParts);
      preview ??= part;
      const guildId = selected?.guild.id ?? preview.guild_id;
      const channelId = selected?.channel.id ?? preview.channel_id;
      const type = selected?.channel.type ?? preview.channel_type;
      if (guildId !== part.guild_id || channelId !== part.channel_id || type !== part.channel_type) {
        throw new Error("JSON parts must belong to the selected Discord server channel.");
      }
      if (preview.parent_id && part.parent_id && preview.parent_id !== part.parent_id) {
        throw new Error("These files disagree about the parent channel or category. Review the exports separately.");
      }
      preview.parent_id ??= part.parent_id;
      preview.parent ||= part.parent;
      messageCount += part.sourceMessageCount;
      if (messageCount > MAX_DISCORD_MESSAGES) {
        throw new Error("Choose JSON parts with at most 20,000 total messages.");
      }
      rawParts.push(raw);
      if (collectParts) {
        entries.push(...part.entries);
      }
    }
    if (collectParts) {
      preview.sourceMessageCount = messageCount;
      preview.entries = groupDiscordPreviewVersions(entries);
    }
    return { archive: preview, source: split ? rawParts : rawParts[0] };
  }

  async function openDiscordArchive(files) {
    if (!files.length || !state.unlocked) {
      return;
    }
    const load = ++discordArchiveLoad;
    setDiscordBundle(null);
    setDiscordArchive(null);
    const [first] = files;
    const isZip = files.length === 1 && /\.zip$/i.test(first.name || "");
    const isCurrent = () => load === discordArchiveLoad && state.unlocked;
    const status = el("discord-archive-status");
    try {
      if (isZip || files.length > 1) {
        if (!isZip && files.some((file) => /\.zip$/i.test(file.name || ""))) {
          throw new Error("Choose a single ZIP or select JSON files.");
        }
        status.textContent = "Finding server channels in the selected files…";
        let bundle = isZip ? await inspectDiscordPackage(first, isCurrent) : null;
        if (isZip && !bundle && isCurrent()) {
          const entries = await selectDiscordZipEntries(first, discordChannelZipEntry);
          files = Array.from(entries.values(), (entry) => ({
            size: entry.size,
            text: () => readDiscordZipEntry(first, entry, MAX_DISCORD_ARCHIVE_BYTES),
          }));
        }
        bundle ??= isCurrent() ? await inspectDiscordChannelFiles(files, isCurrent) : null;
        if (!bundle || !isCurrent()) {
          return;
        }
        if (!bundle.channels.size) {
          status.textContent = "No supported server channels were found." + discordSkippedNote(bundle);
          return;
        }
        if (isZip || bundle.channels.size > 1 || bundle.skipped) {
          setDiscordBundle(bundle);
          status.textContent = "Choose a server channel to preview.";
          return;
        }
      }
      const selected = await readDiscordChannelFiles(files, isCurrent);
      if (selected && isCurrent()) {
        setDiscordArchive(selected.archive, selected.source);
      }
    } catch (err) {
      if (isCurrent()) {
        clearDiscordArchive();
        status.textContent = err instanceof SyntaxError
          ? (isZip ? "The Discord ZIP has invalid channel data." : "A selected file is not valid JSON.") : err.message;
      }
    }
  }

  function discordSkippedNote(bundle) {
    if (!bundle?.skipped) {
      return "";
    }
    const noun = bundle.kind === "package" ? "channel transcript" : "unsupported file";
    return " " + bundle.skipped + " " + noun + (bundle.skipped === 1 ? " was skipped." : "s were skipped.");
  }

  function setDiscordBundle(bundle) {
    discordBundle = bundle;
    el("discord-package-picker").classList.toggle("hidden", !bundle);
    const isPackage = bundle?.kind === "package";
    el("discord-package-label").textContent = isPackage
      ? "Server channel in the Discord package" : "Server channel in this export";
    const help = el("discord-package-help");
    help.textContent = ((isPackage ? "Only messages sent by the package owner are included." : "") +
      discordSkippedNote(bundle)).trim();
    help.classList.toggle("hidden", !help.textContent);
    const select = el("discord-package-channel");
    const prompt = makeEl("option", "", "Choose a server channel");
    prompt.value = "";
    select.replaceChildren(prompt);
    for (const [id, { guild, channel, files }] of bundle?.channels || []) {
      const label = `${guild.name || "Discord server " + guild.id} / #${channel.name || channel.id}`;
      const option = makeEl("option", "", label + (files?.length > 1 ? " (" + files.length + " parts)" : ""));
      option.value = id;
      select.appendChild(option);
    }
    select.value = "";
  }

  async function previewDiscordBundleChannel() {
    const bundle = discordBundle;
    const channel = bundle?.channels.get(el("discord-package-channel").value);
    const load = ++discordArchiveLoad;
    const isCurrent = () => load === discordArchiveLoad && state.unlocked;
    setDiscordArchive(null);
    if (!channel || !state.unlocked) {
      return;
    }
    const status = el("discord-archive-status");
    status.textContent = "Reading the selected server channel…";
    try {
      let selected;
      if (bundle.kind === "package") {
        const source = await packageChannelSource(bundle.file, channel);
        if (isCurrent()) {
          selected = { archive: parseDiscordArchive(JSON.parse(source)), source };
        }
      } else {
        selected = await readDiscordChannelFiles(channel.files, isCurrent, channel);
      }
      if (selected && isCurrent()) {
        setDiscordArchive(selected.archive, selected.source);
      }
    } catch (err) {
      if (isCurrent()) {
        status.textContent = err instanceof SyntaxError ? "The selected transcript is not valid JSON." : err.message;
      }
    }
  }

  function setSavedDiscordChannels(channels, usage) {
    const select = el("discord-saved-channel");
    const filter = el("discord-search-channel");
    const quota = el("discord-archive-usage");
    quota.textContent = usage ? `${formatByteSize(usage.used_bytes)} of ${formatByteSize(usage.quota_bytes)} used · ` +
      `${usage.channels_used} of ${usage.channel_limit} saved channels` : "";
    quota.classList.toggle("hidden", !usage);
    const previousFilter = filter.value;
    select.replaceChildren();
    filter.replaceChildren();
    const selectPrompt = makeEl("option", "", channels.length ? "Choose a saved channel" : "No saved channels");
    selectPrompt.value = "";
    select.appendChild(selectPrompt);
    const all = makeEl("option", "", "All saved channels");
    all.value = "";
    filter.appendChild(all);
    for (const channel of channels) {
      const option = makeEl("option", "", channel.label);
      option.value = channel.guild_id + "/" + channel.channel_id;
      select.appendChild(option);
      const filterOption = makeEl("option", "", channel.label);
      filterOption.value = option.value;
      filter.appendChild(filterOption);
    }
    select.value = "";
    filter.value = Array.from(filter.children).some((option) => option.value === previousFilter) ? previousFilter : "";
    el("btn-open-saved-discord").disabled = true;
    if (discordArchive && !el("modal-discord-archive").classList.contains("hidden")) {
      renderDiscordArchive();
    }
  }

  function discordArchiveKey(archive) {
    return archive?.guild_id && archive?.channel_id ? archive.guild_id + "/" + archive.channel_id : null;
  }

  function handleSavedDiscordChange(key, changeId) {
    const known = Number.isSafeInteger(changeId) && changeId > 0;
    // Our import event can arrive before or after its HTTP response.
    const saving = discordArchiveSave;
    if (saving?.key === key && saving.load === discordArchiveLoad) {
      saving.latest = known ? Math.max(saving.latest, changeId) : Infinity;
    }
    if (known && discordArchiveSource === null && discordArchiveKey(discordArchive) === key &&
        discordArchive.change_id === changeId) return;
    discardSavedDiscordViews(key, "A saved channel changed. Reopen the channel or search again.");
  }

  function discardSavedDiscordViews(key, notice = "A saved channel was removed from this vault.") {
    const reading = discordArchiveRead?.key === key;
    if (reading) {
      discordArchiveRead = null;
    }
    if (discordArchiveSource === null && discordArchiveKey(discordArchive) === key) {
      setDiscordArchive(null, null, { keepQuery: true });
    } else if (discordSavedSearch) {
      discordSavedSearch = null;
      renderDiscordArchive();
    } else if (!reading) {
      return;
    }
    el("discord-archive-status").textContent = notice;
  }

  function handleSavedDiscordRemoval(key) {
    if (discordArchiveSave?.key === key) discordArchiveSave.latest = Infinity;
    discardSavedDiscordViews(key);
    return refreshSavedDiscordChannels();
  }

  function discardErasedDiscordMessage(key, messageId) {
    const pendingRead = discordArchiveRead?.key === key;
    const openChannel = discordArchiveKey(discordArchive) === key;
    if (pendingRead) {
      discordArchiveRead = null;
    }
    if (pendingRead || openChannel) {
      // Ignore any pre-erasure read, import response, or export of this channel.
      discordArchiveLoad += 1;
    }
    if (openChannel && discordArchive.entries.some((message) => message.id === messageId)) {
      const entries = discordArchive.entries.filter((message) => message.id !== messageId);
      const archive = discordArchiveSource !== null || discordArchiveMessageId === messageId
        ? null : { ...discordArchive, entries };
      const anchor = archive?.focused_message?.context ? discordArchiveMessageId : null;
      setDiscordArchive(archive, null, { keepQuery: true, messageId: anchor });
    } else if (discordSavedSearch) {
      discordSavedSearch = null;
      renderDiscordArchive();
    } else {
      return;
    }
    el("discord-archive-status").textContent = "A saved message was erased from this vault.";
  }

  function clearStaleSavedDiscordView() {
    if (discordArchiveSave) discordArchiveSave.latest = Infinity;
    const hasSavedView = discordSavedSearch || (discordArchive && discordArchiveSource === null);
    if (!discordArchiveRead && !hasSavedView) {
      return;
    }
    discordArchiveRead = null;
    discordArchiveLoad += 1;
    if (hasSavedView) {
      setDiscordArchive(null, null, { keepQuery: true });
      el("discord-archive-status").textContent = "Reopen the saved channel or search again after reconnecting.";
    }
  }

  function discordMessageErasureControl(archive, messageId) {
    const details = makeEl("details");
    details.appendChild(makeEl("summary", "", "Erase saved message"));
    details.appendChild(makeEl("p", "muted-note",
      "Remove this message and its earlier versions from this vault. Future imports skip it. Previously exported files keep their copies."));
    const button = makeEl("button", "btn btn-sm btn-danger-outline", "Erase all saved versions");
    button.type = "button";
    button.addEventListener("click", async () => {
      if (!discordArchiveIsOpen(archive) || discordArchiveSource !== null || button.disabled) {
        return;
      }
      const session = state.mediaSession;
      const key = discordArchiveKey(archive);
      button.disabled = true;
      try {
        await apiRequest("POST", DISCORD_ARCHIVE_API + "/" + key + "/messages/" +
          encodeURIComponent(messageId) + "/erase", { authorized_to_erase: true });
        if (state.unlocked && state.mediaSession === session) {
          discardErasedDiscordMessage(key, messageId);
          showToast("Message erased from this vault.", "success");
          await refreshSavedDiscordChannels();
        }
      } catch (_err) {
        if (state.unlocked && state.mediaSession === session) {
          showToast("Could not erase this saved message.", "error");
        }
      } finally {
        button.disabled = false;
      }
    });
    details.appendChild(button);
    return details;
  }

  async function refreshSavedDiscordChannels() {
    const session = state.mediaSession;
    const request = ++discordSavedChannelsLoad;
    const previousKeys = new Set([
      ...Array.from(el("discord-saved-channel").children, (option) => option.value),
      ...(discordSavedSearch?.hits || []).map(discordArchiveKey),
      discordArchiveRead?.key,
      discordArchiveSource === null ? discordArchiveKey(discordArchive) : null,
    ]);
    try {
      const { channels, usage } = await apiRequest("GET", DISCORD_ARCHIVE_API);
      if (state.unlocked && session === state.mediaSession && request === discordSavedChannelsLoad) {
        setSavedDiscordChannels(channels, usage);
        const savedKeys = new Set(channels.map(discordArchiveKey));
        for (const key of previousKeys) {
          if (key && !savedKeys.has(key)) {
            discardSavedDiscordViews(key);
          }
        }
      }
    } catch (_err) {
      if (state.unlocked && session === state.mediaSession && request === discordSavedChannelsLoad) {
        setSavedDiscordChannels([]);
        showToast("Could not list saved Discord channels.", "error");
      }
    }
  }

  async function saveDiscordArchive() {
    const consent = el("discord-archive-consent");
    const button = el("btn-save-discord-archive");
    if (!state.unlocked || !discordArchiveSource || !consent.checked || button.disabled) {
      return;
    }
    const load = ++discordArchiveLoad;
    const saving = { key: discordArchiveKey(discordArchive), load, latest: 0 };
    discordArchiveSave = saving;
    consent.disabled = true;
    button.disabled = true;
    let source;
    if (typeof discordArchiveSource === "string") {
      source = { source_json: discordArchiveSource };
    } else if (Array.isArray(discordArchiveSource)) {
      source = { source_parts: discordArchiveSource };
    } else {
      source = { snapshot: discordArchiveSource };
    }
    try {
      const saved = await apiRequest("POST", DISCORD_ARCHIVE_API, {
        ...source,
        authorized_to_retain: true,
        include_change_id: true,
      });
      if (state.unlocked && load === discordArchiveLoad) {
        const stale = saving.latest && (!Number.isSafeInteger(saved.change_id) || saved.change_id < saving.latest);
        setDiscordArchive(stale ? null : saved, null, { keepQuery: true });
        if (stale) el("discord-archive-status").textContent = "Saved. Reopen the channel to see its current contents.";
        await refreshSavedDiscordChannels();
      }
    } catch (err) {
      if (state.unlocked && load === discordArchiveLoad) {
        consent.disabled = false;
        button.disabled = !consent.checked;
        showToast(err.code === "archive_storage_full" ? "Archive storage is full. Remove a saved channel and retry." :
          err.status === 413 ? "This channel archive is too large to save." :
          err.status === 409 ? "Check the saved channel type, thread parent and message version limit before retrying." :
          "Could not save this archive.", "error");
      }
    } finally {
      if (discordArchiveSave === saving) discordArchiveSave = null;
    }
  }

  async function openSavedDiscordArchive(key, messageId = null, fromArchive = null,
    { observationId = null, context = 0, keepQuery = !fromArchive } = {}) {
    if (!state.unlocked || !key || (fromArchive && !discordArchiveIsOpen(fromArchive))) {
      return;
    }
    const load = ++discordArchiveLoad;
    const read = { key };
    discordArchiveRead = read;
    const isCurrent = () => discordArchiveRead === read && load === discordArchiveLoad &&
      discordArchiveIsOpen(fromArchive ?? discordArchive);
    if (!messageId && !fromArchive) {
      clearDiscordSearchFields();
      renderDiscordArchive();
    }
    try {
      const [guildId, channelId] = key.split("/");
      const saved = messageId ? await apiRequest("POST", DISCORD_ARCHIVE_API + "/open-message", {
        guild_id: guildId, channel_id: channelId, message_id: messageId, observation_id: observationId,
        context,
      }) : await apiRequest("GET", DISCORD_ARCHIVE_API + "/" + key);
      if (isCurrent()) {
        setDiscordArchive(saved, null, { keepQuery, messageId });
        if (messageId) {
          focusDiscordArchiveMessage();
        } else if (fromArchive) {
          el("discord-archive-query").focus();
        }
      }
    } catch (err) {
      if (isCurrent()) {
        if (err.code === "local_request_busy") {
          showToast(err.message, "info");
        } else if (messageId && err.status === 404) {
          showToast(fromArchive ? "The referenced message is unavailable in that saved channel." :
            "This search match is no longer saved. Search again.", "info");
        } else {
          showToast("Could not open this saved archive.", "error");
        }
      }
    } finally {
      if (discordArchiveRead === read) {
        discordArchiveRead = null;
      }
    }
  }

  function downloadJsonFile(data, filename) {
    const link = makeEl("a", "hidden");
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2) + "\n"],
      { type: "application/json" }));
    try {
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
    } finally {
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
  }

  async function exportSavedDiscordArchive() {
    const button = el("btn-export-discord-archive");
    const channel = discordArchive;
    if (!state.unlocked || !channel?.guild_id || discordArchiveSource !== null ||
        discordSavedSearch || button.disabled) {
      return;
    }
    const key = channel.guild_id + "/" + channel.channel_id;
    if (androidWebView) {
      window.location.assign("/android/archive-export/" + key);
      return;
    }
    const load = discordArchiveLoad;
    const isCurrent = () => state.unlocked && load === discordArchiveLoad &&
      discordArchive === channel && !el("modal-discord-archive").classList.contains("hidden");
    button.disabled = true;
    try {
      const saved = await apiRequest("GET", DISCORD_ARCHIVE_API + "/" + key);
      if (!isCurrent()) {
        return;
      }
      const archive = { format: DISCORD_SNAPSHOT_FORMAT, version: 1, archive: saved };
      downloadJsonFile(archive, "wobbegong-discord-" + saved.guild_id + "-" + saved.channel_id + ".json");
    } catch (err) {
      if (isCurrent()) {
        const busy = err.code === "local_request_busy";
        showToast(busy ? err.message : "Could not export this saved channel.", busy ? "info" : "error");
      }
    } finally {
      button.disabled = false;
    }
  }

  async function deleteSavedDiscordArchive() {
    const key = discordArchiveKey(discordArchive);
    const button = el("btn-remove-discord-archive");
    if (!state.unlocked || !key || discordArchiveSource !== null || discordSavedSearch || button.disabled) {
      return;
    }
    const session = state.mediaSession;
    button.disabled = true;
    try {
      await apiRequest("POST", DISCORD_ARCHIVE_API + "/" + key + "/delete", {});
      if (state.unlocked && session === state.mediaSession) {
        await handleSavedDiscordRemoval(key);
      }
    } catch (_err) {
      if (state.unlocked && session === state.mediaSession) {
        showToast("Could not remove this saved archive.", "error");
      }
    } finally {
      button.disabled = false;
    }
  }

  function collectSearchResults(rawQuery, contactId = "") {
    const q = String(rawQuery || "").trim().toLowerCase();
    const results = [];

    for (const c of state.contacts) {
      const hay = (c.alias + " " + c.contact_id).toLowerCase();
      if (!q || hay.indexOf(q) !== -1) {
        results.push({
          kind: "contact",
          badge: "DM",
          title: "@" + c.alias,
          snippet: shortId(c.contact_id) + choose(c.verified, " · Verified Shield", " · Unverified"),
          contactId: c.contact_id,
        });
      }
    }

    for (const s of state.spaces) {
      if (!q || (s.name + " " + s.space_id).toLowerCase().indexOf(q) !== -1) {
        results.push({
          kind: "space",
          badge: "SPACE",
          title: s.name,
          snippet: "Epoch #" + s.epoch + " · " + s.channels.length + " channels",
          spaceId: s.space_id,
        });
      }
      for (const ch of s.channels) {
        const chHay = (ch.name + " " + s.name + " " + ch.kind).toLowerCase();
        if (!q || chHay.indexOf(q) !== -1) {
          results.push({
            kind: "channel",
            badge: "#" + ch.kind.toUpperCase(),
            title: "#" + ch.name + " — " + s.name,
            snippet: "Encrypted Space channel",
            spaceId: s.space_id,
            channelId: ch.channel_id,
          });
        }
      }
    }

    for (const list of state.messagesByScope.values()) {
      for (const m of list) {
        if (m.deleted || !m.body) {
          continue;
        }
        const author = resolveAuthorLabel(m.sender_id, m.sender_alias);
        const hay = (m.body + " " + author).toLowerCase();
        if (!q || hay.indexOf(q) !== -1) {
          results.push({
            kind: "message",
            badge: choose(m.scope_kind === "dm", "DM MSG", "CH MSG"),
            title: author + " · " + formatTimestamp(m.created_at_ms),
            snippet: m.body.slice(0, 110),
            scopeKind: m.scope_kind,
            scopeId: m.scope_id,
            messageId: m.message_id,
            threadRootId: m.thread_root_id || null,
          });
        }
      }
    }

    const scoped = contactId ? results.filter((item) => item.scopeKind === "dm" && item.scopeId === contactId) : results;
    return scoped.slice(0, 32);
  }

  async function jumpToSearchResult(item) {
    if (!item || dmRemoved(item.contactId) || (item.scopeKind === "dm" && dmRemoved(item.scopeId))) {
      return;
    }
    closeModals();
    if (item.kind === "contact") {
      await selectDmContact(item.contactId);
      return;
    }
    if (item.kind === "space") {
      showPhonePane("list");
      await selectSpace(item.spaceId);
      return;
    }
    if (item.kind === "channel") {
      state.navMode = "space";
      state.activeSpaceId = item.spaceId;
      renderSpaceRail();
      await selectChannel(item.channelId);
      return;
    }
    if (item.kind === "message") {
      const session = state.mediaSession;
      if (item.scopeKind === "dm") {
        await selectDmContact(item.scopeId, true, item.messageId);
      } else {
        if (item.spaceId && !hasSpaceChannel(item.scopeId)) {
          await refreshSpaces().catch(() => {});
          if (!state.unlocked || state.mediaSession !== session) {
            return;
          }
        }
        const ownerSpace = state.spaces.find((s) =>
          s.channels.some((ch) => ch.channel_id === item.scopeId)
        );
        if (!ownerSpace || (item.spaceId && ownerSpace.space_id !== item.spaceId)) {
          showToast("This channel is no longer available.", "info");
          return;
        }
        state.activeSpaceId = ownerSpace.space_id;
        await selectChannel(item.scopeId);
      }
      const scope = currentScope();
      if (!state.unlocked || state.mediaSession !== session ||
          scope?.kind !== item.scopeKind || scope.id !== item.scopeId) {
        return;
      }
      if (scope.kind === "dm" && (state.dmHistory?.anchor !== item.messageId ||
          !state.dmHistory.messageIds.has(item.messageId))) {
        return;
      }
      focusTimelineMessage(item.messageId, item);
    }
  }

  function focusTimelineMessage(messageId, { threadRootId, attachmentIndex } = {}) {
    state.highlightedMessageId = messageId;
    if (threadRootId) {
      openThread(threadRootId);
    }
    renderTimeline();
    const list = el(threadRootId ? "thread-replies-list" : "message-timeline");
    const findCard = () => Array.from(list.children).find((card) => card.dataset.messageId === messageId);
    const domCard = findCard();
    let destination = domCard;
    if (Number.isInteger(attachmentIndex)) {
      const attachments = Array.from(domCard?.children || []).find((part) => part.classList.contains("msg-attachments"));
      const attachment = attachments?.children[attachmentIndex];
      if (attachment) {
        destination = attachment;
      } else {
        showToast("This attachment is no longer available in the conversation.", "info");
      }
    }
    if (destination) {
      destination.tabIndex = -1;
      destination.focus({ preventScroll: true });
      destination.scrollIntoView?.({ block: "center" });
    }
    window.setTimeout(() => {
      if (state.highlightedMessageId === messageId) {
        state.highlightedMessageId = null;
        findCard()?.classList.remove("msg-highlight-flash");
      }
    }, 2200);
  }

  let timelineSearchRevision = 0;
  let pendingTimelineSearch = null;
  let timelineSearchMatches = [];
  let timelineSearchNext = null;
  let timelineSearchOnOlderPage = false;
  let timelineSearchKind = null;

  function invalidateMessageSearch(changed) {
    const matches = timelineSearchMatches.filter(item => !changed.has(item.messageId));
    if (matches.length === timelineSearchMatches.length && pendingTimelineSearch !== timelineSearchRevision) return;
    timelineSearchRevision += 1;
    resetTimelineSearchPager();
    renderSearchResults(matches, "");
    el("timeline-search-status").textContent = "A message changed. Search again for current results.";
  }

  function clearTimelineSearch() {
    timelineSearchRevision += 1;
    timelineSearchMatches = [];
    el("search-query-input").value = "";
    el("search-results-list").replaceChildren();
    el("timeline-search-status").textContent = "";
    const all = makeEl("option", "", "All DM conversations");
    all.value = "";
    el("search-dm-contact").replaceChildren(all);
    el("search-dm-contact").value = "";
    resetTimelineSearchPager();
  }

  function resetTimelineSearchPager() {
    timelineSearchNext = null;
    timelineSearchOnOlderPage = false;
    timelineSearchKind = null;
    renderTimelineSearchControls();
  }

  function activeSearchSpace() {
    return state.navMode === "space" ? state.spaces.find((space) => space.space_id === state.activeSpaceId) : null;
  }

  function renderTimelineSearchControls(busy = false) {
    const hasQuery = Boolean(el("search-query-input").value.trim());
    el("btn-search-saved-dms").disabled = busy || !hasQuery;
    el("btn-search-dm-attachments").disabled = busy;
    const channel = el("btn-search-saved-channel");
    const canSearchChannel = currentScope()?.kind === "channel" && hasSpaceChannel(state.activeChannelId);
    channel.classList.toggle("hidden", !canSearchChannel);
    channel.disabled = busy || !hasQuery || !canSearchChannel;
    const space = el("btn-search-saved-space");
    const canSearchSpace = Boolean(activeSearchSpace()?.channels.length);
    space.classList.toggle("hidden", !canSearchSpace);
    space.disabled = busy || !hasQuery || !canSearchSpace;
    const older = el("btn-search-dms-older");
    older.classList.toggle("hidden", !timelineSearchNext);
    older.disabled = busy;
    const newest = el("btn-search-dms-newest");
    newest.classList.toggle("hidden", !timelineSearchOnOlderPage);
    newest.disabled = busy;
  }

  function renderSearchResults(matches, emptyMessage = "No matching conversations or messages.") {
    timelineSearchMatches = matches;
    const container = el("search-results-list");
    container.replaceChildren();
    container.scrollTop = 0;
    if (matches.length === 0 && emptyMessage) {
      container.appendChild(makeEl("p", "muted-note", emptyMessage));
    }
    for (const item of matches) {
      const btn = makeEl("button", "search-result-item");
      btn.type = "button";
      const top = makeEl("div", "search-result-top");
      top.appendChild(makeEl("span", "search-result-badge", item.badge));
      top.appendChild(makeEl("span", "search-result-title", item.title));
      btn.appendChild(top);
      btn.appendChild(makeEl("div", "search-result-snippet", item.snippet));
      if (item.scopeKind === "dm") {
        const recipient = makeEl("div", "muted-note");
        btn.appendChild(bindRecipientLabel(recipient, item.scopeId, contact => {
          recipient.textContent = sameNameIdentity(contact) ? "DM with " + recipientName(item.scopeId) : "";
          recipient.classList.toggle("hidden", !recipient.textContent);
        }));
      }
      btn.addEventListener("click", () => {
        if (timelineSearchMatches.includes(item)) return jumpToSearchResult(item);
      });
      container.appendChild(btn);
    }
  }

  function updateTimelineSearch(rawQuery) {
    timelineSearchRevision += 1;
    el("timeline-search-status").textContent = "";
    resetTimelineSearchPager();
    const contact = el("search-dm-contact").value;
    renderSearchResults(collectSearchResults(rawQuery, contact));
  }

  async function readSavedAttachmentMatches(contactId, filename, after) {
    const path = contactId ? "/api/v1/dms/" + encodeURIComponent(contactId) + "/attachments" : "/api/v1/dms/attachments";
    const { entries, next } = await apiRequest(
      "POST", path, { filename: filename || null, after },
    );
    const matches = entries.filter(entry => !dmRemoved(contactId || entry.contact_id)).map((attachment) => ({
      kind: "message",
      badge: "FILE",
      title: attachment.filename || "Attachment",
      snippet: [
        contactId ? null : resolveAuthorLabel(attachment.contact_id),
        attachment.mime,
        formatByteSize(attachment.total_bytes),
      ].filter(Boolean).join(" · "),
      scopeKind: "dm",
      scopeId: contactId || attachment.contact_id,
      messageId: attachment.message_id,
      attachmentIndex: attachment.attachment_index,
    }));
    const count = matches.length;
    return {
      matches, next,
      summary: count ? count + (count === 1 ? " saved attachment." : " saved attachments.") :
        "No matching saved attachments.",
    };
  }

  async function readSavedMessageMatches(contactId, query, before) {
    const { matches, next } = await apiRequest("POST", "/api/v1/dms/search", {
      query, contact_id: contactId || null, before,
    });
    const savedDms = matches.filter(message => !dmRemoved(message.contact_id)).map((message) => ({
      kind: "message",
      badge: "DM MSG",
      title: resolveAuthorLabel(message.sender_id, message.sender_alias) +
        " · " + formatTimestamp(message.created_at_ms),
      snippet: message.excerpt,
      scopeKind: "dm",
      scopeId: message.contact_id,
      messageId: message.message_id,
    }));
    const otherMatches = before || contactId ? [] : collectSearchResults(query).filter((item) => item.scopeKind !== "dm");
    const count = savedDms.length;
    return {
      matches: [...savedDms, ...otherMatches], next,
      summary: count ? count + (count === 1 ? " saved DM match." : " saved DM matches.") :
        "No matching saved DMs.",
    };
  }

  async function readSavedChannelMatches(channelId, query, before, space) {
    const path = "/api/v1/" + (space ? "spaces/" : "channels/") +
      encodeURIComponent(space ? space.space_id : channelId) + "/search";
    const { matches, next } = await apiRequest("POST", path, { query, before });
    const channelNames = new Map(space?.channels.map((channel) => [channel.channel_id, channel.name]));
    const entries = matches.map((message) => ({
      kind: "message",
      badge: space ? channelNames.get(message.channel_id) || "Channel" : "CH MSG",
      title: resolveAuthorLabel(message.sender_id, message.sender_alias) +
        " · " + formatTimestamp(message.created_at_ms),
      snippet: message.excerpt,
      scopeKind: "channel",
      scopeId: space ? message.channel_id : channelId,
      spaceId: space?.space_id,
      messageId: message.message_id,
      threadRootId: message.thread_root_id || null,
    }));
    const label = space ? "Space" : "channel";
    return { matches: entries, next, summary: entries.length
      ? entries.length + " saved " + label + (entries.length === 1 ? " match." : " matches.")
      : "No matching saved " + label + " messages." };
  }

  async function searchSavedTimeline(kind, before = null) {
    const query = el("search-query-input").value.trim();
    const contactId = el("search-dm-contact").value;
    const attachments = kind === "attachments";
    const channel = kind === "channel";
    const space = kind === "space" ? activeSearchSpace() : null;
    const channelId = channel ? state.activeChannelId : null;
    const channelRevision = state.channelRemovalRevisions.get(channelId);
    const button = el(attachments ? "btn-search-dm-attachments" :
      channel ? "btn-search-saved-channel" : kind === "space" ? "btn-search-saved-space" : "btn-search-saved-dms");
    if (!state.unlocked || button.disabled || (!attachments && !query)) {
      return;
    }
    if (timelineSearchKind !== kind) {
      resetTimelineSearchPager();
      renderSearchResults([], "");
    }
    timelineSearchKind = kind;
    const revision = ++timelineSearchRevision;
    pendingTimelineSearch = revision;
    const isLatest = () => state.unlocked && revision === timelineSearchRevision;
    const isCurrent = () => isLatest() &&
      (!channel || (hasSpaceChannel(channelId) && state.channelRemovalRevisions.get(channelId) === channelRevision)) &&
      (!space || activeSearchSpace()?.space_id === space.space_id);
    const status = el("timeline-search-status");
    renderTimelineSearchControls(true);
    status.textContent = attachments ? "Finding saved attachments…" :
      channel ? "Searching this channel…" : space ? "Searching this Space…" : "Searching saved DMs…";
    try {
      const { matches, next, summary } = attachments
        ? await readSavedAttachmentMatches(contactId, query, before)
        : channel || space ? await readSavedChannelMatches(channelId, query, before, space)
          : await readSavedMessageMatches(contactId, query, before);
      if (!isCurrent()) {
        return;
      }
      renderSearchResults(matches, "");
      timelineSearchNext = next ?? null;
      timelineSearchOnOlderPage = Boolean(before);
      status.textContent = summary;
    } catch (error) {
      if (isCurrent()) {
        status.textContent = error.status === 409 ? "Search could not finish. Try again." :
          attachments ? "Could not find saved attachments." :
            channel ? "Could not search this channel." : space ? "Could not search this Space." : "Could not search saved DMs.";
      }
    } finally {
      if (pendingTimelineSearch === revision) pendingTimelineSearch = null;
      if (isLatest()) {
        renderTimelineSearchControls();
      }
    }
  }

  function openSearchModal() {
    if (!state.unlocked) {
      showToast("Unlock your local SQLCipher vault to search conversations.", "info");
      return;
    }
    openModal("modal-search");
    const input = el("search-query-input");
    clearTimelineSearch();
    for (const contact of state.contacts) el("search-dm-contact").appendChild(recipientOption(contact));
    updateTimelineSearch("");
    input.focus();
  }

  /* Inspector Tabs: Thread, Members & Epoch, Security */
  function inspectorVisible() {
    const grid = el("workspace-grid");
    if (phoneLayout?.matches) return grid.dataset.phonePane === "inspector";
    return state.inspectorOpen && (!tabletLayout?.matches || grid.classList.contains("inspector-overlay"));
  }

  function syncInspectorButton() {
    if (!inspectorVisible() && dmRetentionView?.review) cancelDmRetentionReview();
    if (!inspectorVisible() && state.spaceInviteScope) clearSpaceInviteReview();
    if (!inspectorVisible() && state.spaceInviteScope?.revoke) clearSpaceRevokeReview();
    el("btn-toggle-inspector").setAttribute("aria-expanded", String(inspectorVisible()));
  }

  function setInspectorOpen(open, overlay = Boolean(tabletLayout?.matches)) {
    state.inspectorOpen = open;
    const grid = el("workspace-grid");
    grid.classList.toggle("inspector-collapsed", !open);
    grid.classList.toggle("inspector-overlay", open && overlay);
    if (!inspectorVisible() && state.dmBlockPrompt) cancelDmBlockPrompt();
    syncInspectorButton();
  }

  function setInspectorTab(tabName) {
    if (tabName !== "security" && dmRetentionView?.review) cancelDmRetentionReview();
    if (tabName !== "members" && state.spaceInviteScope) clearSpaceInviteReview();
    if (tabName !== "members" && state.spaceInviteScope?.revoke) clearSpaceRevokeReview();
    if (tabName !== "security" && state.dmBlockPrompt) cancelDmBlockPrompt();
    state.inspectorTab = tabName;
    setInspectorOpen(true);
    if (phoneLayout?.matches && el("workspace-grid").dataset.phonePane !== "inspector") {
      showPhonePane("inspector");
    }

    const tabs = ["thread", "members", "security"];
    for (const t of tabs) {
      const btn = el("tab-btn-" + t);
      const pane = el("inspector-" + t + "-pane");
      if (t === tabName) {
        btn.classList.add("active");
        pane.classList.remove("hidden");
      } else {
        btn.classList.remove("active");
        pane.classList.add("hidden");
      }
    }
  }

  function openThread(rootMessageId, channelId = state.activeChannelId) {
    if (!state.unlocked || state.navMode !== "space" || state.activeChannelId !== channelId ||
        !hasSpaceChannel(channelId)) return;
    state.activeThreadRootId = rootMessageId;
    setInspectorTab("thread");
    renderThreadDrawer();
  }

  function threadDraft(spaceId, channelId, rootId) {
    const key = JSON.stringify([spaceId, channelId, rootId]);
    if (!state.threadDrafts.has(key)) {
      state.threadDrafts.set(key, { key, spaceId, channelId, rootId, text: "", revision: 0, sending: false });
    }
    return state.threadDrafts.get(key);
  }

  function bindThreadDraft(draft) {
    const input = el("thread-compose-input");
    const previous = state.visibleThreadDraft;
    if (previous !== draft) {
      // Keep a newer edit even when the user switches threads during a send.
      if (previous && state.threadDrafts.get(previous.key) === previous) {
        if (previous.text !== input.value) {
          previous.text = input.value;
          previous.revision += 1;
        }
        if (!previous.text && !previous.sending) state.threadDrafts.delete(previous.key);
      }
      state.visibleThreadDraft = draft;
      input.value = draft?.text || "";
    }
    const button = el("btn-send-thread-reply");
    button.disabled = !draft || draft.sending;
    button.textContent = draft?.sending ? "Sending…" : "Send thread reply";
  }

  function renderThreadDrawer() {
    const emptyState = el("thread-empty-state");
    const activeWrap = el("thread-active-wrap");
    const { activeSpaceId: spaceId, activeChannelId: channelId, activeThreadRootId: rootId } = state;
    const current = state.unlocked && state.navMode === "space" && rootId && channelId &&
      state.spaces.some(space => space.space_id === spaceId &&
        space.channels.some(channel => channel.channel_id === channelId));
    const msgs = current ? state.messagesByScope.get(scopeKey("channel", channelId)) || [] : [];
    const rootMsg = msgs.find(m => m.message_id === rootId && !m.thread_root_id);
    const replies = msgs.filter(m => m.thread_root_id === rootId);
    if (!rootMsg && !replies.length) {
      bindThreadDraft(null);
      el("thread-root-container").replaceChildren();
      el("thread-replies-list").replaceChildren();
      emptyState.classList.remove("hidden");
      activeWrap.classList.add("hidden");
      return;
    }

    bindThreadDraft(threadDraft(spaceId, channelId, rootId));
    emptyState.classList.add("hidden");
    activeWrap.classList.remove("hidden");
    const rootWrap = el("thread-root-container");
    replaceMessageCards(rootWrap, [rootMsg
      ? buildMessageCard(rootMsg, msgs, { inThreadDrawer: true })
      : makeEl("p", "muted-note", "Original message unavailable")]);

    const repliesWrap = el("thread-replies-list");
    if (replies.length === 0) {
      repliesWrap.replaceChildren(makeEl("p", "muted-note", "No thread replies yet."));
    } else {
      replaceMessageCards(repliesWrap, replies.map(reply => buildMessageCard(reply, msgs, { inThreadDrawer: true })));
    }
  }

  function currentOwnedSpace(spaceId) {
    if (!state.unlocked || !state.streamConnected || state.navMode !== "space" ||
        !state.account?.account_id || state.activeSpaceId !== spaceId) return null;
    return state.spaces.find((space) =>
      space.space_id === spaceId && space.owner_id === state.account.account_id);
  }

  function renderSpaceExclusions(owner, reviewId = null) {
    const scope = state.spaceInviteScope;
    const list = el("space-excluded-list");
    const status = el("space-lift-status");
    list.replaceChildren();
    el("space-exclusions").classList.toggle("hidden", !owner?.revoked_members.length);
    if (!owner || !scope) {
      status.textContent = "";
      return;
    }
    for (const id of owner.revoked_members) {
      const row = makeEl("div", "member-row");
      const alias = state.contacts.find(contact => contact.contact_id === id)?.alias;
      const name = alias ? alias + " · " + shortId(id) : shortId(id);
      row.appendChild(makeEl("strong", "", name));
      list.appendChild(row);
      const current = () => scope === state.spaceInviteScope && !scope.lifting && list.contains(row) &&
        inspectorVisible() && !el("inspector-members-pane").classList.contains("hidden") &&
        currentOwnedSpace(scope.spaceId) === owner && scope.epoch === owner.epoch && owner.revoked_members.includes(id);
      const action = (label, handler) => {
        const button = makeEl("button", "btn btn-sm btn-secondary", label);
        button.type = "button";
        button.disabled = Boolean(scope.lifting);
        button.setAttribute("aria-label", label + " for " + name);
        button.addEventListener("click", () => { if (current()) return handler(); });
        row.appendChild(button);
        return button;
      };
      if (reviewId !== id) {
        action("Allow invitations again", () => {
          status.textContent = "";
          renderSpaceExclusions(owner, id);
        });
        continue;
      }
      const warning = makeEl("p", "muted-note", "Allow invitations again in " + owner.name +
        "? This grants no access and sends no invitation. Inviting this person later may share earlier messages.");
      warning.id = "space-lift-warning";
      row.appendChild(warning);
      const cancel = action("Cancel", () => {
        renderSpaceExclusions(owner);
        list.querySelectorAll("button")[owner.revoked_members.indexOf(id)]?.focus();
      });
      const confirm = action("Confirm", () => liftSpaceRevocation(scope, owner, id));
      confirm.setAttribute("aria-describedby", warning.id);
      cancel.setAttribute("aria-describedby", warning.id);
      cancel.focus();
    }
  }

  async function liftSpaceRevocation(scope, owner, memberId) {
    const status = el("space-lift-status");
    scope.lifting = true;
    status.textContent = "Updating invitation permissions…";
    status.focus();
    renderSpaceExclusions(owner);
    const current = () => scope === state.spaceInviteScope && currentOwnedSpace(scope.spaceId)?.epoch === scope.epoch;
    try {
      const { space } = await apiRequest("POST", "/api/v1/spaces/" + encodeURIComponent(scope.spaceId) +
        "/lift-revocation", { member_id: memberId, expected_epoch: scope.epoch });
      if (!current()) return;
      // A newer owner snapshot may have arrived on the event stream during the request.
      if (currentOwnedSpace(scope.spaceId) === owner && space?.space_id === scope.spaceId &&
          space.epoch === scope.epoch && space.owner_id === owner.owner_id) {
        const updated = normalizeSpace(space);
        if (updated?.owner_id === owner.owner_id) owner.revoked_members = updated.revoked_members;
      }
      status.textContent = currentOwnedSpace(scope.spaceId).revoked_members.includes(memberId)
        ? "The exclusion is still listed. Check the current roster before trying again."
        : "Invitations allowed again. No invitation sent or access granted.";
    } catch (error) {
      if (current() && [403, 409].includes(error.status)) await refreshSpaces().catch(() => {});
      if (current()) status.textContent = "Change not confirmed. Check the current roster before trying again.";
    } finally {
      if (current()) {
        scope.lifting = false;
        renderInspectorMembersPane();
      }
    }
  }

  function renderInspectorMembersPane() {
    if (spaceRulesView?.rulesLoaded && !canExportSpacePosts(spaceRulesView)) clearSpacePostExport();
    if (spaceRulesView?.review && !spaceRulesView.removing && !matchesSpaceRemoval(spaceRulesView)) {
      clearSpaceRemoval("This Space changed. Reopen Space rules to review it again.");
    }
    const summary = el("inspector-epoch-summary");
    const controls = el("inspector-space-controls");
    const space = state.unlocked && state.navMode === "space"
      ? state.spaces.find((s) => s.space_id === state.activeSpaceId) : null;
    const owner = currentOwnedSpace(space?.space_id);
    for (const id of ["btn-open-space-invite", "btn-open-space-revoke", "space-invite-form", "space-revoke-form",
      "btn-open-create-channel", "modal-create-channel-section"]) {
      el(id).classList.toggle("hidden", !owner);
    }
    if (state.spaceInviteScope?.spaceId !== owner?.space_id ||
        state.spaceInviteScope?.epoch !== owner?.epoch) {
      el("create-channel-name").value = "";
      el("create-channel-kind").value = "text";
      clearSpaceInviteForm();
      if (owner) state.spaceInviteScope = { spaceId: owner.space_id, epoch: owner.epoch };
    }
    renderSpaceExclusions(owner);
    const removal = state.spaceInviteScope?.revoke;
    if (removal?.review && !matchesSpaceRevoke(owner, removal.memberId, removal.review)) {
      clearSpaceRevokeReview("The Space or contact changed. Review removal again.");
    }

    const roster = el("space-members-list");
    roster.replaceChildren();
    const audience = el("space-audience");
    audience.classList.toggle("hidden", !space);
    controls.classList.toggle("hidden", !space);
    if (!space) {
      audience.textContent = "";
      el("thread-audience").textContent = "";
      summary.textContent = "Select a Space to see its members.";
      return;
    }

    const self = state.account?.account_id;
    const known = space.members.includes(self);
    const count = space.members.length;
    const stale = state.streamConnected ? "" : "Last known · ";
    const readers = !known ? "Space audience unavailable" : count === 1
      ? "Only you in this Space" : "All " + count + " Space members, including you";
    audience.textContent = stale + readers + (space.legacy_record ? " · May miss member removals" : "");
    el("thread-audience").textContent = "Replies go to the whole Space. " + audience.textContent;
    const role = !known || !space.owner_id ? "Your role is unknown" :
      space.owner_id === self ? "You are the owner" : "You are a member";
    summary.textContent = space.name + " · " + stale + role + " · Epoch #" + space.epoch;
    if (!known) {
      roster.appendChild(makeEl("p", "muted-note", "A complete member list is unavailable."));
      return;
    }
    for (const id of space.members) {
      const row = makeEl("div", "member-row");
      const contact = state.contacts.find((c) => c.contact_id === id);
      const name = resolveAuthorLabel(id);
      const roleLabel = !space.owner_id ? "Role unknown" : id === space.owner_id ? "Owner" : "Member";
      const identity = id === self ? "" : contact ? " · " + shortId(id) : " · Not in your contacts";
      row.appendChild(makeEl("span", "", name + " · " + roleLabel + identity));
      if (owner && id !== self) {
        const revoke = makeEl("button", "btn btn-xs btn-danger-outline", "Review removal");
        revoke.type = "button";
        revoke.setAttribute("aria-label", "Review removal of " + name);
        revoke.setAttribute("aria-controls", "space-revoke-review");
        revoke.addEventListener("click", () => {
          if (roster.contains(revoke) && currentOwnedSpace(space.space_id) === owner) {
            return reviewSpaceRevoke(id);
          }
        });
        row.appendChild(revoke);
      }
      roster.appendChild(row);
    }

    if (!owner) return;
    const select = el("space-invite-contact-select");
    const selectedContact = select.value;
    const placeholder = makeEl("option", "", "Choose a contact");
    placeholder.value = "";
    select.replaceChildren(placeholder);
    const eligible = state.contacts.filter(contact => !owner.revoked_members.includes(contact.contact_id));
    for (const c of eligible) {
      const opt = makeEl("option", "", spaceInviteRecipient(c));
      opt.value = c.contact_id;
      select.appendChild(opt);
    }
    select.value = eligible.some((contact) => contact.contact_id === selectedContact)
      ? selectedContact : "";
    if (selectedContact !== select.value) clearSpaceInviteCode();
    const preview = state.spaceInviteScope?.review;
    if (preview && !matchesSpaceInvite(owner, preview)) clearSpaceInviteReview();
  }

  function spaceInviteRecipient(contact) {
    return (contact.verified ? "Verified" : "Unverified") + " · " + shortId(contact.contact_id) + " · " + contact.alias;
  }

  function spaceInviteTarget() {
    return el("space-invite-contact-manual").value.trim() || el("space-invite-contact-select").value;
  }

  function matchesSpaceInvite(owner, preview) {
    const id = spaceInviteTarget();
    const contact = state.contacts.find(c => c.contact_id === id);
    const review = preview?.review;
    // A second owner session can add someone without changing the epoch. Compare
    // the full audience, preserving the host's original order for confirmation.
    return owner && contact && !owner.revoked_members.includes(id) && review &&
      preview.space_id === owner.space_id && review.space_id === owner.space_id &&
      preview.space_name === owner.name && review.space_name === owner.name &&
      preview.legacy_record === owner.legacy_record && review.legacy_record === owner.legacy_record &&
      preview.contact_id === id && review.contact_id === id &&
      review.owner_id === owner.owner_id && review.epoch === owner.epoch &&
      review.alias === contact.alias && review.verified === contact.verified &&
      Array.isArray(review.members) && review.members.every(nonemptyText) &&
      JSON.stringify([...review.members].sort()) === JSON.stringify([...owner.members].sort());
  }

  function clearSpaceInviteReview() {
    const scope = state.spaceInviteScope;
    if (scope) {
      scope.review = null;
      if (scope.checking) el("space-invite-submit").disabled = false;
      scope.checking = null;
    }
    el("space-invite-submit").textContent = "Review invite";
    el("space-invite-review").classList.add("hidden");
    el("space-invite-details").open = false;
    el("space-invite-recipient").textContent = "";
    el("space-invite-account").textContent = "";
    el("space-invite-audience").textContent = "";
    el("space-invite-record-warning").textContent = "";
    el("space-invite-submit").classList.remove("hidden");
  }

  function clearSpaceInviteCode() {
    clearSpaceInviteReview();
    if (state.spaceInviteScope) {
      state.spaceInviteScope.grant = null;
      state.spaceInviteScope.code = "";
    }
    clearManualCodeCopy(el("btn-copy-space-invite"));
    el("space-invite-code-out").textContent = "";
    el("space-invite-output-wrap").classList.add("hidden");
  }

  function clearSpaceInviteForm() {
    state.spaceInviteScope = null;
    clearSpaceRevokeReview();
    renderSpaceExclusions(null);
    clearSpaceInviteCode();
    el("space-invite-contact-select").replaceChildren();
    el("space-invite-contact-select").value = "";
    el("space-invite-contact-manual").value = "";
    el("space-revoke-member-input").value = "";
    setSpaceInviteBusy(false);
  }

  function setSpaceInviteBusy(busy) {
    el("space-invite-submit").disabled = busy;
    el("space-invite-contact-select").disabled = busy;
    el("space-invite-contact-manual").disabled = busy;
  }

  function updateSecurityInspector() {
    renderDmBlockControls();
    renderRelayCopyGoal();
    renderRelayPlacement();
    const addrEl = el("sec-local-address");
    const domEl = el("sec-home-domain");
    const idEl = el("sec-local-account-id");
    const pkEl = el("sec-local-identity-pk");
    const vaultEl = el("sec-vault-state");
    domEl.textContent = computeActiveDomainLabel() || "Offline";
    if (state.unlocked && state.account) {
      addrEl.textContent = computeLocalHandleAddress() || "—";
      idEl.textContent = state.account.account_id ? shortId(state.account.account_id) : "—";
      pkEl.textContent = state.account.identity_pk ? shortId(state.account.identity_pk) : "—";
      vaultEl.textContent = "Unlocked (SQLCipher 4 · Argon2id)";
    } else {
      addrEl.textContent = "Locked";
      idEl.textContent = "Locked";
      pkEl.textContent = "—";
      vaultEl.textContent = "Locked at rest (SQLCipher 4)";
    }

    const modeEl = el("sec-conv-mode");
    const detailEl = el("sec-conv-detail");
    const epochEl = el("sec-conv-epoch");
    const trustEl = el("sec-conv-trust");
    const conversationId = securityInspectorConversationId();
    detailEl.textContent = conversationId ? shortId(conversationId) : "—";
    detailEl.disabled = !conversationId;
    idEl.disabled = !state.unlocked || !state.account?.account_id;
    pkEl.disabled = !state.unlocked || !state.account?.identity_pk;
    epochEl.textContent = "";

    if (conversationId && state.navMode === "dm") {
      const contact = state.contacts.find((c) => c.contact_id === state.activeContactId);
      modeEl.textContent = "1:1 X3DH + Double Ratchet";
      trustEl.textContent = choose(
        contact && contact.verified,
        "Verified Shield (60-digit safety code confirmed)",
        "Unverified — compare 60-digit safety code out-of-band"
      );
    } else if (conversationId && state.navMode === "space") {
      const space = state.spaces.find((s) => s.space_id === state.activeSpaceId);
      modeEl.textContent = "Serverless Space · SenderKey AEAD";
      epochEl.textContent = space ? ` · Epoch #${space.epoch}` : "";
      trustEl.textContent = "Ed25519 per-author signatures + KEM epoch rotation";
    } else {
      modeEl.textContent = "None selected";
      trustEl.textContent = "—";
    }

    const blobCountEl = el("sec-blob-count");
    if (blobCountEl) {
      blobCountEl.textContent = String(state.activeObjectUrls.size);
    }
  }

  function securityInspectorConversationId() {
    if (!state.unlocked) {
      return null;
    }
    return state.navMode === "space" ? state.activeSpaceId : state.activeContactId;
  }

  function phoneOnlyNetwork() {
    return androidWebView && !state.relayPreviewEnabled &&
      ["automatic", "saved_only"].includes(state.network?.active_mode);
  }

  // An unreadable list must never be treated as a first-time setup or
  // make a phone eligible for a Wi-Fi search.
  function androidRouterChoice() {
    const relays = state.relayConnections;
    if (!state.relayPreviewEnabled || state.relayAddr || !relays || relays.restore_targets?.length ||
        relays.entries?.some(entry => ["primary", "standby"].includes(entry.role))) return "";
    return relays.saved_pins_unavailable || relays.entries?.some(entry => entry.saved) ? "saved" : "first";
  }

  function androidRouterStep() {
    const data = state.network;
    if (!androidWebView || !state.unlocked || !data || data.settings_unavailable ||
        state.relayAddr || data.active_mode === "offline" || data.mode === "offline") return "";
    if (data.restart_required) return data.mode === "relay_only" ? "Continue router setup" : "";
    if (phoneOnlyNetwork()) return "Set up a router";
    if (data.active_mode !== "relay_only") return "";
    const choice = androidRouterChoice();
    return choice === "saved" ? "Review saved routers" : choice === "first" ? "Choose a router" : "";
  }

  function routerConnectionHelp() {
    const step = androidRouterStep();
    return "Router only requires a connected router. " + (step
      ? "In Chats, tap " + step + "."
      : "Open Mesh and routers and connect to a trusted router.");
  }

  function focusSavedAndroidRouter() {
    const list = el("mesh-peers-list");
    const note = el("mesh-relay-reconnect-note");
    if (!state.relayConnections.saved_pins_unavailable) {
      const reconnect = Array.from(list.querySelectorAll("button:enabled"))
        .find(button => button.dataset.relayAction === "reconnect");
      if (reconnect) return reconnect.focus();
    }
    // Respect a deliberate pause or block. Focus the explanation, not the
    // button that would undo it.
    const row = Array.from(list.children).find(item => item.dataset.savedRouter);
    const target = state.relayConnections.saved_pins_unavailable ? note : row || list;
    target.tabIndex = -1;
    target.focus();
  }

  async function openAndroidRouterSetup() {
    const session = state.mediaSession;
    await openModal("modal-mesh");
    if (session !== state.mediaSession || activeModal !== el("modal-mesh") ||
        !androidRouterStep() || state.networkSaving || document.hidden) return;
    const mode = el("network-mode");
    if (networkChanged()) {
      mode.focus();
    } else if (androidRestartAllowed()) {
      el("android-network-restart").focus();
    } else if (phoneOnlyNetwork()) {
      // Stage a suggestion only. The user still reviews and saves it.
      mode.value = "relay_only";
      renderNetwork();
      el("save-network").disabled = false;
      mode.focus();
    } else if (androidRouterChoice() === "saved") {
      focusSavedAndroidRouter();
    } else {
      el("server-domain-input").focus();
    }
  }

  function networkChanged() {
    return state.network && (state.network.settings_unavailable || el("network-mode").value !== state.network.mode ||
      el("network-strict").checked !== state.network.strict);
  }

  function renderNetworkModeHelp() {
    const mode = el("network-mode");
    const show = state.network && mode.value === "relay_only";
    el("network-router-only-help").classList.toggle("hidden", !show);
    if (show) mode.setAttribute("aria-describedby", "network-router-only-help");
    else mode.removeAttribute("aria-describedby");
  }

  function needsNetworkPoll() {
    return state.network && ((!state.relayAddr && state.network.lan_enabled) ||
      currentRoutingIssue(state.network.diagnostics) || !el("modal-mesh").classList.contains("hidden"));
  }

  async function refreshNetwork(action = "read") {
    if (!state.unlocked || state.networkUnavailable || state.networkSaving ||
        (action === "poll" && (document.hidden || state.networkBusy)) ||
        (action === "read" && document.hidden)) return;
    const request = ++state.networkRequest;
    state.networkBusy = true;
    window.clearTimeout(state.networkTimer);
    const saving = action === "save";
    const scan = action === "scan";
    const first = !state.network;
    state.networkSaving = saving;
    if (saving) {
      el("network-mode").disabled = el("network-strict").disabled = el("save-network").disabled = true;
      renderAndroidNetworkControls();
    }
    if (scan) el("scan-routers").disabled = true;
    try {
      const settings = saving ? { mode: el("network-mode").value, strict: el("network-strict").checked } : {};
      const data = await apiRequest(saving || scan ? "POST" : "GET",
        scan ? "/api/v1/network/scan" : "/api/v1/network", settings);
      if (request !== state.networkRequest || !state.unlocked || !Array.isArray(data.nearby)) return;
      // Background refreshes must leave unsaved form changes alone.
      if (saving || !networkChanged()) {
        el("network-mode").value = data.mode;
        el("network-strict").checked = data.strict;
      }
      state.network = data;
      if (first) renderMeshModalList();
      else renderNetwork();
      renderTopRibbon();
      if (saving) showToast(data.restart_required ? "Saved. Restart Wobbegong to apply." : "Network settings saved.", "success");
      if (scan) showToast("Looking for nearby routers…", "info");
    } catch (error) {
      if (request !== state.networkRequest) return;
      if (first && [404, 405].includes(error.status)) state.networkUnavailable = true;
      if (state.network?.diagnostics) {
        delete state.network.diagnostics;
        renderNetworkDiagnostics(null);
        renderComposeConnection();
      }
      if (action === "diagnostics") showToast("Could not refresh diagnostics. Reopen Mesh to try again.", "error");
      if (saving || scan) showToast("Network request failed. " + error.message, "error");
    } finally {
      if (request === state.networkRequest) {
        state.networkSaving = false;
        state.networkBusy = false;
        renderAndroidNetworkControls();
        el("network-mode").disabled = el("network-strict").disabled = el("scan-routers").disabled = false;
        el("save-network").disabled = !networkChanged();
        if (!document.hidden && needsNetworkPoll()) {
          state.networkTimer = window.setTimeout(() => refreshNetwork("poll"), scan || first ? 1500 : 15000);
        }
      }
    }
  }

  function visibleAndroidTap(event) {
    const button = event.currentTarget;
    return androidWebView && event.isTrusted && document.visibilityState === "visible" &&
      document.hasFocus() && button.isConnected && !button.disabled && !button.closest(".hidden, [inert]") &&
      button.getClientRects().length && getComputedStyle(button).visibility === "visible";
  }

  function setUpdateReview(open) {
    el("vault-updates-review").classList.toggle("hidden", !open);
    el("vault-updates").setAttribute("aria-expanded", String(open));
    if (open) el("vault-updates-cancel").focus();
  }

  function openAndroidUpdates(event) {
    const button = event.currentTarget;
    if (!androidTrialUpdates || !visibleAndroidTap(event)) return;
    if (button === el("gate-updates")) {
      if (state.unlocked || activeModal || !el("modal-backdrop").classList.contains("hidden") ||
          !el("vault-gate-panel").contains(button)) return;
    } else {
      if (!state.unlocked || activeModal !== el("modal-vault") || !activeModal.contains(button)) return;
      const hidden = el("vault-updates-review").classList.contains("hidden");
      if (button === el("vault-updates")) return setUpdateReview(hidden);
      if (hidden) return;
      setUpdateReview(false);
      if (button === el("vault-updates-check")) {
        const field = el("modal-unlock-passphrase");
        return (field.disabled ? el("vault-updates") : field).focus();
      }
      el("vault-updates").focus();
      if (button !== el("vault-updates-continue")) return;
    }
    // Keep the navigation synchronous with the final tap for Android's gesture check.
    window.location.assign("/android/version-updates");
  }

  function wifiSearchAllowed() {
    const data = state.network;
    return androidWebView && state.unlocked && !document.hidden && activeModal === el("modal-mesh") &&
      androidRouterChoice() === "first" && data?.android_wifi_scan_allowed === true &&
      data.active_mode === "relay_only" && data.mode === "relay_only" &&
      !data.restart_required && !networkChanged() && !state.networkSaving;
  }

  function clearWifiScan(message = "") {
    if (!androidWebView) return;
    const scan = wifiScan;
    wifiScan = null;
    if (scan) {
      window.clearTimeout(scan.timer);
      scan.controller.abort();
      if (scan.dialog?.open) scan.dialog.close();
    }
    el("android-wifi-routers").replaceChildren();
    el("android-wifi-status").textContent = message;
    el("android-wifi-scan").disabled = false;
  }

  function androidRestartAllowed() {
    return androidWebView && state.unlocked && activeModal === el("modal-mesh") &&
      state.network?.restart_required === true && !networkChanged() && !state.networkSaving;
  }

  function renderAndroidNetworkControls() {
    if (!androidWebView) return;
    el("android-network-restart").classList.toggle("hidden", !androidRestartAllowed());
    el("network-restart").textContent = networkChanged()
      ? "Save your latest choices before restarting. Current connections are unchanged."
      : "Restart Wobbegong to apply the saved settings. You'll need to unlock your vault again.";
    const eligible = wifiSearchAllowed();
    if (!eligible) clearWifiScan();
    el("android-wifi-search").classList.toggle("hidden", !eligible);
  }

  function currentWifiScan(scan) {
    return scan && scan === wifiScan && scan.session === state.mediaSession && wifiSearchAllowed() &&
      Date.now() < scan.expires;
  }

  function expireWifiScan(scan) {
    window.clearTimeout(scan.timer);
    scan.expires = Date.now() + 30000;
    scan.timer = window.setTimeout(() => {
      if (scan === wifiScan) clearWifiScan(scan.pending ? "Search timed out. Try again." : "");
    }, 30000);
  }

  function startWifiScan() {
    if (!wifiSearchAllowed() || wifiScan?.pending) return;
    clearWifiScan();
    const scan = { request: randomHexId(), session: state.mediaSession, pending: true, checked: false,
      controller: new AbortController() };
    wifiScan = scan;
    expireWifiScan(scan);
    el("android-wifi-scan").disabled = true;
    el("android-wifi-status").textContent = "Waiting for Android confirmation…";
    try {
      // Keep the actual tap's user gesture. Android handles this navigation locally.
      window.location.assign("/android/nearby-routers/" + scan.request);
    } catch (_err) {
      clearWifiScan("Wi-Fi search is unavailable.");
    }
  }

  function validWifiRouter(address) {
    if (typeof address !== "string" || !/^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}$/.test(address)) return false;
    const [host, port] = address.split(":");
    const octets = host.split(".").map(Number);
    const [a, b] = octets;
    return octets.every(n => n <= 255) && Number(port) > 0 && Number(port) <= 65535 &&
      address === octets.join(".") + ":" + Number(port) &&
      (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168));
  }

  function finishWifiScan(event) {
    const scan = wifiScan;
    if (!scan || event.detail?.request !== scan.request) return;
    const { status, addresses } = event.detail;
    // The Android network callback stays active while the returned
    // addresses can be reviewed. Invalidate even an open trust dialog.
    if (status === "changed") return clearWifiScan("The network changed. Check your Wi-Fi and try again.");
    if (!scan.pending && status === "cancelled") return clearWifiScan();
    if (!currentWifiScan(scan) || !scan.pending) return;
    if (typeof status !== "string") return;
    const errors = {
      unavailable: "Wi-Fi search is unavailable. Connect to trusted Wi-Fi or enter a router address.",
      cancelled: "Search cancelled.", failed: "Wi-Fi search failed. Try again or enter a router address.",
    };
    if (Object.hasOwn(errors, status)) return clearWifiScan(errors[status]);
    if (status !== "ok" || !scan.checked || !Array.isArray(addresses) || addresses.length > 8 ||
        ![...addresses].every(validWifiRouter)) return;
    scan.pending = false;
    expireWifiScan(scan);
    el("android-wifi-scan").disabled = false;
    el("android-wifi-status").textContent = addresses.length
      ? "Unverified suggestions. Compare the fingerprint with the operator before trusting a router."
      : "No routers replied. You can still enter a router address.";
    for (const address of new Set(addresses)) {
      const button = makeEl("button", "btn btn-xs btn-secondary", "Review " + address);
      button.type = "button";
      button.addEventListener("click", () => reviewNearbyRouter(address, button, scan));
      el("android-wifi-routers").appendChild(button);
    }
  }

  function nearbyRouters() {
    const data = state.network;
    if (!state.unlocked || !state.relayPreviewEnabled || !data?.lan_enabled || data.active_mode !== "automatic") return [];
    const known = new Set(state.relayConnections?.entries?.map(entry => entry.address));
    return data.nearby.filter(addr => typeof addr === "string" && /^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}$/.test(addr) &&
      !known.has(addr) && state.relayAddr !== addr);
  }

  async function reviewNearbyRouter(address, button, scan = null) {
    if (button.disabled || (scan ? scan.reviewing || !currentWifiScan(scan) : !nearbyRouters().includes(address))) return;
    if (scan) scan.reviewing = true;
    const session = state.mediaSession;
    button.disabled = true;
    try {
      // A LAN reply is only a suggestion. Reuse the proof and approval dialog
      // for typed hosts and pass only the pin returned by that handshake.
      const spec = await approvedRelay(address, undefined, scan);
      if ((!scan || currentWifiScan(scan)) && state.unlocked && session === state.mediaSession && spec?.includes("#")) {
        if (scan) {
          clearWifiScan();
          scan = null; // Report connection errors for the approved pin normally.
        }
        await selectServerDomain(spec);
        void refreshNetwork();
      }
    } catch (error) {
      if (session === state.mediaSession && !scan?.controller.signal.aborted) {
        showToast("Could not connect. " + error.message, "error");
      }
    } finally {
      if (scan) scan.reviewing = false;
      button.disabled = false;
    }
  }

  const ROUTING_FAILURES = new Map([
    ["approval_required", { reason: "Approval required", advice: "Ask the operator to verify and approve the incoming router." }],
    ["update_local", { reason: "Your router needs an update", advice: "Ask your router’s operator to update Wobbegong." }],
    ["update_remote", { reason: "The other router needs an update", advice: "Ask the other router’s operator to update Wobbegong." }],
    ["no_route", { reason: "No permitted route", advice: "No permitted route was found. Check that both routers allow forwarding." }],
    ["timeout", { reason: "Forwarding check timed out", advice: "The forwarding check timed out. Check the connection and try again." }],
  ]);

  function currentRoutingIssue(report) {
    if (!report || !(report.pending_dms > report.waiting_for_receipt)) return "";
    const success = report.last_success_ms ?? 0;
    const failure = report.last_failure_ms ?? 0;
    const hold = report.last_shared_router_hold_ms;
    // A single local router is normal. Only an actual withheld send establishes this issue.
    if (state.network?.active_strict === true && Number.isSafeInteger(hold) && hold > success && hold > failure) {
      return "Strict mode held a DM because its only route used the same router at both ends. " +
        "Ask the operators to approve forwarding between two distinct trusted routers. " +
        "One local connection can work if your router forwards through the other. No settings changed.";
    }
    if (!(failure > success)) return "";
    return ROUTING_FAILURES.get(report.last_failure)?.advice || "";
  }

  function renderNetworkDiagnostics(report) {
    const panel = el("network-diagnostics");
    const list = el("network-router-links");
    const visible = state.unlocked && Array.isArray(report?.links);
    panel.classList.toggle("hidden", !visible);
    el("pending-dms-diagnostics").classList.toggle("hidden", !visible);
    const problem = visible ? currentRoutingIssue(report) : "";
    el("pending-dms-routing-advice").textContent = problem;
    el("pending-dms-routing-advice").classList.toggle("hidden", !problem);
    list.replaceChildren();
    const title = el("network-diagnostics-title");
    title.textContent = "Network diagnostics";
    const hasReceipts = visible && Number.isSafeInteger(report.delivered_dms) &&
      Number.isSafeInteger(report.read_dms) && report.read_dms >= 0 && report.read_dms <= report.delivered_dms;
    el("network-confirmed-dms").classList.toggle("hidden", !hasReceipts);
    el("network-delivered").textContent = hasReceipts ? String(report.delivered_dms) : "";
    el("network-read").textContent = hasReceipts ? String(report.read_dms) : "";
    if (!visible) {
      panel.open = false;
      for (const id of ["network-diagnostics-advice", "network-pending", "network-queued", "network-receipts",
        "network-retries", "network-success", "network-failure"]) el(id).textContent = "";
      return;
    }
    const count = value => Number.isSafeInteger(value) && value >= 0 ? String(value) : "Unknown";
    const date = ms => Number.isSafeInteger(ms) && ms > 0 && ms <= 8640000000000000
      ? new Date(ms).toLocaleString() : "None recorded";
    const queued = report.pending_dms - report.waiting_for_receipt;
    if (problem) title.textContent += " · Check routing";
    el("network-diagnostics-advice").textContent = problem ||
      (queued > 0 ? "Some DMs are still queued here. Saved copies retry when a permitted route becomes available." :
        report.waiting_for_receipt > 0 ? "Waiting for recipient confirmation. A receipt can arrive after the message." :
        "No pending DMs were reported.");
    el("network-pending").textContent = count(report.pending_dms);
    el("network-queued").textContent = count(queued);
    el("network-receipts").textContent = count(report.waiting_for_receipt);
    el("network-retries").textContent = count(report.retry_attempts);
    el("network-success").textContent = date(report.last_success_ms);
    el("network-failure").textContent = report.last_failure ?
      date(report.last_failure_ms) + " · " + (ROUTING_FAILURES.get(report.last_failure)?.reason || "Reason unavailable") :
      "None recorded";
    for (const link of report.links) {
      // Only display an endpoint, never a relay specification, identity or token.
      const address = typeof link?.address === "string" ? link.address.split("#", 1)[0] : "";
      const host = /^(?:[a-z0-9._-]{1,253}|\[[a-f0-9:.]+\]):\d{1,5}$/i.test(address) ? address : "Router";
      const direction = link?.direction === "outgoing" ? "Outgoing · Opened by this host" :
        link?.direction === "incoming" ? "Incoming · Opened by the router" : "Direction unknown";
      const available = link?.forwarding === "available";
      const label = available ? "Forwarding available" :
        ROUTING_FAILURES.get(link?.forwarding)?.advice || "Forwarding has not been confirmed.";
      const row = makeEl("li", "", host + " · " + direction);
      row.appendChild(makeEl("p", available ? "forwarding-available" : "muted-note", label));
      list.appendChild(row);
    }
    if (!report.links.length) list.appendChild(makeEl("li", "muted-note", "No router links reported."));
  }

  function routerListFailureAdvice(report) {
    const reasons = new Set(Array.isArray(report.failure_reasons) ? report.failure_reasons : []);
    // Only use positions in the signed list, never peer specs or free-form labels.
    const labels = [
      ["relay_verification_failed", "identity verification failed"],
      ["relay_not_router", "device is not a router"],
      ["relay_connection_refused", "connection refused"],
      ["relay_timeout", "connection timed out"],
      ["relay_unreachable", "host unreachable"],
      ["relay_connection_interrupted", "connection interrupted"],
    ].filter(([code]) => reasons.has(code)).map(([code, label]) => {
      const entries = report.failure_entries?.[code];
      const numbers = Array.isArray(entries) ? entries.slice(0, 8)
        .filter(n => Number.isSafeInteger(n) && n >= 1 && n <= 8).map(n => "#" + n) : [];
      if (!numbers.length) return label;
      return (numbers.length === 1 ? "entry " : "entries ") + numbers.join(", ") + " — " + label;
    });
    const detail = labels.length ? " (" + labels.join(" · ") + ")" : "";
    const advice = reasons.has("relay_verification_failed")
      ? "Confirm the host, TCP port and fingerprint with the operator through a separate trusted channel."
      : reasons.has("relay_not_router") || reasons.has("relay_connection_refused")
        ? "Ask the operator to check that Wobbegong is running as a router on the listed host and TCP port."
        : "Check your network or VPN and confirm the router is online at the listed host and TCP port.";
    return `Last attempt failed for ${report.failed} ${report.failed === 1 ? "router" : "routers"}${detail}. ` +
      "Wobbegong retries automatically as needed. " + advice;
  }

  function routerListStatus(data, hasNearby) {
    const notes = [];
    const status = data.directory_status;
    const report = data.directory_connections;
    const eligible = report?.eligible ?? data.recommendations;
    if (status === "withdrawn") {
      notes.push("The publisher withdrew all recommendations from this private router list. Saved routers and LAN discovery settings are unchanged.");
    } else if (status === "expired") {
      notes.push("The private router list expired. Check your clock and ask the operator for a current signed list.");
    } else if (status === "not_yet_valid") {
      notes.push("The private router list is not valid yet. Check your clock and confirm the start time with the operator.");
    } else if (status === "invalid") {
      notes.push("Couldn’t verify the private router list. Check the list and trusted publisher key with the operator.");
    } else if (status === "excluded") {
      const total = Number.isSafeInteger(report?.excluded) && report.excluded > 0 ? ` (${report.excluded})` : "";
      notes.push(`Mesh rules exclude every router on this list${total}. Ask your administrator for an allowed router.`);
    } else if (status === "disabled") {
      if (!state.relayAddr) notes.push("Router recommendations are off for this setup. Check saved or configured routers.");
    } else if (status === "ready" || eligible > 0) {
      if (Number.isSafeInteger(report?.connected) && Number.isSafeInteger(eligible)) {
        notes.push(eligible > 0 ? `Private router list · ${report.connected} of ${eligible} connected.` :
          "No other router is eligible on this private list.");
        if (eligible > 0 && !report.connected && !report.failed) notes.push("Wobbegong tries these routers automatically.");
      } else if (!state.relayAddr) notes.push("Trying recommended routers automatically.");
      if (Number.isSafeInteger(report?.excluded) && report.excluded > 0) {
        notes.push(`Local rules exclude ${report.excluded} ${report.excluded === 1 ? "entry" : "entries"}.`);
      }
      if (report?.self_listed) notes.push("This device’s own entry is skipped.");
      if (Number.isSafeInteger(report?.failed) && report.failed > 0) notes.push(routerListFailureAdvice(report));
    } else if (!state.relayAddr) {
      notes.push("No recommended routers are available. You can enter a host below.");
    }
    const seconds = report?.remaining_seconds;
    if (["ready", "withdrawn", "excluded"].includes(status) && Number.isSafeInteger(seconds) && seconds >= 0) {
      const hours = Math.floor(seconds / 3600);
      const minutes = Math.floor(seconds / 60) % 60;
      const time = seconds < 60 ? "under a minute" : (hours ? hours + " h " : "") + minutes + " min";
      notes.push((status === "withdrawn" ? "Withdrawal notice" : "List") + " expires in " + time + ".");
    }
    if (data.lan_enabled && !hasNearby && !state.relayAddr && status !== "disabled") {
      if (status === "ready" || data.recommendations > 0 || eligible > 0) {
        if (state.relayPreviewEnabled) notes.push("Choose Find nearby routers to search your local network.");
      } else notes.push("Looking for nearby routers.");
    }
    return notes.join(" ");
  }

  function renderNetwork() {
    const data = state.network;
    renderAndroidNetworkControls();
    renderNetworkDiagnostics(data?.diagnostics);
    renderNetworkModeHelp();
    el("mesh-network").classList.toggle("hidden", !data);
    const offline = data?.active_mode === "offline";
    const routerOnly = data?.active_mode === "relay_only";
    const inviteNote = el("invite-router-only");
    inviteNote.textContent = phoneOnlyNetwork()
      ? "Phone only is active. To invite someone on another device, connect to a router first."
      : offline ? "Offline is active. For another device, connect to a trusted router before creating or accepting an invite. Create a fresh code after connecting."
      : routerOnly && !state.relayAddr ? routerConnectionHelp()
      : "";
    inviteNote.classList.toggle("hidden", !inviteNote.textContent);
    el("mesh-peer-option").classList.toggle("hidden", routerOnly);
    el("mesh-peer-relay").disabled = routerOnly;
    if (routerOnly) el("mesh-peer-relay").checked = true;
    const cannotConnect = offline || (androidWebView && !state.relayPreviewEnabled);
    el("mesh-home-connect").classList.toggle("hidden", cannotConnect);
    el("mesh-peer-connect").classList.toggle("hidden", cannotConnect);
    const nearby = nearbyRouters();
    const shortcut = el("nearby-router-shortcut");
    const step = androidRouterStep();
    el("invite-router-setup").classList.toggle("hidden", !step);
    el("invite-router-setup").textContent = step;
    shortcut.classList.toggle("hidden", (!step && !nearby.length) || Boolean(state.relayAddr));
    shortcut.textContent = step || (nearby.length === 1 ? "Review nearby router · " + nearby[0] :
      nearby.length ? "Review " + nearby.length + " nearby routers" : "");
    const list = el("nearby-routers");
    if (list.dataset.addresses !== nearby.join(",")) {
      list.dataset.addresses = nearby.join(",");
      list.replaceChildren();
      for (const address of nearby) {
        const button = makeEl("button", "btn btn-xs btn-emerald", "Review " + address);
        button.type = "button";
        button.addEventListener("click", () => reviewNearbyRouter(address, button));
        list.appendChild(button);
      }
    }
    if (!data) {
      el("network-status").textContent = "";
      return;
    }
    el("network-restart").classList.toggle("hidden", !data.restart_required);
    el("scan-routers").classList.toggle("hidden", data.active_mode !== "automatic" || !data.lan_enabled || !state.relayPreviewEnabled);
    const notes = [];
    if (data.settings_unavailable) notes.push("Network settings could not be read. Save your choices again before restarting.");
    if (offline) notes.push(androidWebView ? "Offline mode is active. To connect, choose Router only, save and restart." :
      "Offline mode is active. Choose another mode and restart to connect.");
    else if (phoneOnlyNetwork()) notes.push(data.restart_required && data.mode === "relay_only"
      ? "Phone only is still active. Restart and unlock, then return here to choose a router."
      : "Phone only is active. To connect, choose Router only and tap Save for next launch. After restarting, unlock and tap Choose a router in Chats.");
    else if (routerOnly) notes.push("Router only is active. Direct peer connections and automatic LAN discovery are off.");
    else if (data.active_mode === "saved_only") notes.push("Only routers you choose are allowed. Discovery is off.");
    else if (!data.discovery_enabled) notes.push("Discovery is off for this launch.");
    else notes.push(routerListStatus(data, nearby.length > 0));
    if (androidWebView && routerOnly) notes.push("Keep Wobbegong open and unlocked to send and receive messages.");
    if (nearby.length) notes.push("Only approve a nearby router after checking its fingerprint with the operator.");
    if (data.single_relay && !data.active_strict) notes.push("A single-router path can expose more traffic metadata to one operator.");
    el("network-status").textContent = notes.join(" ");
  }

  function renderMeshModalList() {
    renderRelayPlacement();
    if (relayRepairView?.target) {
      renderRelayRepairTargets();
      refreshSeedTargets(relayRepairView);
    }
    if (relayRepairView) renderRelayRepairControls(relayRepairView);
    refreshRelayCopyPickers();
    refreshRelayReportNotes();
    renderNetwork();
    const ul = el("mesh-peers-list");
    clearRouterInvitationCopy();
    clearRecommendationReview();
    ul.replaceChildren();
    const relayConnections = state.relayConnections;
    const entries = relayConnections?.entries || [];
    const reconnect = relayConnections?.reconnect_saved_after_unlock;
    const discovery = relayConnections?.discovery_enabled;
    const pinsUnavailable = relayConnections?.saved_pins_unavailable === true;
    const localPhone = phoneOnlyNetwork();
    const routerControls = !localPhone && state.network?.active_mode !== "offline";
    const note = el("mesh-relay-reconnect-note");
    note.classList.toggle("hidden", !pinsUnavailable && typeof reconnect !== "boolean");
    note.textContent = pinsUnavailable ? RELAY_PINS_UNAVAILABLE :
      localPhone ? "Saved routers on other devices stay disconnected in Phone only mode." :
      "Saved relay reconnection after unlock is " + (reconnect ? "on." : "off.");
    if (!localPhone && typeof discovery === "boolean") {
      note.textContent += " Additional relay discovery is " + (discovery ? "on." : "off.");
    }
    const labels = { primary: "Primary relay", standby: "Standby relay", unavailable: "Unavailable relay" };
    const listedRelays = new Set(entries.map(({ address }) => address));
    const mediaSupported = state.unlocked && Array.isArray(relayConnections?.media_denied_specs);
    const denied = new Map();
    const listedDenials = new Set();
    if (mediaSupported) {
      for (const spec of relayConnections.media_denied_specs) denied.set(spec.split("#")[1], spec);
    }
    const addMediaControl = (row, spec) => {
      if (!mediaSupported) return;
      const original = denied.get(spec.split("#")[1]);
      if (original) listedDenials.add(original);
      row.appendChild(relayMediaControl(original || spec, Boolean(original)));
    };
    // A stop applies to the key at every address. Undo uses the exact spec
    // returned by the daemon even if a saved alias is listed first.
    const stopped = new Map();
    const listedStops = new Set();
    for (const spec of relayConnections?.disconnected_specs || []) {
      stopped.set(spec.split("#")[1], { spec, blocked: false });
    }
    for (const spec of relayConnections?.blocked_specs || []) {
      stopped.set(spec.split("#")[1], { spec, blocked: true });
    }
    const stoppedAddresses = new Set(Array.from(stopped.values(), item => item.spec.split("#")[0]));
    for (const entry of entries) {
      const live = relayConnections.restore_targets?.find(spec => spec.startsWith(entry.address + "#"));
      const saved = entry.saved && entry.saved_spec;
      if (state.unlocked && !live && !saved && entry.role === "unavailable" && stoppedAddresses.has(entry.address)) continue;
      const stop = stopped.get((live || saved || "").split("#")[1]);
      const temporary = entry.temporary_recommendation === true && !entry.saved && entry.role !== "unavailable";
      const row = makeEl("li", "", entry.address + " · " + labels[entry.role] +
        (temporary ? " · Temporary recommendation" : entry.saved ? " · Saved" : ""));
      const key = entry.save_spec?.split("#")[1];
      if (state.unlocked && !stop && !entry.saved && key) {
        row.classList.add("relay-save-candidate");
        row.appendChild(relaySaveControls(entry.save_spec, key, temporary));
      } else if (state.unlocked && entry.saved && entry.saved_spec) {
        row.dataset.savedRouter = "true";
        row.classList.add("relay-save-candidate");
        if (!stop && canShareRouter(relayConnections, entry)) {
          row.appendChild(routerInvitationButton(entry));
        }
        if (!stop && entry.role === "unavailable" && routerControls) {
          row.appendChild(relayConnectionControl(entry.address, "reconnect", entry.saved_spec, {
            label: "Reconnect saved relay", pending: "Reconnecting…", failure: "Could not reconnect to the saved relay.",
          }));
        }
        if (!stop && !pinsUnavailable && routerControls) {
          row.appendChild(relayConnectionControl(saved.split("#")[0], "replace", saved, {
            label: "Review key replacement", pending: "Checking key…", failure: "Could not verify the replacement key.",
            success: "Verified replacement key saved.",
          }));
        }
        row.appendChild(relayForgetControls(entry.saved_spec));
      }
      if (state.unlocked && !stop && entry.role === "standby" && entry.prefer_spec) {
        row.classList.add("relay-save-candidate");
        row.appendChild(relayConnectionControl(entry.address, "prefer", entry.prefer_spec, {
          label: temporary ? "Make primary for now" : "Make primary",
          pending: "Switching…", failure: "Could not switch to the selected relay.",
        }));
      }
      if (state.unlocked && (live || saved)) {
        row.classList.add("relay-save-candidate");
        addMediaControl(row, live || saved);
        row.appendChild(relayAccessControls(live || saved, Boolean(live), stop));
        if (stop) listedStops.add(stop.spec);
      }
      ul.appendChild(row);
    }
    for (const stop of stopped.values()) {
      if (!state.unlocked || listedStops.has(stop.spec)) continue;
      const [address, key] = stop.spec.split("#");
      const row = makeEl("li", "relay-save-candidate", address + " · " + shortId(key));
      if (denied.has(key)) addMediaControl(row, stop.spec);
      row.appendChild(relayAccessControls(stop.spec, false, stop));
      ul.appendChild(row);
    }
    for (const spec of denied.values()) {
      if (listedDenials.has(spec)) continue;
      const row = makeEl("li", "relay-save-candidate", relayDisplayName(spec));
      addMediaControl(row, spec);
      ul.appendChild(row);
    }
    for (const p of state.connectedPeers) {
      if (!listedRelays.has(p)) {
        ul.appendChild(makeEl("li", "", p));
      }
    }
    if (ul.children.length === 0) {
      ul.appendChild(makeEl("li", "muted-note", "No relay or peer connections."));
    }
  }

  // A saved address alone says nothing about which key is live there now.
  // The daemon lists authenticated connections, including the primary, in restore_targets.
  function canShareRouter(connections, entry) {
    const spec = entry?.saved_spec;
    const sameKey = item => typeof item === "string" && item.split("#")[1] === spec.split("#")[1];
    return entry?.saved === true && !connections.saved_pins_unavailable &&
      (entry.role === "primary" || entry.role === "standby") &&
      typeof spec === "string" && spec.startsWith(entry.address + "#") &&
      completeRouterInvitation(spec) &&
      !connections.blocked_specs?.some(sameKey) && !connections.disconnected_specs?.some(sameKey) &&
      (!entry.prefer_spec || entry.prefer_spec === spec) &&
      Array.isArray(connections.restore_targets) && connections.restore_targets.includes(spec);
  }

  function clearRouterInvitationCopy() {
    if (manualCodeCopy?.router) clearManualCodeCopy();
  }

  function routerInvitationButton(entry) {
    const button = makeEl("button", "btn btn-xs btn-secondary", "Copy router invitation");
    button.type = "button";
    button.setAttribute("aria-label", "Copy router invitation for " + entry.address);
    button.addEventListener("blur", () => {
      // Moving focus to the selected manual field is intentional.
      if (!manualCodeCopy?.field) clearManualCodeCopy(button);
    });
    button.addEventListener("click", async () => {
      if (button.disabled || button.getAttribute("aria-disabled") || !state.unlocked || !button.isConnected ||
          activeModal !== el("modal-mesh") || document.hidden) return;
      clearManualCodeCopy();
      button.focus({ preventScroll: true });
      const request = { button, field: null, router: true };
      manualCodeCopy = request;
      const session = state.mediaSession;
      const current = () => manualCodeCopy === request && state.unlocked && state.mediaSession === session &&
        !document.hidden && document.hasFocus?.() !== false && document.activeElement === button &&
        button.isConnected && activeModal === el("modal-mesh");
      const verify = async () => {
        const { unlocked, relay_connections: connections } = await apiRequest("GET", "/api/v1/status");
        if (!current()) return false;
        const live = connections?.entries?.find(row => row.address === entry.address);
        if (!unlocked || !canShareRouter(connections, live) || live.saved_spec !== entry.saved_spec) {
          showToast("Invitation not copied. The router disconnected or its saved key changed. Reopen Mesh to check it.", "error");
          return false;
        }
        return true;
      };
      // Keep keyboard focus on the button while the clipboard prompt is pending.
      button.setAttribute("aria-disabled", "true");
      try {
        if (!(await verify()) || !current()) return;
        const copied = await copyToClipboard(entry.saved_spec, "router invitation", () => {});
        // Permission prompts can outlive the connection or the user's focus.
        if (copied || !current() || !(await verify()) || !current()) return;
        showManualCodeCopy(request, entry.saved_spec, "router invitation");
        showToast("Select and copy the router invitation manually. Share only with trusted people.", "info");
      } catch (_err) {
        if (current()) showToast("Could not verify the router. Reopen Mesh and try again.", "error");
      } finally {
        button.removeAttribute("aria-disabled");
        if (manualCodeCopy === request && !request.field) clearManualCodeCopy(button);
      }
    });
    return button;
  }

  function relayMediaControl(spec, denied) {
    const [address, key] = spec.split("#");
    const details = makeEl("details");
    details.appendChild(makeEl("summary", "", "Media uploads · " + (denied ? "Off" : "Allowed")));
    details.appendChild(makeEl("p", "muted-note",
      "Applies to new attachment and Space history copies at every address using key " + shortId(key) +
      ". Messages, playback and directory access are unchanged."));
    details.appendChild(makeEl("p", "muted-note", denied ?
      "Allowing uploads can resume scheduled repairs and temporary sharing." :
      "Stopping uploads includes repairs and temporary sharing. Existing copies can remain."));
    details.appendChild(relayConnectionControl(address, denied ? "allow-media" : "deny-media", spec, {
      label: denied ? "Allow media uploads" : "Stop media uploads", pending: "Updating…",
      failure: "Could not change media uploads.",
      success: denied ? "Media uploads allowed for this key." : "Media uploads stopped for this key.",
    }));
    return details;
  }

  function relayAccessControls(spec, live, stop) {
    const group = makeEl("div");
    const [address, key] = spec.split("#");
    if (stop) {
      group.appendChild(makeEl("p", "muted-note", stop.blocked ?
        "Blocked at every address, including after restart." : "Disconnected at every address until you resume or restart."));
      group.appendChild(makeEl("p", "muted-note", "Allowing attempts again does not save the key or guarantee a connection."));
      group.appendChild(relayConnectionControl(address, stop.blocked ? "unblock" : "resume", stop.spec, {
        label: stop.blocked ? "Unblock" : "Resume", pending: "Updating…", failure: "Could not allow this key again.",
        success: "Connection attempts allowed again under your network settings. Saved keys are unchanged.",
      }));
      if (stop.blocked) return group;
    }
    const options = makeEl("details");
    const disconnect = live && !stop;
    options.appendChild(makeEl("summary", "", disconnect ? "Disconnect or block" : "Block this key"));
    options.appendChild(makeEl("p", "muted-note",
      (disconnect ? "Disconnect pauses this key until you resume or restart. " : "") +
      "Blocking lasts until you unblock it. This affects every address using key " + shortId(key) + " and can interrupt delivery."));
    if (disconnect) {
      options.appendChild(relayConnectionControl(address, "disconnect", spec, {
        label: "Disconnect", pending: "Disconnecting…", failure: "Could not disconnect this relay.",
        success: "Disconnected until you resume or restart Wobbegong.",
      }));
    }
    options.appendChild(relayConnectionControl(address, "block", stop?.spec || spec, {
      label: "Block key", pending: "Blocking…", failure: "Could not block this key.",
      success: "Blocked at all addresses until you unblock this key.",
    }));
    group.appendChild(options);
    return group;
  }

  function relayConnectionControl(address, action, peerSpec, { label, pending, failure, success }) {
    const button = makeEl("button", "btn btn-xs " + (action === "block" ? "btn-danger-outline" : "btn-secondary"), label);
    button.type = "button";
    button.dataset.relayAction = action;
    button.setAttribute("aria-label", label + " at " + address);
    button.addEventListener("click", async () => {
      if (!state.unlocked || button.disabled || !button.isConnected) {
        return;
      }
      const session = state.mediaSession;
      button.disabled = true;
      button.textContent = pending;
      const body = { peer_spec: peerSpec };
      try {
        if (action === "replace") {
          const review = await apiRequest("POST", "/api/v1/peers/review-replacement", body);
          const current = () => state.unlocked && session === state.mediaSession &&
            !el("modal-mesh").classList.contains("hidden") &&
            state.relayConnections?.entries?.some(entry => entry.saved && entry.saved_spec === peerSpec);
          if (!current() || !(await confirmRelayReplacement(peerSpec, review))) return;
          if (!current()) throw new Error("The saved entry changed. Review both fingerprints again in Mesh.");
          body.replacement_spec = review.replacement_spec;
          button.textContent = "Replacing…";
        }
        const status = await apiRequest("POST", "/api/v1/peers/" + action, body);
        if (session === state.mediaSession && state.unlocked && applyStatusFields(status)) {
          renderTopRibbon();
          renderMeshModalList();
          if (success && state.unlocked) {
            showToast(success, "success");
            void refreshNetwork();
          }
        }
      } catch (err) {
        if (session === state.mediaSession && state.unlocked) {
          let message = err.code === "internal_error" ? failure : err.message;
          if (err.code === "conflict") {
            message = action === "replace" && !body.replacement_spec ?
              "The relay may still be using the saved key. Reopen Mesh and verify with the operator." :
              "The relay connection changed. Reopen Mesh and review the current entry.";
          } else if (err.code === "forbidden") {
            message = "This router is controlled by the host configuration. Ask the operator before changing it.";
          } else if (action === "deny-media" || action === "allow-media") {
            if (err.code === "relay_key_mismatch") {
              message = "This router or its key changed. Reopen Mesh and review the entry.";
            } else if (err.code === "relay_pin_save_failed") {
              message = "Could not save the media upload setting. Check that this profile is writable.";
            } else if (err.code === "relay_pins_full") {
              message = "The media restriction list is full. Review Media uploads in Mesh and routers.";
            }
          } else if (["disconnect", "block", "unblock", "resume"].includes(action)) {
            if (err.code === "relay_key_mismatch") {
              message = "The selected relay or its key changed. Reopen Mesh to check the current entry.";
            } else if (err.code === "relay_pin_save_failed") {
              message = "Could not update the blocked keys. Check that this profile is writable.";
            } else if (err.code === "relay_pins_full") {
              message = "The list for this action is full. Review existing disconnected and blocked keys in Mesh.";
            }
          }
          showToast(message, "error");
        }
      } finally {
        button.disabled = false;
        button.textContent = label;
      }
    });
    return button;
  }

  let recommendationReview = null;
  const relaySavesPending = new Set();

  function clearRecommendationReview() {
    if (!recommendationReview) return;
    recommendationReview.consent.checked = false;
    recommendationReview.save.disabled = true;
    recommendationReview = null;
  }

  function relaySaveControls(spec, key, temporary) {
    const details = makeEl("details");
    details.appendChild(makeEl("summary", "", temporary ? "Save permanently" : "Save for reconnect"));
    details.appendChild(makeEl("p", "muted-note", temporary
      ? "Saving stops automatic list selection. Other temporary routers can disconnect. " +
        "This key stays saved even if the list expires or the publisher withdraws it."
      : "Compare the key with the relay operator before saving."));
    const actions = makeEl("div", "inline-row");
    const copy = makeEl("button", "compact-code code-copy", shortId(key));
    copy.type = "button";
    copy.setAttribute("aria-label", "Copy relay key");
    copy.addEventListener("click", () => copyCompactCode(copy, key, "relay key"));
    const save = makeEl("button", "btn btn-xs btn-secondary", "Save pinned relay");
    save.type = "button";
    if (temporary) {
      details.classList.add("router-recommendation");
      const label = makeEl("label", "checkbox-row");
      const consent = makeEl("input");
      consent.type = "checkbox";
      consent.autocomplete = "off";
      consent.checked = false;
      save.disabled = true;
      label.appendChild(consent);
      label.appendChild(makeEl("span", "", "I verified this key with the operator and want to keep it."));
      details.appendChild(label);
      consent.addEventListener("change", () => {
        clearRecommendationReview();
        if (consent.checked && details.open && details.isConnected && activeModal === el("modal-mesh")) {
          recommendationReview = { consent, save };
          save.disabled = false;
        }
      });
      details.addEventListener("toggle", () => {
        if (!details.open && recommendationReview?.save === save) clearRecommendationReview();
      });
    }
    save.addEventListener("click", async () => {
      const session = state.mediaSession;
      const review = recommendationReview;
      const current = () => state.unlocked && state.mediaSession === session && save.isConnected &&
        activeModal === el("modal-mesh") && !document.hidden;
      const confirmed = () => details.open && review?.save === save &&
        review === recommendationReview && review.consent.checked;
      if (!current() || save.disabled || relaySavesPending.has(spec) || (temporary && !confirmed())) return;
      relaySavesPending.add(spec);
      save.disabled = true;
      try {
        const body = { peer_spec: spec };
        if (temporary) {
          const { unlocked, relay_connections: live } = await apiRequest("GET", "/api/v1/status");
          if (!current() || !confirmed()) return;
          if (!unlocked || !live?.restore_targets?.includes(spec) || !live.entries?.some(row =>
            row.temporary_recommendation === true && !row.saved && row.save_spec === spec &&
            (row.role === "primary" || row.role === "standby"))) {
            showToast("The recommendation changed. Reopen Mesh and review the router again.", "error");
            return;
          }
          body.confirm_recommendation = true;
        }
        const updated = await apiRequest("POST", "/api/v1/peers/save", body);
        if (current()) {
          state.relayConnections = updated.relay_connections;
          renderMeshModalList();
          showToast("Relay saved for reconnect.", "success");
          if (temporary) void refreshNetwork();
        }
      } catch (err) {
        if (current()) {
          const message = err.code === "conflict" ? "The connection changed. Reopen Mesh and review the router again." :
            err.status === 500 ? "Could not update the saved relay list on this device." : err.message;
          showToast(message, "error");
        }
      } finally {
        relaySavesPending.delete(spec);
        if (temporary && review === recommendationReview) clearRecommendationReview();
        if (!temporary) save.disabled = false;
      }
    });
    actions.appendChild(copy);
    actions.appendChild(save);
    details.appendChild(actions);
    return details;
  }

  function relayForgetControls(spec) {
    const details = makeEl("details");
    details.appendChild(makeEl("summary", "", "Remove saved relay"));
    details.appendChild(makeEl("p", "muted-note",
      "This only forgets the saved key. Live connections and blocks stay in place. Discovery can find this relay again."));
    const actions = makeEl("div", "inline-row");
    const remove = makeEl("button", "btn btn-xs btn-danger-outline", "Remove saved entry");
    remove.type = "button";
    remove.addEventListener("click", async () => {
      const session = state.mediaSession;
      remove.disabled = true;
      try {
        const updated = await apiRequest("POST", "/api/v1/peers/forget", { peer_spec: spec });
        if (session === state.mediaSession && state.unlocked) {
          state.relayConnections = updated.relay_connections;
          renderMeshModalList();
          showToast("Relay removed from the saved reconnect list.", "success");
        }
      } catch (err) {
        if (session === state.mediaSession && state.unlocked) {
          remove.disabled = false;
          showToast(err.code === "relay_key_mismatch" ? "The saved relay key changed. Reopen Mesh and verify it again." : err.message, "error");
        }
      }
    });
    actions.appendChild(remove);
    details.appendChild(actions);
    return details;
  }

  function suggestAccountName() {
    const adjectives = ["bright", "calm", "clear", "gentle", "quiet", "silver", "soft", "sunny"];
    const places = ["bay", "cove", "dune", "harbor", "inlet", "lagoon", "reef", "shore"];
    const [style, place, number] = crypto.getRandomValues(new Uint16Array(3));
    return `${adjectives[style % adjectives.length]}-${places[place % places.length]}-${1000 + number % 9000}`;
  }

  function accountName(field) {
    return field.value.trim() || field.placeholder;
  }

  function updateGateHandlePreview() {
    const aliasVal = accountName(el("gate-create-alias"));
    const domainVal = androidWebView && !state.relayPreviewEnabled ? "" :
      stripDefaultRelayPort(el("gate-create-domain").value.trim());
    el("gate-handle-preview").textContent =
      domainVal
        ? state.publicHandlePublicationEnabled
          ? "Handle address: " + aliasVal.toLowerCase() + "@" + domainVal.toLowerCase()
          : "Public handle lookup is off; share an invite to add contacts"
        : "Create a local account without a relay";
  }

  function renderAll() {
    renderTopRibbon();
    renderLocalAccountFooter();
    renderVaultStageVisibility();
    renderSpaceRail();
    renderSidebar();
    renderConversationHeader();
    renderCallDeck();
    renderTimeline();
    renderTypingIndicatorBar();
    renderComposeStaging();
    renderThreadDrawer();
    renderInspectorMembersPane();
    updateSecurityInspector();
  }

  function relayHostAndPort(address) {
    if (!address.startsWith("[") && address.split(":").length > 2) {
      return { host: "[" + address + "]", port: "19410" };
    }
    const port = /:([0-9]*)$/.exec(address);
    return { host: port ? address.slice(0, port.index) : address, port: port?.[1] || "19410" };
  }

  function looksLikeRelayInvitation(raw) {
    const parts = /^([^#\s]+)#[^#\s]+$/.exec(raw);
    if (!parts || /^WBG0:/i.test(raw)) return false;
    const { host, port } = relayHostAndPort(parts[1]);
    // Leave exact address and key verification to the daemon.
    return /^(?:[a-z0-9_][a-z0-9._-]*|\[[a-f0-9:.]+\])$/i.test(host) &&
      Number(port) > 0 && Number(port) <= 65535 && parts[1] !== host + ":";
  }

  function completeRouterInvitation(raw) {
    return looksLikeRelayInvitation(raw) && /#[A-Za-z0-9_-]{43}$/.test(raw);
  }

  let resetHomeRelayForm;
  let resetSignupForm;
  let cancelSignupPreview;

  // Keep enrollment and relay selection on the same proof and recovery path.
  function bindRelayForm(formId, inputId, submit, signup = false) {
    const form = el(formId);
    const input = el(inputId);
    const actions = el(inputId + "-actions");
    const note = makeEl("p", "muted-note");
    note.setAttribute("role", "status");
    const placeholder = input.placeholder;
    let busy = false;
    let invitation = false;
    let pin = null;
    let generation = 0;
    function setInvitationMode(enabled) {
      invitation = enabled;
      invite.textContent = enabled ? "Use a host" : "Use an invitation";
      input.placeholder = enabled ? "host#public_key or host:port#public_key" : placeholder;
    }
    function setBusy(value) {
      busy = value;
      input.readOnly = value;
      for (const button of [invite, changePort, offline]) button.disabled = value;
    }
    function action(label, handler) {
      const button = makeEl("button", "btn btn-xs btn-secondary", label);
      button.type = "button";
      button.addEventListener("click", () => { if (!busy) handler(); });
      actions.appendChild(button);
      return button;
    }
    const retry = action("Retry", () => form.requestSubmit());
    retry.classList.add("hidden");
    const changePort = action("Change port", () => {
      const raw = input.value.trim();
      const address = raw.split("#")[0];
      if (!address) {
        note.textContent = "Enter the host first, then choose Change port.";
        input.focus();
        return;
      }
      // Keep an invitation's key intact, including during port changes.
      const { host, port } = relayHostAndPort(address);
      const endpoint = host + ":" + port;
      input.value = endpoint + raw.slice(address.length);
      input.focus();
      input.setSelectionRange(host.length + 1, endpoint.length);
      note.textContent = (pin ? "Invitation key included. " : "") + "Type the operator’s TCP port, then submit again.";
      updateGateHandlePreview();
    });
    const invite = action("Use an invitation", () => {
      if (pin) input.value = "";
      pin = null;
      setInvitationMode(!invitation);
      if (signup) updateGateHandlePreview();
      retry.classList.add("hidden");
      note.textContent = invitation ?
        "Paste the operator’s router invitation. The default is TCP 19410. Contact invites are separate." : "";
      input.focus();
      input.select();
    });
    const offline = action(signup ? "Skip host" : "Offline options", () => {
      if (signup) {
        if (invitation) invite.click();
        input.value = "";
        updateGateHandlePreview();
        retry.classList.add("hidden");
        note.textContent = androidWebView ? "After setup, choose a router in Chats → NET." :
          "After setup, Wobbegong uses your network settings. Choose Open offline from the app menu to skip automatic connections.";
      } else {
        note.textContent = androidWebView ? "Choose Offline above, save and restart to turn off mesh connections." :
          "Quit Wobbegong and choose Open offline from the app menu to skip automatic connections. Current connections remain unchanged.";
      }
    });
    actions.appendChild(note);
    function resetRelayInput() {
      generation++;
      pin = null;
      input.value = "";
      setInvitationMode(false);
      setBusy(false);
      retry.classList.add("hidden");
      note.textContent = "";
    }
    if (signup) {
      resetSignupForm = () => {
        cancelSignupPreview?.();
        resetRelayInput();
        el("gate-create-passphrase").value = "";
        updateGateHandlePreview();
      };
      for (const field of [el("gate-create-alias"), el("gate-create-passphrase")]) {
        field.addEventListener("input", () => cancelSignupPreview?.());
      }
    } else {
      resetHomeRelayForm = resetRelayInput;
    }
    input.addEventListener("input", () => {
      if (signup) cancelSignupPreview?.();
      if (!busy) {
        retry.classList.add("hidden");
        const raw = input.value.trim();
        if (completeRouterInvitation(raw)) {
          const [address, key] = raw.split("#");
          pin = { host: relayHostAndPort(address).host, key };
          input.value = address;
          setInvitationMode(true);
        } else if (pin && (raw.includes("#") || relayHostAndPort(raw).host !== pin.host)) {
          // A different host must never silently drop the expected key.
          pin = null;
          note.textContent = "Address changed. Paste the new invitation or choose Use a host.";
        }
        if (pin) note.textContent = "Invitation key included. Changing the host clears it.";
        if (!invitation) note.textContent = "";
      }
    });
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (busy) return;
      const address = input.value.trim();
      const pinned = pin && !address.includes("#") && relayHostAndPort(address).host === pin.host;
      const raw = signup && androidWebView && !state.relayPreviewEnabled ? "" :
        pinned ? address + "#" + pin.key : address;
      if (invitation && !looksLikeRelayInvitation(raw)) {
        note.textContent = "Use host#public_key or host:port#public_key from the operator, or choose Use a host.";
        input.focus();
        return;
      }
      const session = state.mediaSession;
      const attempt = ++generation;
      const current = () => attempt === generation && session === state.mediaSession &&
        input.value.trim() === address && (signup
          ? !state.unlocked && state.vaultStatus === "missing" && !activeModal && !form.classList.contains("hidden")
          : state.unlocked && activeModal === el("modal-mesh"));
      const { host, port } = relayHostAndPort(raw.split("#")[0]);
      const attempted = host.length > 255 || /^WBG0:/i.test(host) ? "Relay" : host + ":" + port;
      if (!current()) return;
      setBusy(true);
      retry.classList.add("hidden");
      // A preview can finish after the owner has changed their mind.
      // Once the create request starts it cannot be cancelled here.
      if (signup) {
        cancelSignupPreview = () => {
          cancelSignupPreview = null;
          generation++;
          setBusy(false);
          note.textContent = "Router check cancelled. Submit again to continue.";
          document.getElementById("relay-trust-dialog")?.close();
        };
      }
      try {
        note.textContent = raw ? "Checking " + attempted + "…" : "";
        const relay = await approvedRelay(raw, () => { note.textContent = "Waiting for relay approval."; }, null, current);
        if (!current()) return;
        if (signup) cancelSignupPreview = null;
        if (relay === null) {
          note.textContent = "Connection cancelled. No changes made.";
          return;
        }
        note.textContent = relay ? "Connecting to " + relay.split("#")[0] + "…" : "";
        await submit(relay);
        if (attempt === generation) note.textContent = pin ? "Invitation key included." : "";
      } catch (error) {
        if (!current()) return;
        if (raw && state.relayPreviewEnabled) {
          note.textContent = attempted + " · " + error.message;
          retry.classList.remove("hidden");
        } else {
          showToast((signup ? "Account creation failed: " : "Server domain selection failed: ") + error.message, "error");
        }
      } finally {
        if (attempt === generation) {
          if (signup) cancelSignupPreview = null;
          setBusy(false);
        }
      }
    });
  }

  // Show only the address of a pasted invitation. The original pin stays in
  // memory for verification until the address is edited or Mesh closes.
  let meshPeerInvitation = "";
  let meshPeerAttempt = 0;

  function clearMeshInputs() {
    resetHomeRelayForm?.();
    clearRecommendationReview();
    clearMeshPeerInput();
  }

  function clearMeshPeerInput() {
    clearRouterInvitationCopy();
    meshPeerAttempt++;
    meshPeerInvitation = "";
    el("mesh-peer-addr").value = "";
    el("mesh-peer-pin-note").textContent = "";
    el("mesh-peer-submit").disabled = false;
  }

  // The preview performs a proof-only handshake. Admission uses the exact
  // returned pin so a DNS or key change during the prompt cannot switch peers.
  async function approvedRelay(raw, awaitingApproval, scan = null, current = null) {
    const host = String(raw || "").trim();
    if (!host || !state.relayPreviewEnabled) return host;
    const session = state.mediaSession;
    let preview;
    try {
      preview = await apiRequest("POST", "/api/v1/server/preview", { domain: host }, scan?.controller.signal);
    } catch (error) {
      if (error.code === "bad_request" || error.code === "invalid_input") {
        throw new Error("Enter a hostname or IP address, optionally followed by a TCP port, such as router.example:19410.");
      }
      if (error.code === "internal_error") {
        throw new Error("Wobbegong couldn’t complete the router check. Retry or ask the operator to confirm the address and port.");
      }
      throw error;
    }
    if ((current && !current()) || (scan && !currentWifiScan(scan))) return null;
    const changed = !preview.peer_spec ||
      (preview.previous_fingerprint && preview.previous_fingerprint !== preview.fingerprint);
    if (!changed && !preview.needs_approval) return preview.peer_spec;
    const dialog = makeEl("dialog", "relay-trust");
    if (!changed) awaitingApproval?.();
    const title = makeEl("h3", "", changed ? "Relay key changed" : "Trust this relay?");
    title.id = "relay-trust-title";
    dialog.append(title, makeEl("strong", "", preview.address));
    dialog.append(makeEl("p", "", changed
      ? "Connection stopped. This could be an impersonator. Keep the saved key. If the operator confirms a planned change through a trusted channel, choose Review key replacement in Mesh."
      : "Compare this fingerprint with the operator if possible. Accepting trusts the relay that answered first. We’ll remember its key for future connections."));
    if (changed) {
      dialog.append(makeEl("p", "", "Expected fingerprint"), makeEl("code", "", preview.previous_fingerprint));
    }
    dialog.append(makeEl("p", "", changed ? "Received fingerprint" : "Fingerprint"),
      makeEl("code", "", preview.fingerprint));
    const copy = makeEl("button", "btn btn-xs btn-secondary", "Copy fingerprint");
    copy.addEventListener("click", () => copyToClipboard(preview.fingerprint, "fingerprint"));
    dialog.appendChild(copy);
    const actions = makeEl("div", "relay-trust-actions");
    const cancel = makeEl("button", "btn btn-secondary", changed ? "Close" : "Cancel");
    cancel.addEventListener("click", () => dialog.close());
    actions.appendChild(cancel);
    if (!changed) {
      const details = makeEl("details", "");
      details.append(makeEl("summary", "", "Public key"), makeEl("code", "", preview.peer_spec.split("#")[1]));
      dialog.appendChild(details);
      const trust = makeEl("button", "btn btn-emerald", "Trust and connect");
      trust.addEventListener("click", () => dialog.close("trust"));
      actions.appendChild(trust);
    }
    dialog.appendChild(actions);
    if (scan) scan.dialog = dialog;
    const decision = await showRelayTrustDialog(dialog);
    if (state.mediaSession !== session) return null;
    if (changed) throw new Error(RELAY_KEY_MISMATCH);
    return decision === "trust" ? preview.peer_spec : null;
  }

  // A mismatched connection never brings the user here. Only a separate
  // review of an existing saved key may offer a replacement.
  async function confirmRelayReplacement(spec, review) {
    const [address] = spec.split("#");
    const replacement = review.replacement_spec;
    const fingerprint = value => typeof value === "string" && /^SHA256:[A-Za-z0-9+/]{43}$/.test(value);
    if (review.peer_spec !== spec || typeof replacement !== "string" || replacement === spec ||
        !replacement.startsWith(address + "#") || !/^[A-Za-z0-9_-]{43}$/.test(replacement.slice(address.length + 1)) ||
        !fingerprint(review.old_fingerprint) || !fingerprint(review.new_fingerprint) ||
        review.old_fingerprint === review.new_fingerprint) {
      throw new Error("Couldn’t verify both keys for this address. Keep the saved key and check with the operator.");
    }
    const dialog = makeEl("dialog", "relay-trust");
    const title = makeEl("h3", "", "Replace the saved router key?");
    title.id = "relay-trust-title";
    dialog.append(title, makeEl("strong", "", address), makeEl("p", "",
      "A different key could mean an impersonator. Verify both full fingerprints with the operator through a separate trusted channel. If either differs, cancel."));
    const checks = [];
    const actions = makeEl("div", "relay-trust-actions");
    const cancel = makeEl("button", "btn btn-secondary", "Cancel");
    cancel.autofocus = true;
    cancel.addEventListener("click", () => dialog.close());
    const apply = makeEl("button", "btn btn-danger-outline", "Replace saved key");
    apply.disabled = true;
    for (const [name, value] of [["saved", review.old_fingerprint], ["replacement", review.new_fingerprint]]) {
      const label = makeEl("label", "checkbox-row");
      const check = makeEl("input");
      check.type = "checkbox";
      checks.push(check);
      check.addEventListener("change", () => { apply.disabled = !checks.every(box => box.checked); });
      label.append(check, makeEl("span", "", "I verified the " + name + " fingerprint."));
      dialog.append(makeEl("p", "", name === "saved" ? "Saved fingerprint" : "Replacement fingerprint"),
        makeEl("code", "", value), label);
    }
    apply.addEventListener("click", () => {
      if (checks.every(box => box.checked)) dialog.close("replace");
    });
    actions.append(cancel, apply);
    dialog.append(makeEl("p", "", "Wobbegong will connect with the new key and save it for this address."), actions);
    return await showRelayTrustDialog(dialog) === "replace" && checks.every(box => box.checked);
  }

  async function showRelayTrustDialog(dialog) {
    if (document.getElementById("relay-trust-dialog")) return "";
    dialog.id = "relay-trust-dialog";
    dialog.setAttribute("aria-labelledby", "relay-trust-title");
    document.body.appendChild(dialog);
    try {
      const closed = new Promise(resolve => dialog.addEventListener("close", resolve, { once: true }));
      dialog.showModal();
      await closed;
      return dialog.returnValue;
    } finally {
      dialog.remove();
      resumeCoveredConversation();
    }
  }

  /* User Actions & Mutations */
  async function createAccount(alias, passphrase, relay) {
    const homeDomain = stripDefaultRelayPort(relay);
    const res = await apiRequest("POST", "/api/v1/account/create", {
      alias,
      passphrase,
      ...(relay ? { home_domain: relay } : {}),
    });
    applyVaultActivation(res);
    state.homeDomain = homeDomain;
    closeModals();
    showToast("Created account: " + (res.address || alias), "success");
    await refreshDaemonStatus();
    if (relay && !state.relayAddr) {
      showToast("Account created locally. Relay unavailable. Retry in Mesh.", "info");
    }
  }

  async function selectServerDomain(cleaned) {
    if (!cleaned) {
      return;
    }
    const res = await apiRequest("POST", "/api/v1/server/select", { domain: cleaned });
    if (!applyStatusFields(res)) {
      return;
    }
    if (!state.homeDomain) {
      state.homeDomain = stripDefaultRelayPort(cleaned);
    }
    renderTopRibbon();
    renderMeshModalList();
    renderLocalAccountFooter();
    updateSecurityInspector();
    showToast("Switched active server domain to " + computeActiveDomainLabel(), "success");
  }

  async function resolveContactByHandle(rawAddress, rawAlias) {
    const address = String(rawAddress || "").trim();
    const alias = String(rawAlias || "").trim();
    if (!address) {
      return;
    }
    const res = await apiRequest("POST", "/api/v1/contacts/resolve", {
      address,
      alias: alias || null,
    });
    const normalized = normalizeContact(res.contact || res);
    closeModals();
    await refreshContacts();
    const cid = (normalized && normalized.contact_id) || res.contact_id;
    if (dmRemoved(cid)) {
      showToast("Restore this contact in Account and Vault → Removed contacts.", "info");
      return;
    }
    if (cid) {
      await selectDmContact(cid);
    }
    showToast("Connected via handle: " + address, "success");
  }

  async function submitMessageEdit(edit) {
    if (!state.unlocked || state.messageEdit !== edit || edit.saving) return;
    const { messageId, text: rawBody } = edit;
    const session = state.mediaSession;
    const body = String(rawBody || "").trim();
    if (!body) {
      showToast("Enter a message or choose Delete.", "error");
      return;
    }
    edit.saving = true;
    try {
      const res = await apiRequest(
        "POST",
        "/api/v1/messages/" + encodeURIComponent(messageId) + "/edit",
        { body }
      );
      if (session !== state.mediaSession || findMessageById(messageId)?.deleted) return;
      const updated = res.message || res;
      const finished = state.messageEdit === edit && edit.text === rawBody;
      const restore = finished && el(edit.listId).querySelector?.(".msg-edit-box")?.contains(document.activeElement);
      if (finished) state.messageEdit = null;
      applyMessageChange({
        message_id: messageId, body: updated.body ?? body, edited_at_ms: updated.edited_at_ms,
        edit_verified: hasVerifiedEdit(updated),
      }, false);
      if (restore) focusEditTrigger(edit);
      showToast("Updated encrypted message.", "success");
    } catch (err) {
      if (session !== state.mediaSession) return;
      showToast("Message edit failed: " + err.message, "error");
    } finally {
      edit.saving = false;
    }
  }

  const VAULT_LOCK_CHANGED = "Vault was locked while this request was in progress. Unlock it again.";

  async function unlockVault(passphrase) {
    try {
      const res = await apiRequest("POST", "/api/v1/account/unlock", { passphrase });
      applyVaultActivation(res);
    } catch (err) {
      if (returningToBrowserPairing || state.unlocked) return;
      if (err.message === VAULT_LOCK_CHANGED) {
        state.vaultUnlockError = null;
        showToast(VAULT_LOCK_CHANGED, "error");
      } else if (err.code === "invalid_passphrase") {
        state.vaultUnlockError = { passphrase: true, message: androidWebView
          ? "Could not unlock this phone’s vault. Check the original passphrase and try again. There is no reset."
          : "Vault could not be unlocked. Check the passphrase and that both files belong to the same vault." };
      } else if (err.code === "invalid_vault" || err.code === "not_found") {
        state.vaultUnlockError = { folder: true, message: androidWebView
          ? "Could not open this phone’s vault. Keep the app and its data intact. Check that you’re using the original Android user profile."
          : err.code === "invalid_vault"
          ? "Invalid Wobbegong vault. Choose the folder with your original vault.db and matching vault.salt."
          : "No account was found in the selected vault. Check the folder you used with your account." };
      } else {
        state.vaultUnlockError = { message: vaultStorageAdvice(err) ||
          "Vault could not be unlocked. Check that Wobbegong is running and try again." };
      }
      renderVaultDiscovery();
      return;
    }
    state.vaultUnlockError = null;
    closeModals();
    showToast("Unlocked SQLCipher vault.", "success");
    await refreshDaemonStatus();
  }

  function setGateTab(target) {
    if (target !== "create") cancelSignupPreview?.();
    document.querySelectorAll("[data-gate-tab]").forEach((b) => {
      const selected = b.dataset.gateTab === target;
      b.classList.toggle("active", selected);
      b.setAttribute("aria-pressed", String(selected));
    });
    el("gate-unlock-form").classList.toggle("hidden", target !== "unlock");
    el("gate-create-form").classList.toggle("hidden", target !== "create");
  }

  function clearBrowserVault() {
    document.getElementById("relay-trust-dialog")?.close();
    state.vaultViewRequiresUnlock = true;
    if (!state.unlocked && !state.account) {
      return;
    }
    state.unlocked = false;
    state.account = null;
    purgeUnlockedClientState();
    setGateTab("unlock");
    closeModals();
    renderAll();
  }

  function observeVaultLock(generation) {
    if (!Number.isSafeInteger(generation) || generation < 0) {
      return true;
    }
    const previous = state.vaultLockGeneration;
    if (previous !== null && generation < previous) {
      return false;
    }
    state.vaultLockGeneration = generation;
    if (previous !== null && generation > previous) {
      clearBrowserVault();
    }
    return true;
  }

  function applyVaultActivation(account) {
    if (!observeVaultLock(account.vault_lock_generation)) {
      throw new Error(VAULT_LOCK_CHANGED);
    }
    // Ignore status responses requested before this browser opened the vault.
    state.mediaSession += 1;
    androidShareTarget = null;
    state.offlineDmCodes = false;
    if (offlineDm) closeModals();
    clearOfflineSaveSubmissions();
    clearVaultPanel();
    state.vaultViewRequiresUnlock = false;
    state.account = account;
    state.unlocked = true;
    syncDmVideoPreference(account);
  }

  async function lockVault() {
    const session = state.mediaSession;
    clearPassphraseCheck();
    if (voiceNote) {
      closeModals();
    }
    void stopSharingScreen();
    void stopCallCamera();
    clearCallCameraView();
    try {
      const locked = await apiRequest("POST", "/api/v1/account/lock", {});
      if (locked.locked !== true) {
        throw new Error("vault_lock_unconfirmed");
      }
      if (observeVaultLock(locked.vault_lock_generation) && (state.mediaSession === session || !state.unlocked)) {
        clearBrowserVault();
        showToast("Vault locked.", "info");
      }
    } catch (_err) {
      if (state.mediaSession === session) {
        clearBrowserVault();
      }
      if (!returningToBrowserPairing && !state.unlocked) {
        showToast("This browser cleared its vault view. The daemon did not confirm the lock.", "error");
      }
    }
  }

  function sendResultUnknown(err) {
    return !Number.isInteger(err.status) ||
      (err.status >= 500 && err.status !== 507 && err.code !== "local_request_busy");
  }

  function randomHexId() {
    return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
      byte.toString(16).padStart(2, "0")).join("");
  }

  async function sendPrimaryMessage() {
    const scope = currentScope();
    if (scope?.kind === "dm" && dmBlocked(scope.id)) {
      showToast(contactPolicyLabel(scope.id), "info");
      return;
    }
    if (scope?.kind === "dm" && verificationRequired(scope.id)) {
      openVerifyContactModal(scope.id);
      return;
    }
    const draft = activeComposeDraft();
    if (!draft) {
      showToast("Select a DM contact or Space channel first.", "error");
      return;
    }
    const bodyInput = el("compose-input");
    const text = bodyInput.value;
    const body = text.trim();
    const staged = stagedAttachmentsForScope(scope);
    if (draft.sending || (!body && staged.length === 0 && !draft.embed)) {
      return;
    }

    const { revision, reply, embed } = draft;
    const replyToId = reply?.message_id || null;
    if (scope.kind === "dm") draftVideoChoices(staged);
    const attachments = staged.filter(({ reusedAttachment }) => !reusedAttachment)
      .map(({ attachment, altText, smallerVideoFor }) => {
        const file = { ...attachment };
        // A reused file never inherits a relationship to an earlier DM.
        delete file.smaller_video_for;
        if (scope.kind === "dm" && smallerVideoFor) file.smaller_video_for = smallerVideoFor;
        if (altText !== undefined) file.alt_text = altText.trim() || undefined;
        return file;
      });
    const references = { gif: [], video: [], image: [], commons: [] };
    for (const { reusedAttachment, reusedAttachmentKind, altText } of staged) {
      if (reusedAttachment) {
        references[reusedAttachmentKind].push(altText === undefined ? reusedAttachment :
          { ...reusedAttachment, alt_text: altText.trim() });
      }
    }
    const session = state.mediaSession;
    const history = scope.kind === "dm" ? state.dmHistory : null;
    draft.sending = true;
    for (const entry of staged) {
      entry.sending = true;
    }
    renderComposeStaging();

    try {
      let res = null;
      if (scope.kind === "dm") {
        const request = {
          body,
          reply_to_id: replyToId,
          attachments,
          ...(references.gif.length ? { reused_gifs: references.gif } : {}),
          ...(references.video.length ? { reused_videos: references.video } : {}),
          ...(references.image.length ? { reused_images: references.image } : {}),
          ...(references.commons.length ? { reused_commons: references.commons } : {}),
          embed,
        };
        const sendOnce = state.dmSendDeduplication || Boolean(draft.dmSendAttempt);
        if (sendOnce) {
          const payload = JSON.stringify(request);
          if (draft.dmSendAttempt?.payload !== payload) {
            draft.dmSendAttempt = { payload, operationId: randomHexId() };
          }
          request.operation_id = draft.dmSendAttempt.operationId;
        }
        const action = sendOnce ? "/send-once" : "/send";
        res = await apiRequest("POST", "/api/v1/dms/" + encodeURIComponent(scope.id) + action, request);
        if (request.operation_id && !res.message?.message_id) {
          throw new Error("direct_send_result_unknown");
        }
      } else {
        res = await apiRequest(
          "POST",
          "/api/v1/channels/" + encodeURIComponent(scope.id) + "/send",
          {
            body,
            thread_root_id: null,
            reply_to_id: replyToId,
            attachments,
            embed,
          }
        );
      }

      if (session !== state.mediaSession) {
        return;
      }
      draft.dmSendAttempt = null;
      const sent = normalizeMessage(res.message || res, scope.kind, scope.id);
      if (sent) {
        upsertMessageInState(sent);
      }
      const active = activeComposeDraft() === draft;
      if (draft.revision === revision && (active ? bodyInput.value : draft.text) === text) {
        draft.text = "";
        draft.dismissedUrl = null;
        if (active) {
          bodyInput.value = "";
        }
      }
      if (draft.reply === reply) {
        draft.reply = null;
      }
      if (draft.embed === embed) {
        draft.embed = null;
      }
      state.stagedAttachments = state.stagedAttachments.filter((item) => !staged.includes(item));
      if (active && history?.anchor && state.dmHistory === history) {
        void refreshDmHistory(scope.id, { anchor: null });
      } else {
        renderTimeline();
        if (active && scope.kind === "dm" && !state.dmHistory?.anchor) {
          const timeline = el("message-timeline");
          timeline.scrollTop = timeline.scrollHeight;
        }
      }
    } catch (err) {
      if (session === state.mediaSession) {
        if (sendResultUnknown(err)) {
          const canRetry = scope.kind === "dm" && draft.dmSendAttempt && activeComposeDraft() === draft &&
            draft.revision === revision && bodyInput.value === text;
          showToast(canRetry ? "The send result is unknown. Send this draft unchanged to retry the same DM." :
            "The send result is unknown. Check the conversation before sending again.", "error");
        } else if (err.code === "dm_contact_blocked") {
          showToast(err.message, "error");
          void refreshContacts().catch(() => {});
        } else if (err.code === "relay_tunnel_required" || err.code === "attachment_audience_mismatch") {
          showToast(err.message, "error");
        } else if (err.status === 403 && scope.kind === "dm") {
          showToast("Check this contact’s safety code and your verification settings before sending.", "error");
          void refreshDaemonStatus();
        } else {
          showToast(Object.values(references).some((items) => items.length) && [404, 409].includes(err.status)
            ? "Could not reuse the saved attachment. Remove it and select a result again."
            : "Send failed: " + err.message, "error");
        }
      }
    } finally {
      draft.sending = false;
      for (const entry of staged) {
        entry.sending = false;
      }
      if (session === state.mediaSession) {
        renderComposeStaging();
        // A send can reveal a missing forwarding link without changing the peer count.
        if (scope.kind === "dm" && state.network && state.relayAddr) void refreshNetwork();
      }
    }
  }

  async function sendThreadReply() {
    const draft = state.visibleThreadDraft;
    const input = el("thread-compose-input");
    const text = input.value;
    if (!text.trim() || !draft || draft.sending || state.navMode !== "space" ||
        state.activeSpaceId !== draft.spaceId || state.activeChannelId !== draft.channelId ||
        state.activeThreadRootId !== draft.rootId) return;
    const { channelId, rootId, revision } = draft;
    const current = () => state.unlocked && state.threadDrafts.get(draft.key) === draft &&
      state.spaces.some(space => space.space_id === draft.spaceId &&
        space.channels.some(channel => channel.channel_id === channelId));
    if (!current()) return;
    const messages = state.messagesByScope.get(scopeKey("channel", channelId)) || [];
    const root = messages.find(msg => msg.message_id === rootId && !msg.thread_root_id);
    if (!root && !messages.some(msg => msg.thread_root_id === rootId)) return;
    draft.text = text;
    draft.sending = true;
    bindThreadDraft(draft);
    try {
      const res = await apiRequest(
        "POST", "/api/v1/channels/" + encodeURIComponent(channelId) + "/send",
        {
          body: text.trim(),
          thread_root_id: rootId,
          reply_to_id: root && !root.deleted ? rootId : null,
          attachments: [],
          embed: null,
        }
      );
      if (!current()) return;
      const sent = normalizeMessage(res.message || res, "channel", channelId);
      if (sent && sent.scope_kind === "channel" && sent.scope_id === channelId &&
          sent.thread_root_id === rootId) upsertMessageInState(sent);
      if (revision === draft.revision && (state.visibleThreadDraft !== draft || input.value === text)) {
        draft.text = "";
        if (state.visibleThreadDraft === draft) input.value = "";
      }
      if (state.navMode === "space" && state.activeChannelId === channelId) {
        renderTimeline();
        renderThreadDrawer();
      }
    } catch (err) {
      if (current()) showToast("Thread reply failed. Your draft is still in that thread.", "error");
    } finally {
      draft.sending = false;
      if (current()) {
        if (state.visibleThreadDraft === draft) bindThreadDraft(draft);
        else if (!draft.text) state.threadDrafts.delete(draft.key);
      }
    }
  }

  async function toggleReaction(msg, emoji, remove) {
    const session = state.mediaSession;
    const scope = currentScope();
    const messageId = msg.message_id;
    const target = findMessageById(messageId);
    if (!state.unlocked || !target || target.deleted || scope?.kind !== msg.scope_kind ||
        scope.id !== msg.scope_id || target.scope_id !== msg.scope_id || target.scope_kind !== msg.scope_kind ||
        (scope.kind === "dm" ? dmBlocked(scope.id) || dmRemoved(scope.id) : !hasSpaceChannel(scope.id))) return;
    const previous = target.reactions;
    try {
      const res = await apiRequest(
        "POST",
        "/api/v1/messages/" + encodeURIComponent(messageId) + "/react",
        { emoji, remove: Boolean(remove) }
      );
      // A newer live event may already have superseded this POST response.
      if (session === state.mediaSession && state.unlocked && target === findMessageById(messageId) &&
          !target.deleted && target.reactions === previous && res.reactions !== undefined) {
        target.reactions = res.reactions;
        refreshReactionCards(target);
      }
    } catch (err) {
      if (session === state.mediaSession && state.unlocked) showToast("Reaction failed: " + err.message, "error");
    }
  }

  async function deleteMessage(messageId) {
    const session = state.mediaSession;
    try {
      const result = await apiRequest(
        "POST",
        "/api/v1/messages/" + encodeURIComponent(messageId) + "/delete",
        {}
      );
      if (session !== state.mediaSession) return;
      if (!findMessageById(messageId)?.deleted) applyMessageChange({ message_id: messageId }, true);
      if (result?.dm_retraction_queued === true) {
        showToast("Deleted here. Removal request queued. The recipient may still have a copy.", "info");
      } else if (result?.dm_retraction_queued === false) {
        showToast("Deleted here only. This managed mesh does not send removal requests.", "info");
      } else {
        showToast("Message deleted. Others may have saved copies.", "info");
      }
    } catch (err) {
      if (session !== state.mediaSession) return;
      showToast("Could not delete message: " + err.message, "error");
    }
  }

  function clearSpaceRevokeReview(message = "") {
    const scope = state.spaceInviteScope;
    if (scope) scope.revoke = null;
    el("space-revoke-review").classList.add("hidden");
    for (const id of ["recipient", "account", "space", "record-warning"]) {
      el("space-revoke-" + id).textContent = "";
    }
    el("space-revoke-status").textContent = message;
    el("space-revoke-submit").classList.remove("hidden");
    el("space-revoke-submit").disabled = el("space-revoke-member-input").disabled = Boolean(scope?.revoking);
  }

  function matchesSpaceRevoke(space, memberId, review) {
    const contact = state.contacts.find(c => c.contact_id === memberId);
    return space && space.owner_id !== memberId && space.members.includes(memberId) &&
      space.space_id === review?.space_id && space.name === review.space_name &&
      space.epoch === review.epoch && space.owner_id === review.owner_id &&
      space.legacy_record === review.legacy_record && memberId === review.member_id &&
      review.alias === (contact?.alias ?? null) && review.verified === Boolean(contact?.verified) &&
      JSON.stringify(review.members) === JSON.stringify([...space.members].sort());
  }

  function spaceMemberControlsVisible() {
    return inspectorVisible() && !el("inspector-members-pane").classList.contains("hidden") && !activeModal;
  }

  async function reviewSpaceRevoke(memberId) {
    const scope = state.spaceInviteScope;
    const owner = scope && currentOwnedSpace(scope.spaceId);
    if (!owner || scope.revoking || scope.epoch !== owner.epoch || !spaceMemberControlsVisible()) return;
    clearSpaceRevokeReview();
    if (memberId === owner.owner_id || !owner.members.includes(memberId)) {
      clearSpaceRevokeReview("Choose a current member other than yourself.");
      return;
    }
    clearSpaceInviteReview();
    const input = el("space-revoke-member-input");
    input.value = memberId;
    const request = scope.revoke = { memberId };
    const current = () => scope === state.spaceInviteScope && scope.revoke === request &&
      input.value.trim() === memberId && spaceMemberControlsVisible();
    const status = el("space-revoke-status");
    status.textContent = "Checking this member…";
    el("space-revoke-submit").disabled = true;
    try {
      const review = await apiRequest("POST", "/api/v1/spaces/" + encodeURIComponent(scope.spaceId) +
        "/revoke-review", { member_id: memberId });
      if (!current()) return;
      if (!matchesSpaceRevoke(currentOwnedSpace(scope.spaceId), memberId, review)) {
        clearSpaceRevokeReview("The Space or contact changed. Check the roster and review again.");
        return;
      }
      request.review = review;
      status.textContent = "";
      el("space-revoke-recipient").textContent = review.alias === null ? "Not in your contacts" :
        review.alias + (review.verified ? " · Verified contact" : " · Unverified contact");
      el("space-revoke-account").textContent = review.member_id;
      el("space-revoke-space").textContent = "Remove from “" + review.space_name + "”?";
      el("space-revoke-record-warning").textContent = spaceRecordWarning(review.legacy_record, true);
      el("space-revoke-submit").classList.add("hidden");
      el("space-revoke-review").classList.remove("hidden");
      el("space-revoke-cancel").focus();
    } catch {
      if (current()) clearSpaceRevokeReview("Review unavailable. Check the roster and your app version before trying again.");
    }
  }

  async function confirmSpaceRevoke() {
    const scope = state.spaceInviteScope;
    if (!scope?.revoke?.review || scope.revoking || !spaceMemberControlsVisible()) return;
    const { memberId, review } = scope.revoke;
    const spaceId = scope.spaceId;
    if (memberId !== el("space-revoke-member-input").value.trim() ||
        !matchesSpaceRevoke(currentOwnedSpace(spaceId), memberId, review)) {
      clearSpaceRevokeReview("The Space or contact changed. Review removal again.");
      return;
    }
    scope.revoking = true;
    clearSpaceRevokeReview("Removing member…");
    el("space-revoke-status").focus();
    try {
      const res = await apiRequest(
        "POST",
        "/api/v1/spaces/" + encodeURIComponent(spaceId) + "/revoke-reviewed",
        { member_id: memberId, review, confirm: true }
      );
      if (scope !== state.spaceInviteScope) return; // A new epoch may already have arrived.
      const space = currentOwnedSpace(spaceId);
      if (!space || res.space_id !== spaceId || !Number.isSafeInteger(res.new_epoch) ||
          res.new_epoch <= review.epoch || !matchesSpaceRevoke(space, memberId, review)) {
        throw new Error("unconfirmed");
      }
      space.epoch = res.new_epoch;
      space.members = space.members.filter((id) => id !== memberId);
      if (!space.revoked_members.includes(memberId)) space.revoked_members.push(memberId);
      renderSpaceRail();
      renderSidebar();
      renderConversationHeader();
      renderInspectorMembersPane();
      updateSecurityInspector();
      showToast("Revoked access and rotated Space keys.", "success");
    } catch (err) {
      if (scope !== state.spaceInviteScope) return;
      scope.revoking = false;
      clearSpaceRevokeReview(err.status === 409 ? "The Space or contact changed. Review removal again." :
        "Removal not confirmed. Check the roster before trying again.");
      if (err.status === 409) await Promise.allSettled([refreshSpaces(), refreshContacts(false)]);
    }
  }

  function openContactInviteModal(action) {
    clearManualCodeCopy(el("btn-copy-invite-code"));
    const views = {
      handle: { title: "Add by handle", focus: "resolve-handle-input" },
      create: { title: "Create invite", focus: "btn-generate-invite" },
      accept: { title: "Accept invite", focus: "accept-invite-code" },
    };
    const view = views[action];
    for (const section of Object.keys(views)) {
      el("invite-section-" + section).classList.toggle("hidden", Boolean(view) && section !== action);
    }
    const title = el("contact-invite-title");
    title.textContent = view?.title || "Add a contact";
    openModal("modal-invites");
    (view ? el(view.focus) : title).focus();
    if (!view || action === "create") {
      void loadActiveContactInvites();
    }
  }

  function clearGeneratedInvite() {
    generatedInvite = null;
    clearManualCodeCopy(el("btn-copy-invite-code"));
    el("generated-invite-code").textContent = "";
    el("generated-invite-expiry").textContent = "";
    el("generated-invite-box").classList.add("hidden");
  }

  let activeInvitesRequest = 0;
  async function loadActiveContactInvites() {
    if (!state.unlocked) {
      return;
    }
    const session = state.mediaSession;
    const request = ++activeInvitesRequest;
    const isCurrent = () => state.unlocked && state.mediaSession === session && request === activeInvitesRequest;
    const status = el("active-invites-status");
    const list = el("active-invites-list");
    status.textContent = "Loading active invites…";
    try {
      const result = await apiRequest("GET", "/api/v1/invites");
      if (!isCurrent()) {
        return;
      }
      const inactive = generatedInvite?.id && !result.invites.some(invite => invite.invite_id === generatedInvite.id);
      const rows = result.invites.map((invite) => {
        const label = "Invite " + invite.invite_id.slice(0, 12);
        const expiry = new Date(invite.expires_at_ms).toLocaleString();
        const row = makeEl("li", "");
        const button = makeEl("button", "btn btn-xs btn-secondary", "Revoke");
        button.type = "button";
        button.setAttribute("aria-label", "Revoke " + label.toLowerCase());
        button.addEventListener("click", async () => {
          if (!state.unlocked || state.mediaSession !== session) {
            return;
          }
          button.disabled = true;
          try {
            await apiRequest("POST", "/api/v1/invites/revoke", { invite_id: invite.invite_id });
          } catch (err) {
            if (err.status !== 404) {
              if (state.unlocked && state.mediaSession === session) {
                showToast("Could not revoke the invite.", "error");
                button.disabled = false;
              }
              return;
            }
          }
          if (state.unlocked && state.mediaSession === session) {
            if (generatedInvite?.id === invite.invite_id) {
              clearGeneratedInvite();
            }
            if (row.parentNode === list) {
              list.removeChild(row);
            }
            await loadActiveContactInvites();
          }
        });
        row.appendChild(makeEl("span", "muted-note", label + " · Expires " + expiry + " "));
        row.appendChild(button);
        return row;
      });
      list.replaceChildren(...rows);
      if (inactive) clearGeneratedInvite();
      status.textContent = inactive ? "That code is no longer active. Generate a new one if needed." :
        rows.length ? "" : "No active invites.";
    } catch (_err) {
      if (isCurrent()) {
        status.textContent = "Could not load active invites.";
      }
    }
  }

  function setInviteAcceptanceBusy(busy) {
    el("btn-submit-invite").disabled = busy;
    el("accept-invite-code").readOnly = busy;
    el("accept-invite-alias").readOnly = busy;
  }

  function inviteAcceptanceVisible() {
    return !el("modal-invites").classList.contains("hidden") &&
      !el("invite-section-accept").classList.contains("hidden");
  }

  async function acceptContactInvite() {
    const codeInput = el("accept-invite-code");
    const aliasInput = el("accept-invite-alias");
    const feedback = el("accept-invite-status");
    const code = codeInput.value.trim();
    if (!state.unlocked || !inviteAcceptanceVisible() || !code || el("btn-submit-invite").disabled) {
      return;
    }
    const session = state.mediaSession;
    const isCurrent = () => state.unlocked && state.mediaSession === session;
    setInviteAcceptanceBusy(true);
    feedback.textContent = "Accepting invite…";
    let contact;
    try {
      contact = normalizeContact(await apiRequest("POST", "/api/v1/invites/accept", {
        invite_code: code,
        alias: aliasInput.value.trim() || null,
      }));
      if (!contact) {
        throw new Error("Missing contact");
      }
    } catch (err) {
      if (isCurrent()) {
        feedback.textContent = err.code === "dm_contact_blocked" ? "This contact is blocked. Check Removed contacts in Account and Vault or unblock DMs in Inspector → Security." :
          ["request_sender_blocked", "relay_tunnel_required", "invite_route_incompatible"].includes(err.code) ? err.message :
          err.message === "invite_revoked" ? "This invite was revoked. Ask for a new code." :
          err.status === 410 ? "This invite expired. Ask for a new code." :
          err.status === 409 ? "This invite is already in use or conflicts with a saved contact. Ask for a new code." :
          err.status === 400 ? "Check the invite code or handle and try again." :
          "Could not accept the invite. Check your connection and try again.";
        if (!inviteAcceptanceVisible()) {
          showToast(feedback.textContent, "error");
        }
      }
      return;
    } finally {
      if (isCurrent()) {
        setInviteAcceptanceBusy(false);
      }
    }
    if (!isCurrent()) {
      return;
    }
    codeInput.value = "";
    aliasInput.value = "";
    if (dmRemoved(contact.contact_id)) {
      feedback.textContent = "Restore this contact in Account and Vault → Removed contacts.";
      return;
    }
    feedback.textContent = "";
    upsertContact(contact);
    if (inviteAcceptanceVisible()) {
      const history = selectDmContact(contact.contact_id);
      if (contact.safety_code && !contact.verified) {
        openVerifyContactModal(contact.contact_id);
      } else {
        closeModals();
        showToast("Contact added.", "success");
      }
      await history;
    } else {
      renderSidebar();
      renderConversationHeader();
      updateSecurityInspector();
      showToast("Contact added. Open the conversation to compare safety codes.", "success");
    }
  }

  let pendingVerification = null;

  function formatSafetyCode(raw) {
    const code = raw.trim();
    if (/^\d{60}$/.test(code)) return code.match(/\d{5}/g).join("-");
    if (/^\d{5}(?:[- ]\d{5}){11}$/.test(code)) return code.replaceAll(" ", "-");
    return null;
  }

  function verificationFeedback(message = "", invalid = false) {
    el("verify-code-feedback").textContent = message;
    const input = el("verify-safety-input");
    if (invalid) {
      input.setAttribute("aria-invalid", "true");
      input.focus();
    } else {
      input.removeAttribute("aria-invalid");
    }
  }

  function renderVerificationName(contact) {
    el("verify-contact-name").textContent = contact.alias;
    const identity = sameNameIdentity(contact);
    const warning = el("verify-name-warning");
    const text = identity ? "Separate accounts use this name. You selected " + identity +
      ". Compare all 60 digits for this account, even if you verified another one." : "";
    if (warning.textContent !== text) warning.textContent = text;
  }

  function openVerifyContactModal(contactId) {
    const contact = state.contacts.find((c) => c.contact_id === contactId);
    if (!state.unlocked || !contact?.safety_code) {
      return;
    }
    const code = formatSafetyCode(contact.safety_code);
    if (!code) {
      showToast("The saved safety code is incomplete. Reopen the conversation and try again.", "error");
      return;
    }
    clearContactVerification();
    renderVerificationName(contact);
    el("verify-local-code").value = code;
    el("verify-code-groups").replaceChildren(...code.split("-").map((group) => makeEl("span", "", group)));
    el("verify-contact-form").dataset.contactId = contact.contact_id;
    openModal("modal-verify");
    el("verify-safety-input").focus();
  }

  function clearContactVerification() {
    pendingVerification = null;
    clearManualCodeCopy(el("btn-copy-safety-code"));
    el("verify-contact-name").textContent = "";
    el("verify-name-warning").textContent = "";
    el("verify-local-code").value = "";
    el("verify-code-groups").replaceChildren();
    el("verify-safety-input").value = "";
    el("verify-safety-input").readOnly = false;
    el("verify-code-submit").disabled = false;
    verificationFeedback();
    delete el("verify-contact-form").dataset.contactId;
  }

  async function copyToClipboard(text, label, onDenied) {
    if (!text) {
      return false;
    }
    try {
      await navigator.clipboard.writeText(text);
      showToast("Copied " + label + " to clipboard.", "info");
      return true;
    } catch (_err) {
      if (onDenied) {
        onDenied();
      } else {
        showToast("Select and copy " + label + " manually.", "info");
      }
      return false;
    }
  }

  function clearManualCodeCopy(button) {
    if (button && manualCodeCopy?.button !== button) {
      return;
    }
    const field = manualCodeCopy?.field;
    manualCodeCopy = null;
    if (field) {
      field.value = "";
      field.remove();
    }
  }

  async function copyCompactCode(button, text, label, isCurrent = () => state.unlocked) {
    if (!isCurrent() || !text) {
      return;
    }
    clearManualCodeCopy();
    const request = { button, field: null };
    manualCodeCopy = request;
    const copied = await copyToClipboard(text, label);
    if (manualCodeCopy !== request) {
      return;
    }
    if (copied || !isCurrent() || !button.isConnected) {
      clearManualCodeCopy();
      return;
    }
    showManualCodeCopy(request, text, label);
  }

  function showManualCodeCopy(request, text, label) {
    const { button } = request;
    const field = makeEl("input", "field-input mono-sm manual-code-copy");
    field.type = "text";
    field.readOnly = true;
    field.value = text;
    field.setAttribute("aria-label", "Copy " + label + " manually");
    button.insertAdjacentElement("afterend", field);
    request.field = field;
    field.addEventListener("blur", () => {
      if (manualCodeCopy === request) {
        clearManualCodeCopy();
      }
    });
    field.focus();
    field.select();
  }

  /* Event Bindings */
  function bindUiEvents() {
    el("lightbox-download").insertAdjacentElement("afterend", makeEl("span", "muted-note", IMAGE_EXPORT_NOTE));
    const watchPlayer = el("watch-video");
    for (const event of ["play", "pause", "waiting", "playing", "seeking", "seeked", "ended", "ratechange"]) {
      watchPlayer.addEventListener(event, scheduleWatchPlayback);
    }
    bindPlaybackRecovery(watchPlayer, () => state.watchSession);
    const playbackDetails = el("watch-playback-details");
    playbackDetails.addEventListener("toggle", () => {
      if (playbackDetails.open) refreshPlaybackDetails();
      else clearPlaybackDetails();
    });
    for (const event of ["loadedmetadata", "resize", "playing", "pause", "ended"]) {
      watchPlayer.addEventListener(event, () => refreshPlaybackDetails());
    }
    watchPlayer.addEventListener("timeupdate", () => {
      if (playbackDetails.open) refreshPlaybackDetails(true);
    });
    watchPlayer.addEventListener("loadedmetadata", () => restoreWatchPlayback(state.watchSession));
    for (const event of ["loadedmetadata", "seeked", "ended"]) {
      watchPlayer.addEventListener(event, () => refreshWatchCopyStatus(state.watchSession));
    }
    watchPlayer.addEventListener("progress", () => {
      const watch = state.watchSession;
      if (watch?.copyStatus?.saving_while_playing && !watch.copyStatus.save_failure) {
        return refreshWatchCopyStatus(watch);
      }
    });
    el("btn-watch-retry-stream").addEventListener("click", () => retryVideoStream(state.watchSession));
    el("btn-watch-switch-version").addEventListener("click", switchWatchVersion);
    el("watch-fallback").addEventListener("change", event => {
      const watch = state.watchSession;
      if (watch && activeModal === el("modal-watch") && canUseSmallerStream(watch)) {
        watch.fallback = event.currentTarget.checked;
      }
      renderStreamFallback(watch);
    });
    el("btn-saved-video-retry").addEventListener("click", () => retryVideoStream(savedVideoPreview));
    el("btn-watch-save-offline").addEventListener("click", () => openCompleteWatchFile(true));
    el("btn-watch-save-progress").addEventListener("click", toggleWatchVideoRetention);
    el("btn-watch-check-relays").addEventListener("click", checkWatchRelayCopies);
    el("btn-watch-open-full").addEventListener("click", () => openCompleteWatchFile(false));
    el("btn-watch-share").addEventListener("click", () => {
      const watch = state.watchSession;
      if (watch?.allowSync && !watch.mode && !dmBlocked(watch.contactId)) {
        startSharingPlayback(watch);
        setWatchControls(WATCH_SHARING_NOTE);
        return shareWatchSnapshot(watch);
      }
    });
    el("btn-watch-follow").addEventListener("click", followWatchPlayback);
    el("btn-watch-resync").addEventListener("click", () => requestWatchPlayback(state.watchSession));
    el("btn-watch-stop").addEventListener("click", () => {
      const watch = state.watchSession;
      if (watch?.mode) {
        stopWatchSync(watch, true);
        setWatchControls("Playback controls are local.");
      }
    });

    // Modal close buttons, global shortcuts & backdrop click
    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", closeModals);
    });
    el("modal-backdrop").addEventListener("click", (ev) => {
      if (ev.target === el("modal-backdrop")) {
        closeModals();
      }
    });
    document.addEventListener("keydown", (ev) => {
      if (document.getElementById("relay-trust-dialog")?.open) return;
      if (composingKey(ev)) return;
      if (ev.key === "Tab") {
        cycleDialogFocus(ev);
        return;
      }
      if ((ev.ctrlKey || ev.metaKey) && String(ev.key || "").toLowerCase() === "k") {
        ev.preventDefault();
        openSearchModal();
        return;
      }
      if (ev.key === "Escape") {
        if (dmRetentionView?.review && !activeModal) {
          cancelDmRetentionReview();
          el("dm-retention-days").focus();
          return;
        }
        if (state.dmBlockPrompt && el("modal-backdrop").classList.contains("hidden")) {
          cancelDmBlockPrompt();
          el("btn-toggle-dm-block").focus();
          return;
        }
        closeEmojiPicker();
        closeModals();
      }
    });
    document.addEventListener("click", closeEmojiPicker);
    if (androidWebView) {
      document.addEventListener("wbg-android-picker-ready", event => {
        if (event.cancelable && canLeaveForAndroidPicker()) event.preventDefault();
      });
      document.addEventListener("wbg-android-share-check", (event) => {
        androidShareTarget = event.cancelable ? emptyAndroidDm(event.detail?.request) : null;
        if (androidShareTarget) event.preventDefault();
      });
      document.addEventListener("wbg-android-share-text", addAndroidSharedText);
    }
    document.addEventListener("wbg-android-back", (ev) => {
      if (backWithinWorkspace()) {
        ev.preventDefault();
      }
    });

    // Top Ribbon & Rail triggers
    el("btn-phone-chats").addEventListener("click", () => {
      const pane = el("workspace-grid").dataset.phonePane;
      showPhonePane(pane === "list" ? "conversation" : "list");
    });
    phoneLayout?.addEventListener("change", markVisibleConversationRead);
    reducedMotion?.addEventListener("change", pauseOpenGifs);
    phoneLayout?.addEventListener("change", syncInspectorButton);
    tabletLayout?.addEventListener("change", syncInspectorButton);
    el("vault-status-pill").addEventListener("click", () => openModal("modal-vault"));
    el("btn-rail-vault").addEventListener("click", () => openModal("modal-vault"));
    el("btn-footer-vault").addEventListener("click", () => openModal("modal-vault"));
    el("gate-recover-access").addEventListener("click", openRecoveryGuide);
    el("vault-recover-access").addEventListener("click", openRecoveryGuide);
    if (androidWebView) {
      for (const id of ["recovery-host-note", "recovery-browser", "recovery-files", "recovery-host-lockdown", "recovery-lost"]) {
        el(id).classList.add("hidden");
      }
      el("recovery-android").classList.remove("hidden");
      el("gate-recovery-note").textContent = "Keep your passphrase private. There is no reset. Uninstalling Wobbegong or clearing app storage can erase this phone’s vault.";
      el("vault-recovery-location").textContent = "This phone holds your vault. Switching apps locks it. Check your passphrase before leaving Wobbegong.";
      el("vault-passphrase-label").textContent = "Check your passphrase without locking this vault";
      el("recovery-android-check").addEventListener("click", () => {
        if (!state.unlocked || activeModal !== el("modal-recovery")) return;
        openModal("modal-vault");
        el("modal-unlock-passphrase").focus();
      });
    }
    if (androidTrialUpdates) {
      for (const id of ["gate-updates", "vault-updates"]) {
        el(id + "-help").classList.remove("hidden");
        el(id).classList.remove("hidden");
        el(id).addEventListener("click", openAndroidUpdates);
      }
      for (const id of ["vault-updates-cancel", "vault-updates-check", "vault-updates-continue"]) {
        el(id).addEventListener("click", openAndroidUpdates);
      }
    }
    if (androidMailboxTrial) {
      const button = el("vault-mailbox-notifications");
      el("vault-mailbox-notifications-help").classList.remove("hidden");
      button.classList.remove("hidden");
      button.addEventListener("click", event => {
        if (!state.unlocked || activeModal !== el("modal-vault") || !activeModal.contains(button) ||
            !visibleAndroidTap(event)) return;
        window.location.assign("/android/mailbox-notifications");
      });
    }
    el("recovery-warning").addEventListener("toggle", event => {
      if (event.currentTarget.open) refreshWarningContacts();
      else clearRecoveryWarning();
    });
    el("copy-recovery-warning").addEventListener("click", copyRecoveryWarning);
    document.querySelectorAll(".copy-command").forEach((button) => {
      button.addEventListener("click", () => copyToClipboard(button.querySelector("code").textContent, "command"));
    });
    el("vault-build-copy").addEventListener("click", () => {
      const button = el("vault-build-copy");
      const commit = button.dataset.commit;
      return copyCompactCode(button, commit, "Source commit", () =>
        button.dataset.commit === commit && !el("modal-vault").classList.contains("hidden"));
    });
    el("btn-quick-lock").addEventListener("click", lockVault);
    for (const id of DISCONNECT_BROWSER_BUTTONS) {
      el(id).addEventListener("click", disconnectBrowser);
    }

    el("mesh-status-pill").addEventListener("click", () => openModal("modal-mesh"));
    el("btn-rail-mesh").addEventListener("click", () => openModal("modal-mesh"));
    el("btn-open-cap-modal").addEventListener("click", () => openModal("modal-capability"));
    el("btn-open-search").addEventListener("click", openSearchModal);
    for (const id of ["btn-unread-dms", "btn-unread-space"]) {
      el(id).addEventListener("click", () => {
        if (!state.unlocked) return;
        openModal("modal-unread");
        renderUnreadInbox();
      });
    }
    for (const id of ["btn-open-pending-dms", "btn-compose-pending-dms"]) {
      const button = el(id);
      button.addEventListener("click", () => openPendingDms(button));
    }
    el("btn-refresh-pending-dms").addEventListener("click", () => loadPendingDms(pendingDmsView, null));
    el("pending-dms-diagnostics").addEventListener("click", () => {
      if (!state.unlocked || !state.network?.diagnostics) return;
      openModal("modal-mesh");
      el("network-diagnostics").open = true;
      el("network-diagnostics-title").focus();
    });
    el("network-refresh").addEventListener("click", () => refreshNetwork("diagnostics"));
    el("btn-older-pending-dms").addEventListener("click", () => {
      if (pendingDmsView?.next) {
        return loadPendingDms(pendingDmsView, pendingDmsView.next);
      }
    });
    el("btn-dm-history-older").addEventListener("click", () => {
      const history = state.dmHistory;
      if (history?.next) {
        return refreshDmHistory(history.contactId, { before: history.next });
      }
    });
    el("btn-dm-history-latest").addEventListener("click", () => {
      const history = state.dmHistory;
      if (history && !history.loading) {
        return refreshDmHistory(history.contactId, { anchor: null });
      }
    });
    el("btn-dm-history-unread").addEventListener("click", openFirstUnreadDm);
    el("btn-open-discord-archive").addEventListener("click", () => {
      if (state.unlocked) {
        discordArchiveLoad += 1;
        openModal("modal-discord-archive");
        return refreshSavedDiscordChannels();
      } else {
        showToast("Unlock the vault to open an archive.", "info");
      }
    });
    el("discord-archive-file").addEventListener("change", async (ev) => {
      const files = Array.from(ev.target.files);
      ev.target.value = "";
      await openDiscordArchive(files);
    });
    el("discord-package-channel").addEventListener("change", previewDiscordBundleChannel);
    el("discord-discrub-files").addEventListener("change", async (ev) => {
      const files = Array.from(ev.target.files);
      ev.target.value = "";
      await openDiscrubFiles(files);
    });
    el("discord-discrub-zip-group").addEventListener("change", previewDiscrubZipGroup);
    const updateDiscordSearch = () => {
      if (discordSavedSearch) {
        discordSavedSearch = null;
        discordArchiveLoad += 1;
      }
      if (!discordArchive?.focused_message) {
        discordArchiveMessageId = null;
      }
      renderDiscordArchive();
    };
    for (const id of ["discord-archive-query", ...DISCORD_SEARCH_FILTERS, "discord-search-latest"]) {
      el(id).addEventListener("input", updateDiscordSearch);
    }
    for (const id of ["discord-archive-query", "discord-search-phrase", "discord-search-exclude",
      "discord-search-message", "discord-search-attachment"]) {
      el(id).addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" && !composingKey(ev)) {
          ev.preventDefault();
          return searchSavedDiscordArchives();
        }
      });
    }
    el("btn-search-saved-discord").addEventListener("click", () => searchSavedDiscordArchives());
    el("btn-discord-newest-matches").addEventListener("click", () => searchSavedDiscordArchives());
    el("btn-discord-older-matches").addEventListener("click", () => {
      if (discordSavedSearch?.next_cursor) {
        return searchSavedDiscordArchives(discordSavedSearch.next_cursor);
      }
    });
    el("btn-clear-discord-archive").addEventListener("click", clearDiscordArchive);
    el("discord-saved-channel").addEventListener("change", (ev) => {
      el("btn-open-saved-discord").disabled = !ev.target.value;
    });
    el("discord-archive-consent").addEventListener("change", (ev) => {
      el("btn-save-discord-archive").disabled = !ev.target.checked;
    });
    el("btn-open-saved-discord").addEventListener("click", () => openSavedDiscordArchive(el("discord-saved-channel").value));
    el("btn-show-discord-context").addEventListener("click", () => {
      const focused = discordArchive?.focused_message;
      if (discordArchiveMessageId && focused?.context_limit && discordArchiveIsOpen(discordArchive)) {
        return openSavedDiscordArchive(discordArchiveKey(discordArchive), discordArchiveMessageId, discordArchive, {
          observationId: focused.observation_id, context: focused.context ? 0 : Math.min(5, focused.context_limit),
          keepQuery: true,
        });
      }
    });
    el("btn-show-discord-channel").addEventListener("click", () => {
      if (discordArchive?.focused_message) {
        return openSavedDiscordArchive(discordArchive.guild_id + "/" + discordArchive.channel_id, null, discordArchive);
      }
      discordArchiveLoad += 1;
      discordArchiveMessageId = null;
      clearDiscordSearchFields();
      renderDiscordArchive();
      el("discord-archive-query").focus();
    });
    el("btn-open-discord-parent").addEventListener("click", () => {
      if (discordArchive && !el("btn-open-discord-parent").classList.contains("hidden")) {
        return openSavedDiscordArchive(discordArchive.guild_id + "/" + discordArchive.parent_id, null, discordArchive);
      }
    });
    el("btn-save-discord-archive").addEventListener("click", saveDiscordArchive);
    el("btn-export-discord-archive").addEventListener("click", exportSavedDiscordArchive);
    el("btn-remove-discord-archive").addEventListener("click", deleteSavedDiscordArchive);
    el("btn-toggle-notify").addEventListener("click", toggleNotificationsPreference);
    el("browser-layout").addEventListener("change", saveBrowserLayout);
    el("quiet-hours-enabled").addEventListener("change", () => {
      el("quiet-hours-start").disabled = el("quiet-hours-end").disabled = !el("quiet-hours-enabled").checked;
      el("quiet-hours-status").textContent = "";
    });
    el("quiet-hours-form").addEventListener("submit", saveQuietHours);
    el("transfer-copy").addEventListener("click", copySettings);
    el("transfer-preview").addEventListener("click", previewSettings);
    el("transfer-apply").addEventListener("click", applySettings);
    el("transfer-clear").addEventListener("click", () => clearSettingsTransfer());
    el("transfer-code").addEventListener("input", () => resetSettingsPreview());
    el("settings-transfer").addEventListener("toggle", event => {
      if (!event.currentTarget.open) clearSettingsTransfer();
    });
    window.addEventListener("focus", refreshQuietHours);
    window.addEventListener("storage", event => {
      if (!savedPhoneDisplay && (event.key === PREF_KEY_QUIET_HOURS || event.key === null)) loadQuietHours();
      if (dmVideoPrefKey && (event.key === dmVideoPrefKey || event.key === null)) {
        syncDmVideoPreference(state.account, true);
      }
    });
    el("btn-cycle-theme").addEventListener("click", cycleTheme);

    el("search-query-input").addEventListener("input", (ev) => {
      updateTimelineSearch(ev.target.value);
    });
    el("search-dm-contact").addEventListener("change", () => updateTimelineSearch(el("search-query-input").value));
    el("btn-search-saved-dms").addEventListener("click", () => searchSavedTimeline("messages"));
    el("btn-search-saved-channel").addEventListener("click", () => searchSavedTimeline("channel"));
    el("btn-search-saved-space").addEventListener("click", () => searchSavedTimeline("space"));
    el("btn-search-dm-attachments").addEventListener("click", () => searchSavedTimeline("attachments"));
    el("btn-search-dms-newest").addEventListener("click", () => {
      if (timelineSearchKind) {
        return searchSavedTimeline(timelineSearchKind);
      }
    });
    el("btn-search-dms-older").addEventListener("click", () => {
      if (timelineSearchKind && timelineSearchNext) {
        return searchSavedTimeline(timelineSearchKind, timelineSearchNext);
      }
    });
    el("search-query-input").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !composingKey(ev)) {
        ev.preventDefault();
        if (timelineSearchMatches.length > 0) {
          return jumpToSearchResult(timelineSearchMatches[0]);
        }
        return searchSavedTimeline(currentScope()?.kind === "channel" ? "channel" : "messages");
      }
    });

    el("rail-dm-home").addEventListener("click", () => {
      if (state.watchSession || youtubeReview?.watch) {
        closeModals();
      }
      if (state.activeContactId && state.dmHistory?.contactId !== state.activeContactId) {
        return selectDmContact(state.activeContactId, false);
      }
      state.navMode = "dm";
      state.activeThreadRootId = null;
      renderThreadDrawer();
      renderComposeStaging();
      renderSpaceRail();
      renderSidebar();
      renderConversationHeader();
      renderInspectorMembersPane();
      renderTimeline();
      renderTypingIndicatorBar();
      updateSecurityInspector();
    });

    el("btn-open-space-modal").addEventListener("click", () => openModal("modal-spaces"));
    el("btn-space-invitations").addEventListener("click", () => openModal("modal-spaces"));
    el("btn-space-rules").addEventListener("click", openSpaceRules);
    if (androidWebView) el("space-export-plain").addEventListener("click", event => {
      if (!event.isTrusted) event.preventDefault();
    });
    el("space-export-plain").addEventListener("change", event => {
      if (androidWebView && !event.isTrusted) el("space-export-plain").checked = false;
      el("space-export-mine").disabled = !canExportSpacePosts(spaceRulesView) ||
        !!spaceRulesView.exportRequest || !el("space-export-plain").checked;
    });
    el("space-export-mine").addEventListener("click", exportSpacePosts);
    el("space-remove-understood").addEventListener("change", () => {
      el("space-remove-confirm").disabled = !matchesSpaceRemoval(spaceRulesView) ||
        spaceRulesView.removing || !el("space-remove-understood").checked;
    });
    el("space-remove-confirm").addEventListener("click", removeLocalSpace);
    el("btn-rail-invites").addEventListener("click", () => openContactInviteModal());
    el("btn-add-handle-open").addEventListener("click", () => openContactInviteModal("handle"));
    el("btn-create-invite-open").addEventListener("click", () => openContactInviteModal("create"));
    el("btn-accept-invite-open").addEventListener("click", () => openContactInviteModal("accept"));

    el("btn-open-create-channel").addEventListener("click", () => {
      if (!currentOwnedSpace(state.activeSpaceId)) return;
      openModal("modal-spaces");
      el("create-channel-name").focus();
    });
    el("space-audience").addEventListener("click", () => {
      if (!state.unlocked || state.navMode !== "space") return;
      setInspectorTab("members");
      el("tab-btn-members").focus();
    });
    el("btn-open-space-invite").addEventListener("click", () => {
      if (!currentOwnedSpace(state.activeSpaceId)) return;
      setInspectorTab("members");
      el("space-invite-contact-select").focus();
    });
    el("btn-open-space-revoke").addEventListener("click", () => {
      if (!currentOwnedSpace(state.activeSpaceId)) return;
      setInspectorTab("members");
      el("space-revoke-member-input").focus();
    });

    el("local-account-address").addEventListener("click", async () => {
      const addr = computeLocalHandleAddress();
      if (!addr) {
        return;
      }
      try {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          await navigator.clipboard.writeText(addr);
        }
      } catch (_err) {
        // Ignore clipboard permission restrictions in headless contexts
      }
      showToast("Copied handle address: " + addr, "info");
    });

    for (const [id, field, label] of [
      ["local-account-id", "account_id", "account ID"],
      ["sec-local-account-id", "account_id", "account ID"],
      ["sec-local-identity-pk", "identity_pk", "public identity key"],
    ]) {
      const button = el(id);
      button.addEventListener("click", () => copyCompactCode(button, state.account?.[field], label));
    }
    el("sec-conv-detail").addEventListener("click", (ev) => {
      const label = state.navMode === "space" ? "Space ID" : "contact ID";
      return copyCompactCode(ev.target, securityInspectorConversationId(), label);
    });

    // Gate Tabs
    document.querySelectorAll("[data-gate-tab]").forEach((tabBtn) => {
      tabBtn.addEventListener("click", () => {
        setGateTab(tabBtn.dataset.gateTab);
      });
    });
    const recheckVault = el("gate-recheck-vault");
    recheckVault.addEventListener("click", async () => {
      if (recheckVault.disabled || state.unlocked) {
        return;
      }
      recheckVault.disabled = true;
      try {
        await refreshDaemonStatus();
      } finally {
        recheckVault.disabled = false;
      }
    });

    const suggestedName = suggestAccountName();
    el("gate-create-alias").placeholder = suggestedName;
    el("gate-create-alias").value = suggestedName;
    updateGateHandlePreview();
    el("gate-create-alias").addEventListener("input", updateGateHandlePreview);
    el("gate-create-domain").addEventListener("input", updateGateHandlePreview);

    // Gate Forms
    el("gate-unlock-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (state.vaultStatus !== "found") {
        renderVaultDiscovery();
        return;
      }
      try {
        await unlockVault(el("gate-unlock-passphrase").value);
      } finally {
        el("gate-unlock-passphrase").value = "";
      }
    });

    bindRelayForm("gate-create-form", "gate-create-domain", async relay => {
      await createAccount(accountName(el("gate-create-alias")), el("gate-create-passphrase").value, relay);
      resetSignupForm();
    }, true);

    // Vault Modal Forms
    el("vault-passphrase-form").addEventListener("submit", checkVaultPassphrase);
    el("modal-unlock-passphrase").addEventListener("input", () => {
      el("vault-passphrase-status").textContent = "";
    });
    el("btn-modal-lock").addEventListener("click", lockVault);
    el("require-verified-contacts").addEventListener("change", changeVerificationPolicy);
    el("public-handle").addEventListener("toggle", () => {
      if (!el("public-handle").open || !state.unlocked || el("modal-vault").classList.contains("hidden")) {
        clearPublicHandle();
        return;
      }
      return updatePublicHandle();
    });
    el("public-handle-confirm").addEventListener("change", event => {
      el("public-handle-publish").disabled = !event.target.checked || el("public-handle-consent").classList.contains("hidden");
    });
    for (const action of ["withdraw", "publish", "retry"]) {
      el("public-handle-" + action).addEventListener("click", () => updatePublicHandle(action));
    }
    el("request-limits").addEventListener("toggle", () => {
      if (!el("request-limits").open || !state.unlocked || el("modal-vault").classList.contains("hidden")) {
        clearRequestLimits();
        return;
      }
      if (requestLimitsView) return;
      requestLimitsView = { session: state.mediaSession, controller: new AbortController(), saved: null, busy: false };
      return updateRequestLimits(requestLimitsView);
    });
    el("request-limits-form").addEventListener("submit", event => {
      event.preventDefault();
      const hourly = el("request-hourly").valueAsNumber;
      const daily = el("request-daily").valueAsNumber;
      if (!validRequestLimit(hourly) || !validRequestLimit(daily)) {
        el("request-limits-status").textContent = "Enter whole numbers from 0 to 1,000 for both limits.";
        return;
      }
      return updateRequestLimits(requestLimitsView, { hourly, daily });
    });
    el("request-block-form").addEventListener("submit", event => {
      event.preventDefault();
      const ids = requestLimitsView?.saved?.blocked_senders;
      if (!ids) return;
      const field = el("request-block-id");
      const id = field.value.trim();
      const error = !REQUEST_ACCOUNT_ID.test(id) ? "Paste the full WBG0 account ID. A handle or invite code won’t work." :
        id === state.account?.account_id ? "You cannot block yourself." :
        ids.includes(id) ? "This sender is already blocked." :
        ids.length >= MAX_REQUEST_BLOCKS ? "Unblock a sender before adding another. The limit is 256." : "";
      if (error) {
        el("request-limits-status").textContent = error;
        field.focus();
        return;
      }
      return updateRequestLimits(requestLimitsView, { block_account: id });
    });
    el("mobile-quota-form").addEventListener("submit", event => saveMobileLimit(event, "quota_mib", el("mobile-quota-mib")));
    el("mobile-relay-form").addEventListener("submit", event => saveMobileLimit(event, "relay_copy_limit", el("mobile-relay-copy-limit")));
    el("mobile-refresh").addEventListener("click", refreshMediaStorageUsage);
    el("mobile-pause-reason").addEventListener("click", event => {
      if (state.unlocked && mobileTransfers === "paused" && activeModal === el("modal-vault") &&
          el("mobile-media-limits").open && visibleAndroidTap(event)) {
        window.location.assign("/android/transfer-status");
      }
    });
    el("btn-profile-disk-use").addEventListener("click", checkProfileDiskUse);
    el("btn-manage-local-media").addEventListener("click", toggleLocalMediaInventory);
    el("btn-offline-saves").addEventListener("click", toggleOfflineSaves);
    el("btn-refresh-offline-saves").addEventListener("click", () => updateOfflineSaves(offlineSaveView));
    el("btn-manage-relay-repairs").addEventListener("click", () => openRelayRepairView());
    el("relay-repair-form").addEventListener("submit", scheduleRelayRepair);
    el("relay-seed-form").addEventListener("submit", startRelaySeed);
    for (const id of ["relay-seed-destination", "relay-seed-minutes", "relay-seed-consent"]) {
      el(id).addEventListener("change", () => {
        if (id !== "relay-seed-consent") el("relay-seed-consent").checked = false;
        if (relayRepairView) renderSeedControls(relayRepairView);
      });
    }
    el("relay-repair-destination").addEventListener("change", () => {
      if (relayRepairView) {
        renderRelayRepairControls(relayRepairView);
      }
    });
    el("btn-refresh-relay-repairs").addEventListener("click", () => {
      if (!relayRepairView) {
        return;
      }
      if (relayRepairView.target) {
        renderRelayRepairTargets();
        refreshSeedTargets(relayRepairView);
      }
      return Promise.all([loadRelayRepairs(relayRepairView), updateSeeds(relayRepairView)]);
    });
    el("btn-quota-manage").addEventListener("click", manageLocalCopiesFromNotice);
    el("btn-quota-dismiss").addEventListener("click", dismissMediaQuotaNotice);
    el("btn-review-unused-media").addEventListener("click", () => reviewUnusedLocalMedia());
    el("local-media-search-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      if (localMediaInventory && !localMediaInventory.busy) {
        localMediaInventory.filename = el("local-media-filename").value.trim();
        return loadLocalMediaPage(null);
      }
    });
    el("btn-remove-unused-media").addEventListener("click", () => reviewUnusedLocalMedia(true));
    el("btn-local-media-newest").addEventListener("click", () => loadLocalMediaPage(null));
    el("btn-local-media-older").addEventListener("click", () => {
      if (localMediaInventory?.next) {
        return loadLocalMediaPage(localMediaInventory.next);
      }
    });

    // Server Domain & Mesh Modal
    el("network-form").addEventListener("change", () => {
      renderNetworkModeHelp();
      renderAndroidNetworkControls();
      el("save-network").disabled = state.networkSaving || !networkChanged();
    });
    el("network-form").addEventListener("submit", event => {
      event.preventDefault();
      if (networkChanged()) return refreshNetwork("save");
    });
    el("scan-routers").addEventListener("click", () => refreshNetwork("scan"));
    if (androidWebView) {
      el("network-mode-automatic").textContent = "Phone only (default)";
      el("network-mode-saved").textContent = "Saved routers on this phone only";
      el("android-network-restart").addEventListener("click", event => {
        if (androidRestartAllowed() && visibleAndroidTap(event)) {
          window.location.assign("/android/restart-network");
        }
      });
      el("android-wifi-scan").addEventListener("click", startWifiScan);
      document.addEventListener("wbg-wifi-scan-check", event => {
        const scan = wifiScan;
        if (!event.cancelable || !currentWifiScan(scan) || !scan.pending || scan.checked ||
            event.detail?.request !== scan.request) return;
        scan.checked = true;
        event.preventDefault();
        el("android-wifi-status").textContent = "Searching this Wi-Fi…";
      });
      document.addEventListener("wbg-wifi-scan-result", finishWifiScan);
    }
    el("invite-router-setup").addEventListener("click", () => {
      if (activeModal === el("modal-invites") && androidRouterStep()) return openAndroidRouterSetup();
    });
    el("nearby-router-shortcut").addEventListener("click", event => {
      if (androidRouterStep()) return openAndroidRouterSetup();
      const nearby = nearbyRouters();
      return nearby.length === 1 ? reviewNearbyRouter(nearby[0], event.currentTarget) : openModal("modal-mesh");
    });
    bindRelayForm("server-domain-form", "server-domain-input", selectServerDomain);

    const peerInput = el("mesh-peer-addr");
    peerInput.addEventListener("input", () => {
      const raw = peerInput.value.trim();
      meshPeerInvitation = completeRouterInvitation(raw) ? raw : "";
      if (meshPeerInvitation) peerInput.value = raw.split("#")[0];
      el("mesh-peer-pin-note").textContent = meshPeerInvitation
        ? "Invitation key included. Editing the address clears it." : "";
    });
    el("mesh-connect-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const button = el("mesh-peer-submit");
      const address = peerInput.value.trim();
      if (!address || button.disabled || !state.unlocked || activeModal !== el("modal-mesh")) return;
      const invitation = meshPeerInvitation;
      const addr = invitation && invitation.split("#")[0] === address ? invitation : address;
      const asRouter = () => state.network?.active_mode === "relay_only" || el("mesh-peer-relay").checked;
      const relay = asRouter();
      const session = state.mediaSession;
      const attempt = ++meshPeerAttempt;
      const current = () => attempt === meshPeerAttempt && session === state.mediaSession && state.unlocked &&
        activeModal === el("modal-mesh") && asRouter() === relay &&
        peerInput.value.trim() === address && meshPeerInvitation === invitation;
      button.disabled = true;
      try {
        const target = relay ? await approvedRelay(addr, undefined, null, current) : addr;
        if (!target || !current()) return;
        if (relay && !looksLikeRelayInvitation(target)) {
          showToast("This session can’t look up the router key. Paste a router invitation from the operator.", "error");
          return;
        }
        const res = relay
          ? await apiRequest("POST", "/api/v1/peers/add-relay", { peer_spec: target })
          : await apiRequest("POST", "/api/v1/peers/connect", { addr: target, relay: false });
        if (!current()) return;
        if (Array.isArray(res.peers)) {
          state.connectedPeers = res.peers.map(peer => String(peer).split("#")[0]);
          state.peerCount = state.connectedPeers.length;
        }
        clearMeshPeerInput();
        renderTopRibbon();
        renderMeshModalList();
        if (relay) void refreshMeshRelayStatus();
        showToast((relay ? "Router connected · " : "Peer connected · ") + target.split("#")[0], "success");
      } catch (err) {
        if (!current()) return;
        showToast(relay && [404, 405].includes(err.status)
          ? "Update Wobbegong on this device to add a standby router."
          : "Couldn’t connect. " + err.message, "error");
      } finally {
        if (attempt === meshPeerAttempt) button.disabled = false;
      }
    });

    // Handle Resolution & Invites Modal
    el("resolve-handle-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const address = el("resolve-handle-input").value.trim();
      const aliasRaw = el("resolve-handle-alias").value.trim();
      try {
        await resolveContactByHandle(address, aliasRaw);
        el("resolve-handle-input").value = "";
        el("resolve-handle-alias").value = "";
      } catch (err) {
        showToast("Handle resolution failed: " + err.message, "error");
      }
    });

    el("btn-generate-invite").addEventListener("click", async () => {
      const session = state.mediaSession;
      const button = el("btn-generate-invite");
      button.disabled = true;
      try {
        const res = await apiRequest("POST", "/api/v1/invites/create", {});
        if (!state.unlocked || session !== state.mediaSession) {
          return;
        }
        const expiresAt = Number(res.expires_at_ms) || 0;
        const code = String(res.invite_code || "");
        clearManualCodeCopy(el("btn-copy-invite-code"));
        generatedInvite = { code, id: String(res.invite_id || ""), expiresAt };
        el("generated-invite-code").textContent = code ? shortId(code) : "";
        const label = res.invite_id ? "Invite " + res.invite_id.slice(0, 12) + " · " : "";
        const route = res.has_router_route === true ? "Includes a router route. " :
          res.has_router_route === false ? "No router route. For Router only contacts, connect to a router and generate a new code. " : "";
        el("generated-invite-expiry").textContent = route + label +
          (expiresAt ? "Expires " + new Date(expiresAt).toLocaleString() : "");
        el("generated-invite-box").classList.remove("hidden");
        await loadActiveContactInvites();
      } catch (err) {
        if (state.unlocked && session === state.mediaSession) {
          showToast("Generate invite failed: " + err.message, "error");
        }
      } finally {
        if (session === state.mediaSession) {
          button.disabled = false;
        }
      }
    });

    el("btn-copy-invite-code").addEventListener("click", () => {
      const button = el("btn-copy-invite-code");
      const invite = generatedInvite;
      if (!state.unlocked || !invite?.code) {
        return;
      }
      const expired = () => invite.expiresAt > 0 && Date.now() >= invite.expiresAt;
      if (expired()) {
        clearManualCodeCopy(button);
        el("generated-invite-expiry").textContent = "Code expired. Generate a new invite.";
        return;
      }
      return copyCompactCode(button, invite.code, "invite code", () =>
        state.unlocked && generatedInvite === invite &&
        !el("modal-invites").classList.contains("hidden") &&
        !el("invite-section-create").classList.contains("hidden") &&
        !expired());
    });

    el("accept-invite-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      return acceptContactInvite();
    });

    // Contact identity and 60-digit safety code verification
    el("conv-contact-id").addEventListener("click", (ev) => {
      const scope = currentScope();
      if (state.unlocked && scope?.kind === "dm" && state.contacts.some((contact) => contact.contact_id === scope.id)) {
        return copyCompactCode(ev.target, scope.id, "contact ID");
      }
    });
    el("btn-verify-contact").addEventListener("click", () => {
      if (state.activeContactId) {
        openVerifyContactModal(state.activeContactId);
      }
    });
    el("btn-toggle-dm-alerts").addEventListener("click", toggleDmAlerts);
    el("conv-dm-retention").addEventListener("click", () => {
      if (!dmRetentionView) return;
      setInspectorTab("security");
      el("dm-retention").open = true;
      el("dm-retention-days").focus();
    });
    el("dm-retention").addEventListener("toggle", () => {
      if (!el("dm-retention").open) cancelDmRetentionReview();
    });
    el("dm-retention-days").addEventListener("change", () => {
      el("dm-retention-status").textContent = "";
      renderDmRetention();
    });
    el("dm-retention-review").addEventListener("click", reviewDmRetention);
    el("dm-retention-cancel").addEventListener("click", () => {
      cancelDmRetentionReview();
      el("dm-retention-days").focus();
    });
    el("dm-retention-confirm").addEventListener("click", confirmDmRetention);
    el("btn-toggle-dm-block").addEventListener("click", () => toggleDmBlockPrompt());
    el("dm-block-cancel").addEventListener("click", () => {
      cancelDmBlockPrompt();
      el("btn-toggle-dm-block").focus();
    });
    el("dm-block-confirm").addEventListener("click", confirmDmBlock);
    el("btn-remove-contact").addEventListener("click", () => toggleDmBlockPrompt(true));
    el("dm-remove-cancel").addEventListener("click", () => {
      cancelDmBlockPrompt();
      el("btn-remove-contact").focus();
    });
    el("dm-remove-confirm").addEventListener("click", () => {
      if (state.dmBlockPrompt?.removed) return changeContactRemoval(state.dmBlockPrompt);
    });
    el("dm-report-include-text").addEventListener("change", renderDmReport);
    el("dm-report-copy").addEventListener("click", copyDmReport);
    el("delete-for-me-confirm").addEventListener("click", confirmDmDeletion);
    el("btn-import-offline-dm").addEventListener("click", () => openOfflineDm());
    el("offline-dm-export").addEventListener("click", () => exchangeOfflineDm(false));
    el("offline-dm-import").addEventListener("click", () => exchangeOfflineDm(true));
    el("offline-dm-copy").addEventListener("click", copyOfflineDm);
    el("dm-relay-copy-form").addEventListener("submit", saveRelayCopyGoal);
    el("dm-storage-estimate-form").addEventListener("submit", estimateDmStorage);
    el("dm-storage-scope").addEventListener("change", clearDmStorageEstimate);
    el("dm-storage-fallback").addEventListener("input", clearDmStorageEstimate);
    el("dm-storage-reserve").addEventListener("input", clearDmStorageEstimate);
    el("dm-relay-copy-goal").addEventListener("input", clearDmStorageEstimate);
    el("dm-placement-mode").addEventListener("change", event => {
      if (!state.placementDraft || state.placementUpdate) return;
      state.placementDraft.mode = event.target.value;
      el("dm-placement-feedback").textContent = "";
      renderRelayPlacement();
    });
    el("dm-placement-form").addEventListener("submit", saveRelayPlacement);
    el("dm-separation-toggle").addEventListener("click", toggleRelaySeparation);
    el("router-group-key").addEventListener("change", () => renderRouterGroups(true));
    el("router-group-number").addEventListener("input", () => renderRouterGroups());
    el("router-group-form").addEventListener("submit", saveRouterGroup);

    el("btn-copy-safety-code").addEventListener("click", () => {
      const code = el("verify-local-code").value;
      return copyCompactCode(el("btn-copy-safety-code"), code, "safety code", () =>
        state.unlocked && el("verify-local-code").value === code && !el("modal-verify").classList.contains("hidden"));
    });

    el("verify-safety-input").addEventListener("input", () => verificationFeedback());
    el("verify-contact-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const form = el("verify-contact-form");
      const contactId = form.dataset.contactId;
      if (!state.unlocked || !contactId || pendingVerification) return;
      const input = el("verify-safety-input");
      const safetyCode = formatSafetyCode(input.value);
      if (!safetyCode) {
        verificationFeedback("Enter 60 digits, together or in groups of five separated by spaces or hyphens.", true);
        return;
      }
      const request = { session: state.mediaSession };
      pendingVerification = request;
      const current = () => state.unlocked && request.session === state.mediaSession &&
        form.dataset.contactId === contactId && pendingVerification === request;
      input.readOnly = true;
      el("verify-code-submit").disabled = true;
      verificationFeedback("Checking the code…");
      try {
        const res = await apiRequest("POST", "/api/v1/contacts/verify", {
          contact_id: contactId,
          safety_code: safetyCode,
        });
        if (!current()) return;
        if (res.verified !== true || res.contact_id !== contactId) {
          throw new Error("Contact verification was not confirmed.");
        }
        const c = state.contacts.find((item) => item.contact_id === contactId);
        if (c) {
          c.verified = true;
          refreshContactNames();
        }
        closeModals();
        renderSidebar();
        renderConversationHeader();
        updateSecurityInspector();
        showToast("Contact verified.", "success");
      } catch (err) {
        if (current()) {
          if (err.code === "safety_code_mismatch") {
            verificationFeedback("The codes don’t match. Compare all 12 groups again over a trusted channel before sharing anything private.", true);
          } else {
            verificationFeedback("Could not verify this contact. Reopen the conversation and try again.");
          }
        }
      } finally {
        if (current()) {
          pendingVerification = null;
          input.readOnly = false;
          el("verify-code-submit").disabled = false;
        }
      }
    });

    // Spaces & Channels Modal
    el("create-space-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const name = el("create-space-name").value.trim();
      const field = el("create-space-house-text");
      const house = field.value.trim();
      if (house && (!validHouseRules(house) || !el("create-space-house").open)) {
        el("create-space-house").open = true;
        field.focus();
        showToast(validHouseRules(house) ? "Review the house rules before creating this Space." :
          "Use up to 2,048 bytes of plain text. Use spaces and new lines without tabs or direction overrides.", "info");
        return;
      }
      const session = state.mediaSession;
      try {
        const res = house ? await apiRequest("POST", "/api/v1/spaces/create-with-rules", { name, house_rules_v1: house }) :
          await apiRequest("POST", "/api/v1/spaces", { name });
        if (!state.unlocked || session !== state.mediaSession) return;
        const created = normalizeSpace(res.space || res);
        el("create-space-name").value = "";
        closeModals();
        await refreshSpaces();
        if (created) {
          await selectSpace(created.space_id);
        }
        showToast("Created Space “" + name + "”.", "success");
      } catch (err) {
        if (session !== state.mediaSession) return;
        showToast(house && err.status === 404 ? "Update the host before creating a Space with house rules." :
          "Could not create this Space. " + err.message, "error");
      }
    });

    el("join-space-code").addEventListener("input", () => clearSpaceReview());
    el("join-space-form").addEventListener("submit", ev => {
      ev.preventDefault();
      return reviewSpaceJoin();
    });
    for (const id of ["join-space-agree", "join-space-house-agree"]) {
      el(id).addEventListener("change", () => {
        el("join-space-accept").disabled = !agreedToSpaceRules(spaceReview);
      });
    }
    el("join-space-accept").addEventListener("click", () => finishSpaceReview(false));
    el("join-space-dismiss").addEventListener("click", () => finishSpaceReview(true));

    el("create-channel-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const spaceId = state.activeSpaceId;
      const owner = currentOwnedSpace(spaceId);
      if (!owner) {
        showToast("Only the Space owner can create channels.", "info");
        return;
      }
      const session = state.mediaSession;
      const current = () => session === state.mediaSession && currentOwnedSpace(spaceId)?.epoch === owner.epoch;
      const name = el("create-channel-name").value.trim();
      const kind = el("create-channel-kind").value;
      try {
        const res = await apiRequest(
          "POST",
          "/api/v1/spaces/" + encodeURIComponent(spaceId) + "/channels",
          { name, kind }
        );
        if (!current()) return;
        const raw = res.channel || res;
        if (raw.space_id && raw.space_id !== spaceId) throw new Error("Unexpected channel response.");
        const ch = normalizeChannel({ ...raw, kind: raw.kind || kind }, spaceId);
        if (!ch) throw new Error("Unexpected channel response.");
        const space = currentOwnedSpace(spaceId);
        if (!space.channels.some(c => c.channel_id === ch.channel_id)) space.channels.push(ch);
        el("create-channel-name").value = "";
        closeModals();
        renderSidebar();
        await selectChannel(ch.channel_id);
        if (current()) showToast("Created channel “" + name + "”.", "success");
      } catch (err) {
        if (current()) showToast(err.status === 403 ? "Only the Space owner can create channels." :
          "Could not create the channel. " + err.message, "error");
      }
    });

    // Space Invite & Revoke inside Right Inspector
    el("space-invite-contact-select").addEventListener("change", () => {
      el("space-invite-contact-manual").value = "";
      clearSpaceInviteCode();
    });
    el("space-invite-contact-manual").addEventListener("input", () => {
      el("space-invite-contact-select").value = "";
      clearSpaceInviteCode();
    });
    el("space-invite-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const scope = state.spaceInviteScope;
      const owner = scope && currentOwnedSpace(scope.spaceId);
      const submit = el("space-invite-submit");
      if (!owner || scope.epoch !== owner.epoch || scope.review || submit.disabled || !spaceMemberControlsVisible()) return;
      const contactId = spaceInviteTarget();
      if (scope.revoke) clearSpaceRevokeReview();
      if (!contactId) {
        showToast("Choose a contact or paste their account ID.", "error");
        return;
      }
      clearSpaceInviteCode();
      if (owner.revoked_members.includes(contactId)) {
        el("space-invite-contact-manual").value = "";
        el("space-invite-contact-select").value = "";
        el("space-lift-status").textContent = "This person is excluded. Choose Allow invitations again before inviting them.";
        el("space-lift-status").focus();
        return;
      }
      if (!scope.lifting) el("space-lift-status").textContent = "";
      if (!state.contacts.some(c => c.contact_id === contactId)) {
        showToast("Choose a saved contact or paste their full account ID.", "error");
        return;
      }
      const request = scope.checking = {};
      const current = () => scope === state.spaceInviteScope && scope.checking === request;
      submit.disabled = true;
      submit.textContent = "Checking recipient…";
      let saved;
      try {
        saved = await apiRequest("POST", "/api/v1/spaces/" + encodeURIComponent(scope.spaceId) +
          "/invite-review", { contact_id: contactId });
        if (!current() || !spaceMemberControlsVisible() || spaceInviteTarget() !== contactId) return;
        if (!matchesSpaceInvite(currentOwnedSpace(scope.spaceId), saved)) {
          showToast("Contact or Space changed. Review the invite again.", "error");
          return;
        }
      } catch {
        if (current()) showToast("Invite review unavailable. Check the roster and your app version before trying again.", "error");
        return;
      } finally {
        if (current()) clearSpaceInviteReview();
      }
      scope.review = saved;
      const existing = saved.review.members.includes(contactId);
      el("space-invite-recipient").textContent = spaceInviteRecipient(saved.review);
      el("space-invite-account").textContent = saved.contact_id;
      el("space-invite-record-warning").textContent = spaceRecordWarning(saved.legacy_record, true);
      el("space-invite-audience").textContent = existing
        ? "This contact already belongs to “" + saved.space_name + "”. A new invite resends access to the Space, including earlier messages."
        : "This contact will immediately join “" + saved.space_name + "” and may see earlier messages in all channels and threads.";
      el("space-invite-confirm").textContent = existing ? "Reissue invite" : "Add member";
      el("space-invite-submit").classList.add("hidden");
      el("space-invite-review").classList.remove("hidden");
      el("space-invite-cancel").focus();
    });
    el("space-invite-cancel").addEventListener("click", () => {
      clearSpaceInviteReview();
      el("space-invite-submit").focus();
    });
    el("space-invite-confirm").addEventListener("click", async () => {
      const scope = state.spaceInviteScope;
      if (!scope?.review || el("space-invite-submit").disabled || !spaceMemberControlsVisible()) return;
      if (!matchesSpaceInvite(currentOwnedSpace(scope.spaceId), scope.review)) {
        clearSpaceInviteReview();
        showToast("Contact or Space changed. Review the invite again.", "error");
        return;
      }
      const { contact_id: contactId, review } = scope.review;
      clearSpaceInviteReview();
      scope.grant = review;
      setSpaceInviteBusy(true);
      try {
        const res = await apiRequest(
          "POST",
          "/api/v1/spaces/" + encodeURIComponent(scope.spaceId) + "/invite-reviewed",
          { contact_id: contactId, review }
        );
        if (scope !== state.spaceInviteScope || scope.grant !== review || spaceInviteTarget() !== contactId ||
            !spaceMemberControlsVisible() || !currentOwnedSpace(scope.spaceId)) return;
        if (res.epoch !== review.epoch || typeof res.space_invite_code !== "string" ||
            !/^WBG0:[A-Za-z0-9_-]+$/.test(res.space_invite_code)) throw new Error("unconfirmed");
        clearManualCodeCopy(el("btn-copy-space-invite"));
        scope.code = res.space_invite_code;
        el("space-invite-code-out").textContent = shortId(scope.code);
        el("space-invite-output-wrap").classList.remove("hidden");
        showToast(review.members.includes(contactId) ? "Invite reissued." : "Member added. The invite code is ready.", "success");
      } catch (err) {
        if (scope === state.spaceInviteScope && err.status === 409) {
          await Promise.allSettled([refreshSpaces(), refreshContacts(false)]);
          if (scope === state.spaceInviteScope) showToast("Contact or Space changed. Review the invite again.", "error");
          return;
        }
        if (scope === state.spaceInviteScope) {
          showToast("Invite not confirmed. Check membership before trying again.", "error");
        }
      } finally {
        if (scope === state.spaceInviteScope) {
          scope.grant = null;
          setSpaceInviteBusy(false);
        }
      }
    });

    el("btn-copy-space-invite").addEventListener("click", () => {
      const scope = state.spaceInviteScope;
      const code = scope?.code;
      return copyCompactCode(el("btn-copy-space-invite"), code, "Space invite code", () =>
        state.unlocked && scope === state.spaceInviteScope && scope?.code === code && inspectorVisible() &&
        !el("inspector-members-pane").classList.contains("hidden") &&
        el("modal-backdrop").classList.contains("hidden"));
    });

    el("space-revoke-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      if (!el("space-revoke-submit").disabled) return reviewSpaceRevoke(el("space-revoke-member-input").value.trim());
    });
    el("space-revoke-member-input").addEventListener("input", () => clearSpaceRevokeReview());
    el("space-revoke-cancel").addEventListener("click", () => {
      clearSpaceRevokeReview();
      el("space-revoke-member-input").value = "";
      el("space-revoke-member-input").focus();
    });
    el("space-revoke-confirm").addEventListener("click", confirmSpaceRevoke);

    // Compose, Typing, Clipboard Image Paste, Drag & Drop, Consent-Gated Unfurl
    el("compose-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      return sendPrimaryMessage();
    });

    el("compose-input").addEventListener("keydown", (ev) => {
      if (ev.defaultPrevented || composingKey(ev)) return;
      if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        if (!ev.repeat) return sendPrimaryMessage();
      }
    });

    el("compose-input").addEventListener("input", () => {
      const draft = activeComposeDraft();
      if (draft) {
        draft.revision += 1;
      }
      updateComposeUrlDetection();
      maybeEmitTypingNotification();
    });

    el("compose-input").addEventListener("paste", async (ev) => {
      const cd = ev.clipboardData;
      if (!cd) {
        return;
      }
      const imageFiles = [];
      if (cd.items) {
        for (const item of Array.from(cd.items)) {
          if (item && item.kind === "file" && String(item.type || "").startsWith("image/")) {
            const fileObj = item.getAsFile();
            if (fileObj) {
              imageFiles.push(fileObj);
            }
          }
        }
      } else if (cd.files) {
        for (const f of Array.from(cd.files)) {
          if (f && String(f.type || "").startsWith("image/")) {
            imageFiles.push(f);
          }
        }
      }
      if (imageFiles.length > 0) {
        ev.preventDefault();
        await encryptAndStageFiles(imageFiles);
      }
    });

    el("btn-cancel-reply").addEventListener("click", () => {
      const draft = activeComposeDraft();
      if (draft) {
        draft.reply = null;
        renderComposeStaging();
      }
    });

    el("btn-clean-compose-url").addEventListener("click", () => {
      const input = el("compose-input");
      const draft = activeComposeDraft();
      const original = extractFirstUrl(input.value);
      if (!draft || !original || draft.sending) return;
      const clean = withoutLinkTracking(original);
      if (clean === original) return;
      input.value = input.value.replace(original, () => clean);
      draft.text = input.value;
      draft.revision += 1;
      updateComposeUrlDetection();
      input.focus();
    });
    el("btn-copy-original-url").addEventListener("click", () => {
      const original = extractFirstUrl(el("compose-input").value);
      if (state.unlocked && original) copyToClipboard(original, "Original link");
    });
    el("btn-consent-compose-unfurl").addEventListener("click", () => {
      const url = extractFirstUrl(el("compose-input").value);
      if (url) {
        consentAndUnfurlUrl(url, null);
      }
    });
    el("btn-check-youtube").addEventListener("click", checkYouTubeReview);
    el("attachment-share-form").addEventListener("submit", sendAttachmentShare);
    el("attachment-share-contact").addEventListener("change", () => {
      el("attachment-share-status").textContent = "";
      el("attachment-share-consent").checked = false;
      updateAttachmentShareButton();
    });
    el("attachment-share-consent").addEventListener("change", updateAttachmentShareButton);
    const youtubeDisabled = el("youtube-player-disabled");
    try {
      youtubeDisabled.checked = localStorage.getItem(PREF_KEY_DISABLE_YOUTUBE) === "1";
    } catch (_err) {
      // The current page can still disable the player.
    }
    youtubeDisabled.addEventListener("change", () => {
      try {
        localStorage.setItem(PREF_KEY_DISABLE_YOUTUBE, youtubeDisabled.checked ? "1" : "0");
      } catch (_err) {
        // Keep the preference for the current page.
      }
      if (youtubeReview) {
        if (youtubeDisabled.checked && youtubeReview.frame) {
          unloadYouTubePlayer(youtubeReview);
          el("youtube-eligibility-status").textContent = "YouTube player unloaded.";
        }
        updateYouTubeButton(youtubeReview);
      }
    });
    el("btn-stop-youtube").addEventListener("click", () => {
      unloadYouTubePlayer(youtubeReview);
      el("youtube-eligibility-status").textContent = "YouTube player unloaded.";
    });
    el("btn-youtube-watch-share").addEventListener("click", () => startYouTubeWatch("share"));
    el("btn-youtube-watch-follow").addEventListener("click", () => startYouTubeWatch("follow"));
    el("btn-youtube-watch-resync").addEventListener("click", () => requestWatchPlayback(youtubeReview?.watch));
    el("btn-youtube-watch-stop").addEventListener("click", () => stopYouTubeWatch(youtubeReview));
    window.addEventListener("blur", clearRouterInvitationCopy);
    document.addEventListener("visibilitychange", () => {
      renderAndroidNetworkControls();
      // Background throttling can stop the clock and defer timers. A
      // hidden interval says nothing about the viewer's connection.
      const watch = state.watchSession;
      if (document.hidden && watch?.stallTimer != null && !watch.fileSwitch) {
        window.clearTimeout(watch.stallTimer);
        watch.stallTimer = null;
        watch.stallOnResume = true;
      } else if (!document.hidden && watch?.stallOnResume) {
        watch.stallOnResume = false;
        if (watch.player.readyState < 3) watchForStall(watch);
      }
      if (playbackDetails.open && !document.hidden) refreshPlaybackDetails();
      if (!document.hidden) refreshQuietHours();
      if (savedVideoPreview) renderSavedVideoStorage(savedVideoPreview);
      if (document.hidden) {
        cancelSignupPreview?.();
        clearRouterInvitationCopy();
        closeDiscordReply?.();
        clearRecommendationReview();
        window.clearTimeout(state.networkTimer);
        if (offlineSaveView) {
          window.clearTimeout(offlineSaveView.timer);
          if (!offlineSaveView.changing) {
            offlineSaveView.request?.abort();
            offlineSaveView.request = null;
          }
        }
        stopPushToTalk();
        clearRemoteScreenView();
        void stopCallCamera();
        clearCallCameraView();
      } else {
        if (savedVideoPreview) void refreshSavedVideoStorage(savedVideoPreview);
        if (offlineSaveView) void updateOfflineSaves(offlineSaveView);
        renderCallCamera();
        if (!state.network || !state.relayAddr || needsNetworkPoll()) void refreshNetwork("poll");
        resumeDmReceipts();
        refreshReactionCards();
        void markVisibleConversationRead();
        void refreshDmUnreadCounts();
      }
      if (document.hidden && ["opening", "recording", "finishing"].includes(voiceNote?.phase)) {
        closeModals();
      }
      if (document.hidden && youtubeReview?.frame) {
        unloadYouTubePlayer(youtubeReview);
        el("youtube-eligibility-status").textContent = "YouTube player unloaded.";
      }
    });
    window.addEventListener("pagehide", () => {
      clearOfflineSaves();
      closeMessageNotifications();
      stopScreenSharingOnDisconnect();
      stopCallCamera(false);
      clearCallCameraView();
      unloadYouTubePlayer(youtubeReview);
    });
    el("btn-open-youtube").addEventListener("click", () => {
      if (state.unlocked && youtubeReview) {
        window.open(youtubeReview.url, "_blank", "noopener,noreferrer");
      }
    });
    el("btn-copy-youtube").addEventListener("click", () => {
      if (state.unlocked && youtubeReview) {
        copyToClipboard(youtubeReview.url, "YouTube link");
      }
    });

    el("btn-dismiss-compose-unfurl").addEventListener("click", () => {
      const draft = activeComposeDraft();
      if (draft) {
        draft.dismissedUrl = extractFirstUrl(el("compose-input").value);
        updateComposeUrlDetection();
      }
    });
    el("btn-retry-commons-local").addEventListener("click", () => {
      if (!savedCommonsLink?.failed || !savedCommonsLinkIsCurrent(savedCommonsLink)) return;
      savedCommonsLink = null;
      renderCommonsLinkPreview();
      if (savedCommonsLink) return startSavedCommonsLookup(savedCommonsLink);
    });
    el("btn-check-commons-file").addEventListener("click", checkCommonsLink);
    el("btn-attach-commons-file").addEventListener("click", attachCommonsLink);

    const mediaFileInput = el("media-file-input");
    el("btn-attach-media").addEventListener("click", () => {
      const scope = currentScope();
      if (state.unlocked && scope) {
        mediaFileSelection = { scope, session: state.mediaSession };
        mediaFileInput.click();
      }
    });
    mediaFileInput.addEventListener("cancel", () => {
      mediaFileSelection = null;
    });
    mediaFileInput.addEventListener("change", async () => {
      const selection = mediaFileSelection;
      mediaFileSelection = null;
      const files = Array.from(mediaFileInput.files);
      mediaFileInput.value = "";
      if (selection?.session === state.mediaSession) {
        await encryptAndStageFiles(files, selection.scope);
      }
    });
    el("btn-open-voice-note").addEventListener("click", recordVoiceNote);
    el("btn-stop-voice-note").addEventListener("click", () => {
      if (voiceNote) {
        stopVoiceNote(voiceNote);
      }
    });
    el("btn-attach-voice-note").addEventListener("click", attachVoiceNote);
    el("btn-open-gifs").addEventListener("click", () => openComposerMediaPicker("gif"));
    el("btn-open-commons-videos").addEventListener("click", () => openComposerMediaPicker("video"));
    el("btn-open-images").addEventListener("click", () => openComposerMediaPicker("image"));
    el("btn-close-saved-video").addEventListener("click", () => clearSavedVideoPreview(true));
    el("btn-saved-video-retain").addEventListener("click", () => updateSavedVideoStorage(false));
    el("btn-saved-video-keep").addEventListener("click", () => updateSavedVideoStorage(true));
    el("gif-query").addEventListener("input", updateComposerMediaQuery);
    el("gif-offline-only").addEventListener("change", updateComposerMediaQuery);
    el("gif-include-relays").addEventListener("change", updateComposerMediaQuery);
    el("btn-search-commons-gifs").addEventListener("click", () => searchCommonsMedia("wikimedia"));
    el("btn-search-openverse").addEventListener("click", () => searchCommonsMedia("openverse"));
    el("gif-query").addEventListener("keydown", navigateMediaPickerResults);
    el("gif-results").addEventListener("keydown", navigateMediaPickerResults);

    const dock = el("compose-dock");
    const dropOverlay = el("drop-zone-overlay");
    dock.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      dropOverlay.classList.remove("hidden");
    });
    dock.addEventListener("dragleave", () => {
      dropOverlay.classList.add("hidden");
    });
    dock.addEventListener("drop", async (ev) => {
      ev.preventDefault();
      dropOverlay.classList.add("hidden");
      if (ev.dataTransfer && ev.dataTransfer.files) {
        await encryptAndStageFiles(ev.dataTransfer.files);
      }
    });

    // Inspector & Thread Reply
    el("btn-toggle-inspector").addEventListener("click", () => {
      if (!inspectorVisible()) {
        setInspectorTab(state.inspectorTab);
        if (tabletLayout?.matches) el("btn-close-inspector").focus();
        return;
      }
      if (phoneLayout?.matches) showPhonePane("conversation");
      else setInspectorOpen(false);
    });
    el("btn-close-inspector").addEventListener("click", () => {
      if (phoneLayout?.matches) {
        showPhonePane("conversation");
        return;
      }
      el("btn-toggle-inspector").focus();
      setInspectorOpen(false);
    });
    document.querySelectorAll("[data-inspector-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        setInspectorTab(btn.dataset.inspectorTab);
      });
    });

    el("thread-compose-input").addEventListener("input", () => {
      const draft = state.visibleThreadDraft;
      if (!draft) return;
      draft.text = el("thread-compose-input").value;
      draft.revision += 1;
    });
    el("thread-compose-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      await sendThreadReply();
    });

    el("btn-find-shared-video").addEventListener("click", findSharedVideo);
    el("btn-follow-shared-video").addEventListener("click", followSharedVideo);

    // Voice & Screen Call Controls + Screen Lightbox
    el("btn-toggle-call-deck").addEventListener("click", () => {
      state.call.deckOpen = !state.call.deckOpen;
      if (state.call.deckOpen) {
        refreshActiveCalls();
      } else {
        stopPushToTalk();
      }
      renderCallDeck();
    });
    el("btn-call-refresh").addEventListener("click", refreshActiveCalls);
    el("btn-call-join").addEventListener("click", joinCallRoom);
    el("btn-call-leave").addEventListener("click", leaveCallRoom);
    el("btn-call-audio-toggle").addEventListener("click", toggleCallAudio);
    el("btn-call-camera-toggle").addEventListener("click", toggleCallCamera);
    el("btn-stop-camera-sharing").addEventListener("click", () => stopCallCamera());
    const talkButton = el("btn-call-push-to-talk");
    el("call-transmit-mode").addEventListener("change", changeChannelControls);
    for (const action of Object.keys(callKeys)) {
      el("call-" + action + "-key").addEventListener("change", changeChannelControls);
    }
    document.addEventListener("keydown", callShortcut);
    document.addEventListener("keyup", event => {
      // Match the physical key on release even if the layout or modifiers changed.
      if (state.call.pushToTalk === "shortcut-" + (event.code || String(event.key || "").toUpperCase())) {
        event.preventDefault();
        stopPushToTalk();
      }
    }, true);
    document.addEventListener("focusin", event => {
      if (typingTarget(event.target)) stopPushToTalk();
    });
    document.addEventListener("compositionstart", stopPushToTalk);
    talkButton.addEventListener("pointerdown", (ev) => {
      if (ev.button === 0 && ev.isPrimary) {
        return startPushToTalk(ev.pointerId);
      }
    });
    for (const event of ["pointerup", "pointercancel", "pointerleave", "lostpointercapture"]) {
      talkButton.addEventListener(event, (ev) => {
        if (state.call.pushToTalk === ev.pointerId) {
          stopPushToTalk();
        }
      });
    }
    talkButton.addEventListener("keydown", (ev) => {
      if ((ev.key === " " || ev.key === "Enter") && plainCallKey(ev)) {
        ev.preventDefault();
        if (!ev.repeat) {
          return startPushToTalk(ev.key);
        }
      }
    });
    talkButton.addEventListener("keyup", (ev) => {
      if (ev.key === state.call.pushToTalk) {
        ev.preventDefault();
        stopPushToTalk();
      }
    });
    talkButton.addEventListener("blur", stopPushToTalk);
    window.addEventListener("blur", stopPushToTalk);
    el("call-devices").addEventListener("toggle", refreshCallDevices);
    el("call-audio-input").addEventListener("change", changeCallAudioInput);
    el("call-audio-output").addEventListener("change", changeCallAudioOutput);
    el("call-camera-input").addEventListener("change", changeCallCameraInput);
    el("call-audio-participant").addEventListener("change", renderCallParticipantVolume);
    el("call-participant-volume").addEventListener("input", () => changeCallParticipantAudio(false));
    el("btn-mute-call-participant").addEventListener("click", () => changeCallParticipantAudio(true));
    navigator.mediaDevices?.addEventListener?.("devicechange", refreshCallDevices);
    el("btn-call-deafen-toggle").addEventListener("click", toggleCallDeafen);
    el("call-custom-room-input").addEventListener("input", renderCallDeck);
    el("call-format").addEventListener("change", chooseCallFormat);
    el("btn-call-screen-toggle").addEventListener("click", toggleScreenShare);
    el("btn-stop-screen-sharing").addEventListener("click", stopSharingScreen);
    el("btn-call-send-test-frame").addEventListener("click", sendTestScreenFrame);
    const primaryScreen = el("screen-share-canvas");
    primaryScreen.addEventListener("click", () => {
      if (state.call.screenView && el("screen-canvas-overlay").classList.contains("hidden")) {
        enlargeScreen(primaryScreen, primaryScreen, el("screen-share-label").textContent);
      }
    });
    primaryScreen.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        if (!event.repeat) primaryScreen.click();
      }
    });

    // Direct Volatile Capability Override
    el("capability-override-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      state.volatileCapability = el("capability-hex-input").value.trim();
      el("capability-hex-input").value = "";
      closeModals();
      await refreshDaemonStatus();
    });
    el("btn-clear-capability").addEventListener("click", () => {
      state.volatileCapability = "";
      el("capability-hex-input").value = "";
      closeModals();
      showToast("Cleared volatile X-Wbg-Capability override.", "info");
    });

    window.addEventListener("pagehide", () => {
      purgeUnlockedClientState();
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    state.notificationsEnabled = readUiPref(PREF_KEY_NOTIFY, "0") === "1";
    applyBrowserLayout(savedPhoneDisplay?.layout || readUiPref(PREF_KEY_LAYOUT, "advanced"));
    loadQuietHours();
    setupAppearance();
    const cacheMedia = el("cache-downloaded-media");
    cacheMedia.checked = readUiPref(PREF_KEY_MEDIA_CACHE, "0") === "1";
    cacheMedia.addEventListener("change", () => {
      writeUiPref(PREF_KEY_MEDIA_CACHE, cacheMedia.checked ? "1" : "0");
      renderTimeline();
      renderThreadDrawer();
    });
    try {
      window.localStorage?.removeItem(PREF_KEY_SAVE_DM_VIDEOS);
    } catch (_err) {
      // The legacy key is never read, even if it cannot be removed.
    }
    syncDmVideoPreference(null, true);
    el("save-dm-videos").addEventListener("change", () => {
      syncDmVideoPreference(state.account, true, el("save-dm-videos").checked);
    });
    updateGateHandlePreview();
    bindUiEvents();
    renderAll();
    // Android can finish loading the main frame even if the UI handlers failed to bind.
    if (androidWebView) document.documentElement.dataset.wbgReady = "true";
    refreshDaemonStatus();
  });
})();
