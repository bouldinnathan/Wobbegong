"use strict";

function youtubeWatchControls(player, videoId, notify) {
  // A paused player has no playback drift to ignore. Keep small manual seeks in sync.
  const pausedSeekTolerance = 0.01;
  let mode = null;
  let sampleTimer = null;
  let previous = null;
  let pending = null;
  let startedHere = false;

  function onSelectedVideo() {
    try {
      return new URL(player.getVideoUrl()).searchParams.get("v") === videoId;
    } catch (_err) {
      return false;
    }
  }

  function sample(force = false) {
    if (mode !== "share" || !onSelectedVideo()) {
      return;
    }
    const state = player.getPlayerState();
    const position = player.getCurrentTime();
    if (![0, 1, 2].includes(state) || !Number.isFinite(position) || position < 0) {
      return;
    }
    const now = performance.now();
    const playing = state === 1;
    const rate = player.getPlaybackRate();
    const expected = previous && previous.position + (previous.playing ? (now - previous.now) * previous.rate / 1000 : 0);
    const tolerance = state === 2 ? pausedSeekTolerance : 0.7;
    if (force || !previous || playing !== previous.playing || Math.abs(position - expected) > tolerance) {
      notify("wbg-youtube-playback", { positionMs: Math.min(86400000, Math.round(position * 1000)), playing });
    }
    previous = { position, playing, now, rate: rate > 0 && Number.isFinite(rate) ? rate : 1 };
  }

  function apply() {
    if (mode !== "follow" || !pending) {
      return;
    }
    const state = player.getPlayerState();
    if (!startedHere || ![1, 2].includes(state) || !onSelectedVideo()) {
      if (!startedHere || state === 0) {
        notify("wbg-youtube-local-play-needed");
      }
      return;
    }
    const { positionMs, playing, receivedAt } = pending;
    pending = null;
    const age = performance.now() - receivedAt;
    if (age > 15000) {
      notify("wbg-youtube-watch-update-needed");
      return;
    }
    const duration = player.getDuration();
    const estimate = Math.min(86400000, positionMs + (playing ? age : 0)) / 1000;
    const position = duration > 0 ? Math.min(estimate, duration) : estimate;
    if (!playing && state === 1) {
      player.pauseVideo();
    }
    if (Math.abs(position - player.getCurrentTime()) > (playing ? 0.65 : pausedSeekTolerance)) {
      player.seekTo(position, true);
    }
    if (playing && state === 2) {
      player.playVideo();
    }
    notify("wbg-youtube-following");
  }

  return {
    stateChanged(state) {
      // Before the selected video first plays locally, no control is applied,
      // including seekTo, which can start a cued YouTube video.
      if (state === 1) {
        startedHere = onSelectedVideo();
        if (!startedHere && mode) {
          notify("wbg-youtube-video-changed");
        }
      }
      if (mode) {
        sample();
        apply();
      }
    },
    autoplayBlocked() {
      if (mode === "follow") {
        notify("wbg-youtube-local-play-needed");
      }
    },
    command(data) {
      if (data.type === "wbg-youtube-watch-mode" && [null, "share", "follow"].includes(data.mode)) {
        mode = data.mode;
        previous = null;
        pending = null;
        clearInterval(sampleTimer);
        sampleTimer = mode === "share" ? setInterval(sample, 500) : null;
        sample(true);
      } else if (data.type === "wbg-youtube-watch-snapshot") {
        sample(true);
      } else if (data.type === "wbg-youtube-watch-hold" && mode === "follow") {
        pending = null;
        if (startedHere && onSelectedVideo()) {
          player.pauseVideo();
        }
      } else if (data.type === "wbg-youtube-watch-apply" && mode === "follow" &&
          Number.isSafeInteger(data.positionMs) && data.positionMs >= 0 && data.positionMs <= 86400000 &&
          typeof data.playing === "boolean") {
        pending = { positionMs: data.positionMs, playing: data.playing, receivedAt: performance.now() };
        apply();
      }
    },
  };
}

(() => {
  const { appOrigin, playerProof } = document.documentElement.dataset;
  if (window.parent === window) {
    return;
  }

  const notify = (type, fields) => window.parent.postMessage({ type, playerProof, ...fields }, appOrigin);
  let requested = false;
  let watch = null;
  window.addEventListener("message", (event) => {
    if (event.origin !== appOrigin || event.source !== window.parent || event.data?.playerProof !== playerProof) {
      return;
    }
    if (requested) {
      watch?.command(event.data);
      return;
    }
    if (event.data.type !== "wbg-youtube-load" ||
        typeof event.data.videoId !== "string" || !/^[A-Za-z0-9_-]{11}$/.test(event.data.videoId)) {
      return;
    }
    requested = true;
    const videoId = event.data.videoId;
    window.onYouTubeIframeAPIReady = () => {
      const url = new URL("https://www.youtube-nocookie.com/embed/" + videoId);
      url.search = new URLSearchParams({ enablejsapi: "1", origin: location.origin, autoplay: "0", playsinline: "1" });
      const frame = document.createElement("iframe");
      frame.title = "YouTube video player";
      frame.allow = "fullscreen; encrypted-media";
      frame.allowFullscreen = true;
      frame.referrerPolicy = "strict-origin-when-cross-origin";
      frame.src = url.href;
      document.body.append(frame);
      new window.YT.Player(frame, {
        events: {
          onReady: (event) => {
            watch = youtubeWatchControls(event.target, videoId, notify);
            notify("wbg-youtube-loaded");
          },
          onStateChange: (event) => watch?.stateChanged(event.data),
          onAutoplayBlocked: () => watch?.autoplayBlocked(),
          onError: (event) => notify("wbg-youtube-failed", { code: event.data }),
        },
      });
    };

    const script = document.createElement("script");
    script.src = "https://www.youtube.com/iframe_api";
    script.referrerPolicy = "strict-origin-when-cross-origin";
    script.addEventListener("error", () => notify("wbg-youtube-failed"), { once: true });
    document.head.append(script);
  });
  notify("wbg-youtube-ready");
})();
