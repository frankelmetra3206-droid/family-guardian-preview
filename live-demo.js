// =============================================================================
// Family Guardian AI — Live Protection Demo
// live-demo.js
//
// Proof-of-concept only. Does NOT integrate with real phone calls or capture
// device/system audio. It listens through the microphone (e.g. a call on
// speakerphone) using the browser's built-in speech recognition, OR — if
// that is unavailable — plays back a simulated transcript in fragments.
//
// Reuses the existing detection engine unchanged: this file calls only the
// pure function analyzeTranscript(rawText) plus the RISK_LEVEL / SCORE /
// LIVE_ANALYSIS_INTERVAL_MS constants already defined in script.js.
//
// Privacy: no audio is recorded, no transcript is written to storage. The
// transcript lives in a JS variable for the duration of this screen and is
// cleared when "Stop Protection" is pressed or the page is closed/reloaded.
// =============================================================================

(function () {
  "use strict";

  // ── Simulated fallback transcript ─────────────────────────────────────────
  // Built from real phrases in SCAM_DB (BANK_IMPERSONATION, URGENCY,
  // OTP_REQUEST, GIFT_CARDS) so the engine reacts the same way it would to a
  // real call following this pattern. Escalates SAFE -> CAUTION -> SUSPICIOUS
  // -> HIGH RISK so all four demo states are reachable.
  const FALLBACK_FRAGMENTS = [
    "Hello, this is the fraud department calling about your account.",
    "We have noticed some suspicious activity on your account today.",
    "This is an urgent matter and it needs your attention right now.",
    "For your protection we are going to send a verification code to your phone.",
    "Please read me the verification code as soon as you receive it.",
    "There is a small reactivation fee to clear this from your account.",
    "You can pay with gift cards from any pharmacy or grocery store.",
    "Please buy gift cards now and read me the numbers on the back.",
  ];
  const FRAGMENT_INTERVAL_MS = 2500;

  // How long to wait for the first speech-recognition result before giving
  // up and switching to the simulated fallback (covers browsers that expose
  // SpeechRecognition but never actually deliver results).
  const SPEECH_WATCHDOG_MS = 8000;

  const HIGH_RISK_ALERT_TEXT =
    "STOP. Do not send money, gift cards, verification codes, or banking " +
    "information. Hang up and verify using an official number.";

  // Engine returns 5 levels; this screen shows the 4 the spec asks for.
  // EDUCATIONAL CONTENT is always a low-score result, so it maps to Safe.
  const LEVEL_DISPLAY = {
    [RISK_LEVEL.SAFE]:        { label: "Safe",       cls: "risk-level-safe" },
    [RISK_LEVEL.EDUCATIONAL]: { label: "Safe",       cls: "risk-level-safe" },
    [RISK_LEVEL.CAUTION]:     { label: "Caution",    cls: "risk-level-caution" },
    [RISK_LEVEL.SUSPICIOUS]:  { label: "Suspicious", cls: "risk-level-suspicious" },
    [RISK_LEVEL.HIGH_RISK]:   { label: "High Risk",  cls: "risk-level-high-risk" },
  };

  // ── State ───────────────────────────────────────────────────────────────
  let active                = false;
  let recognition           = null;
  let usingSpeechRecognition = false;
  let gotSpeechResult       = false;
  let speechWatchdogTimer   = null;
  let fragmentTimer         = null;
  let fragmentIndex         = 0;
  let analysisTimer         = null;
  let analysisText          = ""; // finalized transcript fed to analyzeTranscript()
  let highRiskShown         = false;

  // ── DOM refs ────────────────────────────────────────────────────────────
  const startBtn       = document.getElementById("start-protection-btn");
  const stopBtn        = document.getElementById("stop-protection-btn");
  const statusEl       = document.getElementById("live-demo-status");
  const modeNoteEl     = document.getElementById("live-demo-mode-note");
  const transcriptEl   = document.getElementById("live-demo-transcript");
  const levelBadgeEl   = document.getElementById("live-demo-risk-level");
  const scoreEl        = document.getElementById("live-demo-risk-score");
  const categoriesEl   = document.getElementById("live-demo-categories");
  const phrasesEl      = document.getElementById("live-demo-phrases");
  const alertEl        = document.getElementById("live-demo-alert");
  const alertDismissBtn = document.getElementById("live-demo-alert-dismiss-btn");

  // ── Rendering helpers ───────────────────────────────────────────────────

  function renderTranscript(text) {
    if (!text || !text.trim()) {
      transcriptEl.innerHTML =
        '<p class="live-demo-transcript-placeholder">The words from the call will appear here…</p>';
      return;
    }
    transcriptEl.textContent = text;
    transcriptEl.scrollTop = transcriptEl.scrollHeight;
  }

  function renderList(el, items) {
    if (!items || items.length === 0) {
      el.innerHTML = '<li class="live-demo-list-empty">None yet</li>';
      return;
    }
    el.innerHTML = items.map((item) => `<li>${escHtml(item)}</li>`).join("");
  }

  function showHighRiskAlert() {
    if (highRiskShown) return;
    highRiskShown = true;
    alertEl.classList.remove("hidden");
    announceAssertive?.(HIGH_RISK_ALERT_TEXT);
  }

  function resetRiskPanel() {
    levelBadgeEl.textContent = "Safe";
    levelBadgeEl.className = "risk-level-badge live-demo-risk-badge risk-level-safe";
    scoreEl.textContent = "0 / 100";
    renderList(categoriesEl, []);
    renderList(phrasesEl, []);
  }

  // ── Engine call ─────────────────────────────────────────────────────────

  function runAnalysis() {
    const result = analyzeTranscript(analysisText);

    const display = LEVEL_DISPLAY[result.level] || LEVEL_DISPLAY[RISK_LEVEL.SAFE];
    levelBadgeEl.textContent = display.label;
    levelBadgeEl.className = `risk-level-badge live-demo-risk-badge ${display.cls}`;
    scoreEl.textContent = `${result.score} / 100`;

    renderList(categoriesEl, result.matchedCategories.map((c) => c.label));

    const phrases = [...new Set(result.matchedCategories.flatMap((c) => c.matchedPhrases))];
    renderList(phrasesEl, phrases);

    if (result.level === RISK_LEVEL.HIGH_RISK) {
      showHighRiskAlert();
    }
  }

  // ── Web Speech API ──────────────────────────────────────────────────────

  function startSpeechRecognition() {
    const SpeechRecognitionCtor = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SpeechRecognitionCtor) return false;

    try {
      recognition = new SpeechRecognitionCtor();
    } catch (err) {
      return false;
    }

    recognition.continuous     = true;
    recognition.interimResults = true;
    recognition.lang           = "en-US"; // matches the language of SCAM_DB phrases

    gotSpeechResult = false;

    recognition.onresult = (event) => {
      gotSpeechResult = true;
      let finalChunk   = "";
      let interimChunk = "";

      for (let i = event.resultIndex; i < event.results.length; i++) {
        const piece = event.results[i][0].transcript;
        if (event.results[i].isFinal) {
          finalChunk += `${piece} `;
        } else {
          interimChunk += piece;
        }
      }

      if (finalChunk.trim()) {
        analysisText = analysisText
          ? `${analysisText} ${finalChunk.trim()}`
          : finalChunk.trim();
      }

      const display = interimChunk
        ? `${analysisText}${analysisText ? " " : ""}${interimChunk}`
        : analysisText;
      renderTranscript(display);
    };

    recognition.onend = () => {
      if (active && usingSpeechRecognition) {
        try { recognition.start(); } catch (err) { /* restart race — ignore */ }
      }
    };

    recognition.onerror = (event) => {
      const fatal = ["not-allowed", "service-not-allowed", "audio-capture", "network"];
      if (fatal.includes(event.error)) {
        switchToFallback("Microphone access isn't available on this device. Showing a simulated demo transcript.");
      }
      // Other errors (e.g. "no-speech", "aborted") rely on onend to restart.
    };

    try {
      recognition.start();
    } catch (err) {
      return false;
    }

    // Watchdog: if Web Speech API exists but never delivers a result
    // (a known iOS Safari failure mode), fall back automatically.
    speechWatchdogTimer = setTimeout(() => {
      if (active && usingSpeechRecognition && !gotSpeechResult) {
        switchToFallback("No speech detected yet on this device. Showing a simulated demo transcript.");
      }
    }, SPEECH_WATCHDOG_MS);

    return true;
  }

  function stopSpeechRecognition() {
    if (speechWatchdogTimer) {
      clearTimeout(speechWatchdogTimer);
      speechWatchdogTimer = null;
    }
    if (recognition) {
      recognition.onend   = null;
      recognition.onerror = null;
      try { recognition.stop(); } catch (err) { /* already stopped */ }
      recognition = null;
    }
  }

  function switchToFallback(message) {
    if (!active || !usingSpeechRecognition) return;
    usingSpeechRecognition = false;
    stopSpeechRecognition();
    modeNoteEl.textContent = message;
    modeNoteEl.classList.remove("hidden");
    statusEl.textContent = "Showing a simulated demo transcript.";
    startFallback();
  }

  // ── Simulated fallback transcript ──────────────────────────────────────

  function startFallback() {
    fragmentIndex = 0;
    fragmentTimer = setInterval(() => {
      if (fragmentIndex >= FALLBACK_FRAGMENTS.length) {
        clearInterval(fragmentTimer);
        fragmentTimer = null;
        return;
      }
      const fragment = FALLBACK_FRAGMENTS[fragmentIndex];
      analysisText = analysisText ? `${analysisText} ${fragment}` : fragment;
      renderTranscript(analysisText);
      fragmentIndex++;
      runAnalysis();
    }, FRAGMENT_INTERVAL_MS);
  }

  function stopFallback() {
    if (fragmentTimer) {
      clearInterval(fragmentTimer);
      fragmentTimer = null;
    }
  }

  // ── Start / Stop Protection ────────────────────────────────────────────

  function startProtection() {
    active        = true;
    highRiskShown = false;
    analysisText  = "";

    alertEl.classList.add("hidden");
    modeNoteEl.classList.add("hidden");
    renderTranscript("");
    resetRiskPanel();

    startBtn.classList.add("hidden");
    stopBtn.classList.remove("hidden");
    stopBtn.disabled = false;

    const SpeechRecognitionCtor = window.SpeechRecognition || window.webkitSpeechRecognition;

    if (SpeechRecognitionCtor) {
      usingSpeechRecognition = true;
      statusEl.textContent = "Listening… put the call on speaker or speak near the phone.";
      const started = startSpeechRecognition();
      if (!started) {
        usingSpeechRecognition = false;
        modeNoteEl.textContent = "Speech recognition isn't available on this device. Showing a simulated demo transcript.";
        modeNoteEl.classList.remove("hidden");
        statusEl.textContent = "Showing a simulated demo transcript.";
        startFallback();
      }
    } else {
      usingSpeechRecognition = false;
      modeNoteEl.textContent = "Speech recognition isn't available on this browser. Showing a simulated demo transcript.";
      modeNoteEl.classList.remove("hidden");
      statusEl.textContent = "Showing a simulated demo transcript.";
      startFallback();
    }

    analysisTimer = setInterval(runAnalysis, LIVE_ANALYSIS_INTERVAL_MS);
    runAnalysis();
  }

  function stopProtection() {
    active                 = false;
    usingSpeechRecognition = false;

    stopSpeechRecognition();
    stopFallback();

    if (analysisTimer) {
      clearInterval(analysisTimer);
      analysisTimer = null;
    }

    startBtn.classList.remove("hidden");
    stopBtn.classList.add("hidden");
    stopBtn.disabled = true;

    statusEl.textContent = 'Press "Start Protection" to begin.';
    modeNoteEl.classList.add("hidden");
    alertEl.classList.add("hidden");

    // Privacy: nothing is kept once the demo stops.
    analysisText = "";
    renderTranscript("");
    resetRiskPanel();
  }

  // ── Wire up controls ────────────────────────────────────────────────────

  startBtn?.addEventListener("click", startProtection);
  stopBtn?.addEventListener("click", stopProtection);
  alertDismissBtn?.addEventListener("click", () => {
    alertEl.classList.add("hidden");
  });

  // ── Service worker registration (best-effort) ─────────────────────────

  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("sw.js").catch(() => {
        /* installability is best-effort for this demo */
      });
    });
  }

  // ── Initial UI state ───────────────────────────────────────────────────
  resetRiskPanel();
  stopBtn.disabled = true;

})();
