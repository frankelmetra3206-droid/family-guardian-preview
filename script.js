"use strict";

// ============================================================================
// Family Guardian AI — V2  |  script.js
// ============================================================================
// Table of Contents:
//   01. Constants & Enums
//   02. i18n Strings
//   03. Scam Detection Database (27 categories)
//   04. Analysis Engine
//   05. Trust System
//   06. Storage — Contacts, History, Settings
//   07. UI — Protection Mode
//   08. UI — Caller Screening
//   09. UI — Results Rendering
//   10. UI — Contacts Manager
//   11. UI — Guardian Contacts
//   12. UI — History
//   13. UI — Settings
//   14. Modals
//   15. Event Handlers
//   16. Init
// ============================================================================


// ============================================================================
// 01. CONSTANTS & ENUMS
// ============================================================================

const SCORING_ENGINE_VERSION = "2.0.0";

const PROTECTION_LEVEL = {
  NORMAL:   "normal",
  SENIOR:   "senior",
  GUARDIAN: "guardian",
};

const RISK_LEVEL = {
  SAFE:        "SAFE",
  EDUCATIONAL: "EDUCATIONAL CONTENT",
  CAUTION:     "CAUTION",
  SUSPICIOUS:  "SUSPICIOUS",
  HIGH_RISK:   "HIGH RISK",
};

const TRUST_STATUS = {
  TRUSTED:     "trusted",
  OBSERVATION: "observation",
  UNKNOWN:     "unknown",
};

const TRUST_BADGE = {
  VERIFIED:    "Verified Family",
  TRUSTED:     "Trusted Contact",
  ESTABLISHED: "Established Contact",
  OBSERVATION: "Observation Contact",
  NEW:         "New Contact",
};

// Score thresholds (0–100)
const SCORE = {
  CAUTION_MIN:    26,
  SUSPICIOUS_MIN: 51,
  HIGH_RISK_MIN:  71,
};

// Observation window: Senior Mode only (days)
const OBSERVATION_WINDOW_DAYS = 30;
const MAX_GUARDIAN_CONTACTS   = 3;
const MAX_HISTORY_ENTRIES     = 50;

// Live listening: how often to re-analyze the transcript while
// Start Listening is active (ms). Skipped if transcript is unchanged.
const LIVE_ANALYSIS_INTERVAL_MS = 5000;

const STORAGE = {
  PROTECTION:       "fga_v2_protection",
  TRUSTED_CONTACTS: "fga_v2_contacts",
  GUARDIAN_CONTACTS:"fga_v2_guardian",
  HISTORY:          "fga_v2_history",
  SETTINGS:         "fga_v2_settings",
  DEV_MODE:         "fga_v2_dev_mode",
  MIC_CONSENT:      "fga_v2_mic_consent",
};

// Active call state
let callState = {
  active:        false,
  matchedContact: null,
  answeredWith:  null,   // "normal" | "guardian"
  lastResult:    null,

  // Live listening: automatic periodic analysis while Start Listening is active
  liveAnalysisTimer:     null,  // setInterval handle, or null when not running
  lastAnalyzedText:      "",    // last transcript text passed to analyzeTranscript()
  liveHighRiskAlerted:   false, // one-shot guard: Stop Alert modal shown this call
  liveSuspiciousAlerted: false, // one-shot guard: Suspicious Warning modal shown this call
};

let speechRecognition = null;
let isListening       = false;
let editingContactId  = null;


// ============================================================================
// 02. i18n STRINGS
// ============================================================================

const I18N = {
  "en-US": {
    // Brand
    "brand.name": "Family Guardian AI",

    // Protection mode
    "mode.heading":           "Protection Mode",
    "mode.normal.title":      "Normal",
    "mode.normal.desc":       "Trusted contacts answered freely. Alerts on real danger only.",
    "mode.senior.title":      "Senior",
    "mode.senior.desc":       "New contacts monitored for 30 days. Family alerted on scams.",
    "mode.guardian.title":    "Guardian",
    "mode.guardian.desc":     "Maximum protection. New contacts approved by family only.",
    "mode.summary.normal":    "Normal Mode: Minimal friction. You will only be alerted if a serious threat is detected.",
    "mode.summary.senior":    "Senior Mode: New callers are monitored for 30 days. Your Guardian Contacts are alerted on HIGH RISK calls.",
    "mode.summary.guardian":  "Guardian Mode: Maximum protection. All contacts must be approved. No calls go unmonitored.",

    // Caller screening
    "screening.heading":           "Incoming Call",
    "screening.phone.label":       "Phone Number",
    "screening.phone.placeholder": "(555) 000-0000",
    "screening.phone.hint":        "Enter the caller's number to identify them.",
    "screening.name.label":        "Caller Name",
    "screening.name.placeholder":  "e.g. Dr. Smith's Office",
    "screening.screen.btn":        "Screen This Caller",
    "screening.hangup.btn":        "Hang Up",
    "field.optional":              "(optional)",

    // Answer
    "answer.normal":   "Answer Normally",
    "answer.guardian": "Answer with Family Guardian",

    // Consent
    "consent.intro": "Before continuing, the caller would hear:",

    // Live
    "live.hint":              "Speak or paste the caller's words below to analyze in real time.",
    "live.start":             "Start Listening",
    "live.stop":              "Stop Listening",
    "live.listening":         "Listening…",
    "live.disclosure":        "Microphone access is used only to transcribe this call for scam detection. No audio is stored. Analysis happens on your device.",
    "live.disclosure.accept": "OK, Start Listening",
    "live.emergency":         "SCAM DETECTED — Do not send money, codes, or personal information.",

    // Transcript
    "transcript.label":       "Call Transcript",
    "transcript.hint":        "Paste what the caller said, or use the microphone above to transcribe a live call.",
    "transcript.placeholder": "Type or paste the caller's words here…",
    "transcript.analyze":     "Analyze Call",
    "transcript.reset":       "Reset",

    // Results
    "results.heading":                   "Analysis Results",
    "results.explainable-badge":         "Explainable AI",
    "results.detail-title":              "Your Call Analysis",
    "results.detail-subtitle":           "Written in plain language so you understand exactly what was found.",
    "results.summary.title":             "Family Guardian AI Summary",
    "results.explanation.title":         "Detailed Risk Explanation",
    "results.explanation.what-this-means": "What this type of scam may mean",
    "results.relationship.title":        "Family & Relationship Language",
    "results.score.label":               "Risk Score",
    "results.score.outof":               "/ 100",
    "results.score.caption":             "Higher = greater danger",
    "results.confidence.label":          "Confidence",
    "results.level.label":               "Risk Level",
    "results.tactics.title":             "Manipulation Tactics Detected",
    "results.risk-factors.title":        "Risk Factors",
    "results.protective-factors.title":  "Protective Factors",
    "results.points-added.title":        "What Raised the Score",
    "results.points-removed.title":      "What Lowered the Score",
    "results.categories.title":          "Scam Categories Detected",
    "results.phrases.title":             "Phrases That Raised Concern",
    "results.actions.title":             "Recommended Actions",
    "results.highrisk.why-flagged":      "Why this was flagged",
    "results.highrisk.caller-intent":    "What the caller may be trying to do",
    "results.warning.heading":           "Important Warning",
    "results.warning.userid":            "This call asked for personal identification. Never share your Social Security number, date of birth, or account numbers with an unverified caller.",
    "results.view-report":               "Show Details",
    "results.action.label":              "What to do",
    "results.trusted-caller-alert.label":"Warning:",
    "results.trusted-action.label":      "Need help? Contact someone you trust.",
    "results.trusted-action.call":       "Call Trusted Contact",
    "results.trusted-action.send-warning":"Send Alert to Family",
    "results.guardian-report.btn":       "Share Alert Summary with Family",

    // History
    "history.heading": "Recent Calls",
    "history.clear":   "Clear",
    "history.empty":   "No recent calls yet. Analyze a call to see results here.",

    // Contacts
    "contacts.heading":                   "Trusted Contacts",
    "contacts.hint":                      "Add the people you trust most. If Family Guardian detects a suspicious call, you can reach them in one tap.",
    "contacts.form.name":                 "Name",
    "contacts.form.name.placeholder":     "e.g. Sarah Johnson",
    "contacts.form.phone":                "Phone",
    "contacts.form.phone.placeholder":    "(555) 000-0000",
    "contacts.form.relationship":         "Relationship",
    "contacts.form.relationship.placeholder": "e.g. Daughter, Doctor, Neighbor",
    "contacts.form.add":                  "Add Contact",
    "contacts.form.save":                 "Save Changes",
    "contacts.form.cancel":               "Cancel",

    // Guardian contacts
    "guardian-contacts.heading":                  "Guardian Contacts",
    "guardian-contacts.hint":                     "These people receive a discreet alert if a HIGH RISK scam is detected. No call content is shared.",
    "guardian-contacts.form.name":                "Name",
    "guardian-contacts.form.name.placeholder":    "e.g. Sarah",
    "guardian-contacts.form.phone":               "Phone",
    "guardian-contacts.form.phone.placeholder":   "(555) 000-0000",
    "guardian-contacts.form.add":                 "Add Guardian Contact",
    "guardian-contacts.log.heading":              "Recent Alerts Sent",

    // Settings
    "settings.heading":               "Settings",
    "settings.protected-name.label":  "Protected Person's Name",
    "settings.protected-name.hint":   "Used in the greeting the caller hears.",
    "settings.protected-name.placeholder": "e.g. Margaret",
    "settings.language.label":        "Language",
    "settings.language.hint":         "All text, alerts, and the caller greeting will use this language.",
    "settings.auto-unknown.label":    "Auto-protect unknown callers",
    "settings.auto-unknown.hint":     "Sets “Answer with Family Guardian” as the default for callers not on your contact list.",
    "settings.dev-mode.label":        "Show practice & testing tools",
    "settings.dev-mode.hint":         "For advanced users. Reveals score details, categories, and debug output.",

    // Dev tools
    "dev.heading":         "Practice & Testing Tools",
    "dev.hint":            "For QA, demos, and advanced use only.",
    "dev.banner":          "Developer Mode — internal panels and debug output are visible.",
    "dev.testlab.link":    "Open Fraud Test Lab →",
    "dev.engine-version":  "Detection Engine Version:",

    // Debug
    "debug.summary": "Debug — Raw Analysis Output",

    // Stop alert
    "stop-alert.title":       "This call shows signs of a scam",
    "stop-alert.subtitle":    "Don't share codes, passwords, or send money right now.",
    "stop-alert.hangup":      "Hang Up",
    "stop-alert.continue":    "Continue the Call",
    "stop-alert.continue-status": "Continuing the call — Family Guardian is still watching.",

    // Suspicious warning
    "suspicious-warning.title":    "Warning",
    "suspicious-warning.hangup":   "Hang Up",
    "suspicious-warning.continue": "I understand the risk",

    // Call ended
    "call-ended.title":         "Call Ended",
    "call-ended.view-details":  "View Details",
    "call-ended.contact-trusted":"Call a Trusted Person",
    "call-ended.continue":      "Continue With Your Day",

    // Alert report
    "alert-report.title": "Alert Report",
    "alert-report.share": "Share with Guardian Contact",

    // Modals
    "modal.close": "Close",
    "modal.ok":    "OK",

    // Consent messages by tier
    "consent.unknown":     "Hello. This call is being monitored by Family Guardian AI to protect against telephone fraud. Please state your name and the reason for your call.",
    "consent.observation": "Hello. This call is being monitored by Family Guardian AI. Please state your name and reason for calling. You are recorded as a new contact.",
    "consent.established": "Hello. This call is monitored by Family Guardian AI for safety. Thank you for calling.",

    // Protecting display
    "protecting.label": "Protecting",
  },

  "es-US": {
    "brand.name": "Family Guardian AI",
    "mode.heading":           "Modo de Protección",
    "mode.normal.title":      "Normal",
    "mode.normal.desc":       "Contactos de confianza atendidos libremente. Alertas solo ante peligro real.",
    "mode.senior.title":      "Senior",
    "mode.senior.desc":       "Nuevos contactos monitoreados 30 días. Familia alertada ante estafas.",
    "mode.guardian.title":    "Guardian",
    "mode.guardian.desc":     "Protección máxima. Nuevos contactos aprobados solo por familia.",
    "mode.summary.normal":    "Modo Normal: Mínima fricción. Solo recibirá alertas ante amenazas graves.",
    "mode.summary.senior":    "Modo Senior: Nuevas llamadas monitoreadas 30 días. Sus Contactos Guardian son alertados en llamadas de ALTO RIESGO.",
    "mode.summary.guardian":  "Modo Guardian: Protección máxima. Todos los contactos deben ser aprobados.",
    "screening.heading":           "Llamada Entrante",
    "screening.phone.label":       "Número de Teléfono",
    "screening.phone.placeholder": "(555) 000-0000",
    "screening.phone.hint":        "Ingrese el número del llamante para identificarlo.",
    "screening.name.label":        "Nombre del Llamante",
    "screening.name.placeholder":  "p.ej. Oficina del Dr. Smith",
    "screening.screen.btn":        "Examinar Llamante",
    "screening.hangup.btn":        "Colgar",
    "field.optional":              "(opcional)",
    "answer.normal":               "Contestar Normalmente",
    "answer.guardian":             "Contestar con Family Guardian",
    "consent.intro":               "Antes de continuar, el llamante escucharía:",
    "live.hint":                   "Hable o pegue las palabras del llamante para analizar en tiempo real.",
    "live.start":                  "Iniciar Escucha",
    "live.stop":                   "Detener Escucha",
    "live.listening":              "Escuchando…",
    "live.disclosure":             "El acceso al micrófono se usa solo para transcribir esta llamada. No se guarda audio. El análisis ocurre en su dispositivo.",
    "live.disclosure.accept":      "OK, Iniciar Escucha",
    "live.emergency":              "ESTAFA DETECTADA — No envíe dinero, códigos ni información personal.",
    "transcript.label":            "Transcripción de Llamada",
    "transcript.hint":             "Pegue lo que dijo el llamante, o use el micrófono arriba.",
    "transcript.placeholder":      "Escriba o pegue las palabras del llamante aquí…",
    "transcript.analyze":          "Analizar Llamada",
    "transcript.reset":            "Reiniciar",
    "results.heading":             "Resultados del Análisis",
    "results.view-report":         "Ver Detalles",
    "results.action.label":        "Qué hacer",
    "results.trusted-caller-alert.label": "Advertencia:",
    "results.trusted-action.label":       "¿Necesita ayuda? Contacte a alguien de confianza.",
    "results.trusted-action.call":        "Llamar Contacto de Confianza",
    "results.trusted-action.send-warning":"Enviar Alerta a Familia",
    "results.guardian-report.btn":        "Compartir Resumen de Alerta con Familia",
    "history.heading":  "Llamadas Recientes",
    "history.clear":    "Borrar",
    "history.empty":    "Aún no hay llamadas recientes.",
    "contacts.heading": "Contactos de Confianza",
    "contacts.hint":    "Agregue las personas en las que más confía. Si Family Guardian detecta una llamada sospechosa, puede llamarlas con un toque.",
    "contacts.form.name":                "Nombre",
    "contacts.form.name.placeholder":    "p.ej. Sara Johnson",
    "contacts.form.phone":               "Teléfono",
    "contacts.form.phone.placeholder":   "(555) 000-0000",
    "contacts.form.relationship":        "Relación",
    "contacts.form.relationship.placeholder": "p.ej. Hija, Doctor, Vecino",
    "contacts.form.add":                 "Agregar Contacto",
    "contacts.form.save":                "Guardar Cambios",
    "contacts.form.cancel":              "Cancelar",
    "guardian-contacts.heading":         "Contactos Guardian",
    "guardian-contacts.hint":            "Estas personas reciben una alerta discreta si se detecta una estafa de ALTO RIESGO.",
    "guardian-contacts.form.name":       "Nombre",
    "guardian-contacts.form.name.placeholder": "p.ej. Sara",
    "guardian-contacts.form.phone":      "Teléfono",
    "guardian-contacts.form.phone.placeholder": "(555) 000-0000",
    "guardian-contacts.form.add":        "Agregar Contacto Guardian",
    "guardian-contacts.log.heading":     "Alertas Recientes Enviadas",
    "settings.heading":                  "Configuración",
    "settings.protected-name.label":     "Nombre de la Persona Protegida",
    "settings.protected-name.hint":      "Usado en el saludo que escucha el llamante.",
    "settings.protected-name.placeholder": "p.ej. Margarita",
    "settings.language.label":           "Idioma",
    "settings.language.hint":            "Todo el texto y alertas usarán este idioma.",
    "settings.auto-unknown.label":       "Auto-proteger llamantes desconocidos",
    "settings.auto-unknown.hint":        "Establece 'Contestar con Family Guardian' como predeterminado.",
    "settings.dev-mode.label":           "Mostrar herramientas de práctica y prueba",
    "settings.dev-mode.hint":            "Para usuarios avanzados.",
    "dev.heading":        "Herramientas de Práctica",
    "dev.hint":           "Solo para control de calidad y uso avanzado.",
    "dev.banner":         "Modo Desarrollador activo.",
    "dev.testlab.link":   "Abrir Laboratorio de Pruebas →",
    "dev.engine-version": "Versión del Motor de Detección:",
    "debug.summary":      "Debug — Salida del Análisis",
    "stop-alert.title":        "Esta llamada muestra señales de fraude",
    "stop-alert.subtitle":     "No comparta códigos, contraseñas ni envíe dinero ahora.",
    "stop-alert.hangup":       "Colgar",
    "stop-alert.continue":     "Continuar la Llamada",
    "stop-alert.continue-status": "Continuando la llamada — Family Guardian sigue vigilando.",
    "suspicious-warning.title":    "Advertencia",
    "suspicious-warning.hangup":   "Colgar",
    "suspicious-warning.continue": "Entiendo el riesgo",
    "call-ended.title":            "Llamada Terminada",
    "call-ended.view-details":     "Ver Detalles",
    "call-ended.contact-trusted":  "Llamar a una Persona de Confianza",
    "call-ended.continue":         "Continuar con su Día",
    "alert-report.title":   "Informe de Alerta",
    "alert-report.share":   "Compartir con Contacto Guardian",
    "modal.close":          "Cerrar",
    "modal.ok":             "Aceptar",
    "consent.unknown":      "Hola. Esta llamada es monitoreada por Family Guardian AI para proteger contra fraudes telefónicos. Por favor diga su nombre y el motivo de su llamada.",
    "consent.observation":  "Hola. Esta llamada es monitoreada por Family Guardian AI. Por favor diga su nombre y motivo de llamada.",
    "consent.established":  "Hola. Esta llamada es monitoreada por Family Guardian AI para su seguridad. Gracias por llamar.",
    "protecting.label":     "Protegiendo a",
  },
};

// Alias
I18N["es-ES"] = I18N["es-US"];

// Active language — set on init
let activeLanguage = "en-US";

function t(key) {
  const map = I18N[activeLanguage] || I18N["en-US"];
  return map[key] || I18N["en-US"][key] || key;
}

function applyI18n() {
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    el.textContent = t(key);
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    el.placeholder = t(el.getAttribute("data-i18n-placeholder"));
  });
  document.querySelectorAll("[data-i18n-aria-label]").forEach((el) => {
    el.setAttribute("aria-label", t(el.getAttribute("data-i18n-aria-label")));
  });
}


// ============================================================================
// 03. SCAM DETECTION DATABASE — 27 categories
//
// Each category:
//   id          — unique string key
//   label       — human-readable name
//   group       — one of: Financial, Impersonation, Credential, Manipulation
//   phrases     — array of lowercase strings to match in transcript
//   points      — base score contribution for a match in this category
//   isHighRisk  — if true AND matched → force HIGH RISK regardless of total score
//   isEducational — if true → may classify as EDUCATIONAL if no high-risk matches
//   tactic      — manipulation tactic label (optional)
// ============================================================================

const SCAM_DB = [

  // ── FINANCIAL FRAUD ────────────────────────────────────────────────────────

  {
    id: "GIFT_CARDS",
    label: "Gift Card Payment",
    group: "Financial",
    points: 40,
    isHighRisk: true,
    phrases: [
      "pay with gift cards", "pay in gift cards", "purchase gift cards",
      "buy gift cards", "send gift card", "gift card payment",
      "accept gift cards as payment", "accept gift cards as well",
      "itunes card", "google play card", "amazon gift card",
      "steam card", "target gift card", "walmart gift card", "ebay card",
      "scratch the back", "read me the numbers on the card",
      "gift card numbers", "gift card code",
      "google play gift card", "reloadable prepaid card", "reloadable prepaid cards",
      "green dot card", "vanilla visa", "vanilla visa card",
    ],
  },

  {
    id: "WIRE_TRANSFER",
    label: "Wire Transfer / Non-Reversible Payment",
    group: "Financial",
    points: 40,
    phrases: [
      "wire transfer", "wire the money", "send a wire", "bank wire",
      "international wire", "western union", "moneygram", "money gram",
      "transfer funds", "wire funds", "wire payment",
      "wire me the money", "wire me the funds", "cashier's check", "money order",
    ],
  },

  {
    id: "ZELLE_P2P",
    label: "Peer-to-Peer Payment",
    group: "Financial",
    points: 35,
    isHighRisk: true,
    phrases: [
      "send money through zelle", "send money by zelle", "pay via zelle",
      "venmo payment", "cash app", "pay with cashapp", "send through venmo",
      "digital wallet payment", "pay with zelle", "pay by zelle",
      "zelle me the money", "zelle me the funds", "zelle the funds", "zelle them the money",
    ],
  },

  {
    id: "CRYPTO",
    label: "Cryptocurrency / Investment Fraud",
    group: "Financial",
    points: 38,
    isHighRisk: true,
    phrases: [
      "bitcoin", "cryptocurrency", "bitcoin atm", "crypto wallet",
      "send bitcoin", "invest in crypto", "guaranteed returns",
      "double your money", "ethereum payment", "crypto investment",
      "digital currency", "coinbase", "binance transfer",
    ],
  },

  {
    id: "LOTTERY_PRIZE",
    label: "Lottery / Prize Scam",
    group: "Financial",
    points: 35,
    isHighRisk: false,
    phrases: [
      "you have won", "you've won", "you are a winner", "lucky winner",
      "lottery winner", "sweepstakes", "claim your prize", "jackpot",
      "you've been selected", "congratulations you won", "collect your winnings",
      "processing fee to release", "release your prize", "prize claim",
      "you won a prize",
    ],
  },

  {
    id: "OVERPAYMENT",
    label: "Overpayment / Refund Scam",
    group: "Financial",
    points: 28,
    isHighRisk: false,
    phrases: [
      "we overpaid you", "accidental transfer", "send back the difference",
      "refund the excess", "we sent too much", "return the extra",
      "we accidentally deposited", "send the overpayment back",
    ],
  },

  {
    id: "UTILITY_THREAT",
    label: "Utility / Service Shutoff Threat",
    group: "Financial",
    points: 25,
    isHighRisk: false,
    phrases: [
      "disconnect your service", "shut off your utilities", "cut off your power",
      "final notice before disconnection", "immediate payment to avoid shutoff",
      "your electricity will be cut", "your gas will be disconnected",
      "service suspension", "avoid disconnection",
    ],
  },

  // ── IMPERSONATION ──────────────────────────────────────────────────────────

  {
    id: "IRS_GOV",
    label: "IRS / Government Impersonation",
    group: "Impersonation",
    points: 35,
    isHighRisk: false,
    phrases: [
      "internal revenue service", "irs agent", "irs calling",
      "owe back taxes", "tax debt", "tax liability", "federal agent",
      "department of treasury", "treasury department", "government agency calling",
      "federal investigation", "tax warrant", "irs warrant",
      "this is the irs",
    ],
  },

  {
    id: "SSA_IMPERSONATION",
    label: "Social Security Administration Impersonation",
    group: "Impersonation",
    points: 35,
    isHighRisk: false,
    phrases: [
      "social security administration", "ssa calling", "your social security",
      "social security has been suspended", "social security number has been",
      "social security fraud", "your benefits will be suspended",
      "social security office", "your social security is compromised",
    ],
  },

  {
    id: "MEDICARE_IMPERSONATION",
    label: "Medicare / Insurance Impersonation",
    group: "Impersonation",
    points: 28,
    isHighRisk: false,
    phrases: [
      "medicare calling", "medicaid representative", "insurance company calling",
      "free medical equipment", "free back brace", "free knee brace",
      "update your medicare", "verify your medicare", "medicare card",
      "your insurance benefits", "new medicare card",
    ],
  },

  {
    id: "TECH_SUPPORT",
    label: "Tech Support Scam",
    group: "Impersonation",
    points: 32,
    isHighRisk: false,
    phrases: [
      "microsoft support", "windows support", "apple support",
      "your computer has a virus", "your device is compromised",
      "we detected an error on your computer", "technical support department",
      "your computer is infected", "computer support team",
      "microsoft technician", "apple technician", "error on your device",
      "your computer is sending error messages",
    ],
  },

  {
    id: "BANK_IMPERSONATION",
    label: "Bank / Financial Institution Impersonation",
    group: "Impersonation",
    points: 35,
    isHighRisk: false,
    isEducational: true,   // Legitimate banks also call about fraud
    phrases: [
      "fraud department", "fraud department calling", "fraud department from your bank",
      "department of fraud",
      "bank security department",
      "suspicious activity", "suspicious activity on your account",
      "detected suspicious activity",
      "your account may be compromised", "unauthorized transaction",
      "suspicious transaction detected", "we need to verify your identity",
      "bank fraud team", "bank verification", "your debit card has been used",
      "unauthorized charge",
    ],
  },

  {
    id: "LAW_ENFORCEMENT",
    label: "Law Enforcement Impersonation",
    group: "Impersonation",
    points: 38,
    isHighRisk: false,
    phrases: [
      "sheriff department calling", "police department calling",
      "detective calling", "law enforcement calling",
      "you have a warrant", "arrest warrant issued",
      "failure to appear", "bench warrant",
      "marshal service", "federal marshal",
      "you will be arrested", "avoid arrest",
    ],
  },

  {
    id: "GRANDPARENT_SCAM",
    label: "Grandparent / Family Emergency Scam",
    group: "Impersonation",
    points: 35,
    isHighRisk: false,
    phrases: [
      "grandma it's me", "grandpa it's me", "it's your grandchild",
      "i'm in trouble grandma", "i've been in an accident",
      "i'm in jail", "i need bail money", "don't tell mom",
      "don't tell dad", "don't tell anyone i called",
      "send money right away", "it's your grandson",
      "it's your granddaughter",
    ],
  },

  // ── CREDENTIAL & IDENTITY ──────────────────────────────────────────────────

  {
    id: "OTP_REQUEST",
    label: "Verification Code / OTP Request",
    group: "Credential",
    points: 55,
    isHighRisk: true,      // Decision 5B: always HIGH RISK, no exceptions
    phrases: [
      "verification code", "verify the code", "one-time code", "one time password",
      "one-time password", "read me the code", "tell me the code", "what is the code",
      "code we sent", "code we sent you", "code we just sent", "code that was texted to you",
      "code we sent to your phone", "sent to your phone",
      "six digit code", "6-digit code", "6 digit code", "four digit code",
      "verify the six digit code", "six digit code we just sent",
      "authentication code", "security code", "security code we sent",
      "confirm the code", "enter the code for me", "otp", "one time pin",
    ],
  },

  {
    id: "SSN_REQUEST",
    label: "Social Security Number Request",
    group: "Credential",
    points: 42,
    isHighRisk: true,
    phrases: [
      "social security number", "give me your ssn", "your social security number",
      "last four of your social", "full social security", "confirm your social",
      "social security digits", "read me your social",
    ],
  },

  {
    id: "REMOTE_ACCESS",
    label: "Remote Computer Access",
    group: "Credential",
    points: 45,
    isHighRisk: true,
    phrases: [
      "remote access", "download this software", "install teamviewer",
      "install anydesk", "install logmein", "give us access to your computer",
      "share your screen", "take control of your computer",
      "install this program", "download and install",
      "allow us to connect", "remote desktop", "screen sharing software",
      "we need to connect to your computer", "ultraviewer",
    ],
  },

  {
    id: "ACCOUNT_CREDENTIALS",
    label: "Account Login / Password Request",
    group: "Credential",
    points: 40,
    isHighRisk: true,
    phrases: [
      "tell me your pin", "tell me your password",
      "your online banking password", "your login credentials",
      "username and password", "username and your password", "account pin number",
      "what is your pin", "what is your password",
      "give me your account credentials", "provide your login",
    ],
  },

  {
    id: "PERSONAL_INFO_HARVEST",
    label: "Personal Information Harvest",
    group: "Credential",
    points: 32,
    isHighRisk: false,
    phrases: [
      "date of birth", "mother's maiden name", "confirm your address",
      "full name and date of birth", "place of birth",
      "account number", "your account number", "confirm your account",
      "routing number", "credit card number", "card number",
      "expiration date on your card", "cvv",
    ],
  },

  // ── MANIPULATION TACTICS ───────────────────────────────────────────────────

  {
    id: "URGENCY",
    label: "Urgency / Time Pressure",
    group: "Manipulation",
    tactic: "Urgency",
    points: 18,
    isHighRisk: false,
    phrases: [
      "right now", "immediately", "today only", "expires today",
      "act now", "don't delay", "urgent matter",
      "time sensitive", "within the hour", "before it's too late",
      "last chance", "final opportunity", "must act today",
      "within 24 hours", "no time to waste",
    ],
  },

  {
    id: "FEAR_THREAT",
    label: "Fear / Threat",
    group: "Manipulation",
    tactic: "Fear",
    points: 25,
    isHighRisk: false,
    phrases: [
      "you will be arrested", "criminal charges", "legal consequences",
      "your account will be frozen", "you will face charges",
      "under investigation", "failure to comply",
      "warrant will be issued", "officers will be dispatched",
      "you are being sued", "legal action will be taken",
      "your assets will be seized",
    ],
  },

  {
    id: "SECRECY",
    label: "Secrecy / Isolation",
    group: "Manipulation",
    tactic: "Isolation",
    points: 22,
    isHighRisk: false,
    phrases: [
      "don't tell anyone", "keep this confidential", "this is between us",
      "don't tell your family", "don't talk to anyone about this",
      "this is a private matter", "do not discuss this",
      "don't mention this to your bank", "keep this secret",
      "do not tell your children",
    ],
  },

  {
    id: "AUTHORITY_CLAIM",
    label: "Authority Impersonation",
    group: "Manipulation",
    tactic: "Authority",
    points: 20,
    isHighRisk: false,
    phrases: [
      "i am a federal agent", "i am a government official",
      "this is official business", "i have a badge number",
      "badge number", "case number", "official investigation",
      "government mandated", "by order of",
    ],
  },

  {
    id: "ROMANCE_EXPLOITATION",
    label: "Romance / Friendship Exploitation",
    group: "Manipulation",
    tactic: "Emotional",
    points: 22,
    isHighRisk: false,
    phrases: [
      "i have feelings for you", "we have a special connection",
      "i want to meet you in person",
      "send me money and i'll visit", "i'm stranded and need help",
      "i need money to come see you",
    ],
  },

  {
    id: "CONFUSION_OVERWHELM",
    label: "Confusion / Overwhelming Language",
    group: "Manipulation",
    tactic: "Confusion",
    points: 15,
    isHighRisk: false,
    phrases: [
      "case number alpha", "reference code", "department of financial crimes",
      "federal task force", "multi-agency investigation",
      "inter-agency protocol", "compliance clearance",
      "legal jurisdiction transfer",
    ],
  },

  // ── PACKAGE DELIVERY ───────────────────────────────────────────────────────

  {
    id: "PACKAGE_DELIVERY",
    label: "Package Delivery Scam",
    group: "Impersonation",
    points: 28,
    isHighRisk: false,
    phrases: [
      "your package has been held", "package delivery fee", "customs fee for your package",
      "release your package", "package cannot be delivered without payment",
      "redelivery fee", "package stuck in customs", "pay to release your shipment",
      "usps is holding your package", "fedex requires a fee", "ups package on hold",
      "small fee to release your delivery", "delivery attempt failed pay now",
      "your parcel requires a fee",
    ],
  },

  // ── CHARITY SCAM ───────────────────────────────────────────────────────────

  {
    id: "CHARITY_SCAM",
    label: "Charity / Disaster Relief Scam",
    group: "Impersonation",
    points: 22,
    isHighRisk: false,
    phrases: [
      "veterans charity", "police charity", "firefighter fund",
      "children in need donation", "disaster relief fund",
      "we are collecting donations for", "charitable foundation calling",
      "donate now to help the victims", "cancer charity calling",
      "relief organization", "humanitarian fund",
      "your donation will go directly to", "we are a registered charity",
    ],
  },

  // ── EMPLOYMENT SCAM ────────────────────────────────────────────────────────

  {
    id: "EMPLOYMENT_SCAM",
    label: "Employment / Job Offer Scam",
    group: "Financial",
    points: 30,
    isHighRisk: false,
    phrases: [
      "work from home opportunity", "we saw your resume online",
      "you have been selected for a position", "immediate hiring no experience",
      "deposit this check and send back", "processing fee for the job",
      "background check fee required", "training materials fee",
      "mystery shopper position", "package reshipping job",
      "earn money from home", "start working immediately",
      "we will send you a check", "keep a portion and forward the rest",
    ],
  },

  // ── INVESTMENT SCAM ────────────────────────────────────────────────────────

  {
    id: "INVESTMENT_SCAM",
    label: "Investment Fraud",
    group: "Financial",
    points: 35,
    isHighRisk: false,
    phrases: [
      "guaranteed returns", "guaranteed profit", "risk-free investment",
      "exclusive investment opportunity", "high yield investment",
      "offshore investment account", "not available to the general public",
      "double your investment", "insider trading tip",
      "private placement fund", "returns of twenty percent",
      "returns of thirty percent", "once in a lifetime opportunity",
      "get in before the window closes", "our clients average thirty percent",
      "your portfolio will grow guaranteed",
    ],
  },

  // ── PREVENTING VERIFICATION ────────────────────────────────────────────────

  {
    id: "PREVENTING_VERIFICATION",
    label: "Preventing Caller Verification",
    group: "Manipulation",
    tactic: "Isolation",
    points: 30,
    isHighRisk: false,
    phrases: [
      "do not call your bank", "don't call the number on your card",
      "don't hang up and call back", "this line is secure do not transfer",
      "do not contact the police", "do not verify with anyone else",
      "hanging up will compromise the case", "do not call anyone about this",
      "this is the only number for this case",
      "do not call us back at any other number",
      "do not discuss this with your bank",
      "calling anyone else will void your case",
      "you cannot reach us at another number",
    ],
  },

  // ── EDUCATIONAL CONTENT (anti-false-positive) ──────────────────────────────

  {
    id: "FRAUD_ADVISORY",
    label: "Fraud Advisory / Educational Warning",
    group: "Educational",
    points: 5,
    isHighRisk: false,
    isEducational: true,
    phrases: [
      "we are warning you about scams", "never give your information to unknown callers",
      "this is a fraud warning", "protect yourself from scams",
      "we will never ask for your password", "we never ask for gift cards",
      "do not share codes with anyone", "we are not asking for payment",
      "be aware of fraudulent callers", "scam alert",
      "fraud prevention notice", "we will never call and ask you to",
    ],
  },

  // ── PHASE 1 ADDITIONS (vocabulary/category coverage gaps) ──────────────────

  {
    id: "ADVANCE_FEE_FRAUD",
    label: "Advance Fee / Inheritance Fraud",
    group: "Financial",
    points: 30,
    isHighRisk: false,
    phrases: [
      "the estate of the late", "died intestate", "foreign executor",
      "next of kin", "unclaimed inheritance", "trusted partner abroad",
      "foreign partner", "facilitation fee", "advance fee",
      "million dollar estate", "banking information to facilitate the transfer",
    ],
  },

  {
    id: "GOVERNMENT_GRANT_SCAM",
    label: "Government Grant Scam",
    group: "Financial",
    points: 28,
    isHighRisk: false,
    phrases: [
      "government grant", "federal grant", "grants administration",
      "free money from the government", "never needs to be repaid",
      "processing fee to release the funds", "government benefit you've earned",
      "grant processing",
    ],
  },

  {
    id: "JURY_DUTY_SCAM",
    label: "Jury Duty Scam",
    group: "Impersonation",
    points: 30,
    isHighRisk: false,
    phrases: [
      "jury summons", "failed to report for jury duty", "missed jury duty",
      "held in contempt", "failure to report for jury duty",
      "warrant for missing jury duty",
    ],
  },

  {
    id: "STUDENT_LOAN_FORGIVENESS_SCAM",
    label: "Student Loan Forgiveness Scam",
    group: "Financial",
    points: 28,
    isHighRisk: false,
    phrases: [
      "student loan forgiveness", "student debt relief", "student loan debt relief",
      "complete forgiveness of your", "your forgiveness application",
      "loan forgiveness program", "forgive your student loans",
    ],
  },

  {
    id: "RENTAL_SCAM",
    label: "Rental / Property Deposit Scam",
    group: "Financial",
    points: 28,
    isHighRisk: false,
    phrases: [
      "wired to us before you can view", "can't show it in person",
      "i'll mail you the keys", "wire the deposit before",
      "deposit to hold the apartment", "we need a security deposit wired",
    ],
  },

  {
    id: "IMMIGRATION_SCAM",
    label: "Immigration Services Scam",
    group: "Impersonation",
    points: 30,
    isHighRisk: false,
    phrases: [
      "immigration services", "risk of deportation", "immigration documentation",
      "documentation fee", "immigration status", "problem with your immigration",
      "resolved immediately to avoid deportation", "immigration enforcement",
    ],
  },

];

// High-risk signal IDs — any match forces HIGH RISK (Decision 5B included)
const HIGH_RISK_IDS = new Set(
  SCAM_DB.filter((c) => c.isHighRisk).map((c) => c.id)
);

// Context-Aware Suppression IDs (Phase 2) — categories whose phrase hits are
// checked against the negation/narrative-framing gate (see isNegatedMatch /
// isNarrativeFramed below). Generalizes Phase 1's negation gate, which was
// limited to HIGH_RISK_IDS, to the rest of the Financial, Impersonation, and
// Credential categories -- so a transcript that only WARNS about a wire-fraud
// or government-impersonation tactic ("scammers may claim to be from the
// Social Security Administration and ask for your Social Security number")
// is not scored as if that tactic were being used on the listener.
//
// = HIGH_RISK_IDS (unchanged behavior for these 7) plus every other Financial /
// Impersonation / Credential category, MINUS the following deliberate
// exclusions:
//  - Manipulation-group categories (URGENCY, FEAR_THREAT, SECRECY,
//    AUTHORITY_CLAIM, ROMANCE_EXPLOITATION, CONFUSION_OVERWHELM,
//    PREVENTING_VERIFICATION): their short, generic phrases ("right now",
//    "criminal charges") routinely sit inside threat-conditional grammar
//    ("avoid arrest right now", "don't delay or criminal charges will be
//    filed"). isNegatedAt's "<phrase> preceded by 'or', with a negation
//    marker earlier in the same sentence" rule -- written for disclaimers
//    like "never ask for a password or remote access" -- would misread
//    those threats as negated mentions and silently de-escalate real
//    coercion.
//  - Educational group (FRAUD_ADVISORY): already minimal weight (5 pts);
//    nothing to gain by suppressing it further.
//  - GRANDPARENT_SCAM (Impersonation): its phrases are written to be
//    *relayed* by an impersonator ("he said 'it's your grandchild'", "he
//    asked me to pass along that 'send money right away'") -- exactly the
//    reported-speech grammar ("he said", "he asked") that NARRATIVE_MARKERS
//    treats as third-person description. This category already has
//    special-cased live-demand handling (see LIVE_DEMAND_CATEGORY_IDS below)
//    for the same reason.
const CONTEXT_AWARE_IDS = new Set([
  "GIFT_CARDS", "WIRE_TRANSFER", "ZELLE_P2P", "CRYPTO", "LOTTERY_PRIZE",
  "OVERPAYMENT", "UTILITY_THREAT", "EMPLOYMENT_SCAM", "INVESTMENT_SCAM",
  "ADVANCE_FEE_FRAUD", "GOVERNMENT_GRANT_SCAM", "STUDENT_LOAN_FORGIVENESS_SCAM",
  "RENTAL_SCAM",
  "IRS_GOV", "SSA_IMPERSONATION", "MEDICARE_IMPERSONATION", "TECH_SUPPORT",
  "BANK_IMPERSONATION", "LAW_ENFORCEMENT", "PACKAGE_DELIVERY", "CHARITY_SCAM",
  "JURY_DUTY_SCAM", "IMMIGRATION_SCAM",
  "OTP_REQUEST", "SSN_REQUEST", "REMOTE_ACCESS", "ACCOUNT_CREDENTIALS",
  "PERSONAL_INFO_HARVEST",
]);

// Manipulation category IDs — 2+ firing together triggers the combo multiplier
const MANIPULATION_IDS = new Set([
  "URGENCY", "FEAR_THREAT", "SECRECY", "AUTHORITY_CLAIM",
  "ROMANCE_EXPLOITATION", "CONFUSION_OVERWHELM", "PREVENTING_VERIFICATION",
]);

// Conversation-level risk combos — cross-category pairings that, together,
// indicate a scam shape no single category captures on its own (Phase 1d).
// Each side lists category `ids` and/or `groups` that satisfy that side; a
// combo fires once per transcript when at least one ARMED match (Phase 1's
// negation gate) exists on each side.
const RISK_COMBOS = [
  {
    id:    "URGENCY_MONEY",
    label: "Urgency combined with a money request",
    sideA: { ids: ["URGENCY"] },
    sideB: { groups: ["Financial"] },
  },
  {
    id:    "SECRECY_OTP",
    label: "Secrecy combined with a verification-code request",
    sideA: { ids: ["SECRECY"] },
    sideB: { ids: ["OTP_REQUEST"] },
  },
  {
    id:    "AUTHORITY_CREDENTIALS",
    label: "Authority impersonation combined with a credential request",
    sideA: { ids: ["AUTHORITY_CLAIM"], groups: ["Impersonation"] },
    sideB: { groups: ["Credential"] },
  },
  {
    id:    "REMOTE_ACCESS_PAYMENT",
    label: "Remote access combined with a banking, crypto, or payment request",
    sideA: { ids: ["REMOTE_ACCESS"] },
    sideB: { ids: ["BANK_IMPERSONATION"], groups: ["Financial"] },
  },
  {
    id:    "PREVENTING_VERIFICATION_RISK",
    label: "Discouraging independent verification combined with another risk signal",
    sideA: { ids: ["PREVENTING_VERIFICATION"] },
    sideB: { groups: ["Financial", "Credential", "Impersonation"] },
  },
];
// Bonus = 30% of the two strongest contributing categories' combined points.
const COMBO_BONUS_RATE = 0.3;
const inRiskComboSide = (category, side) =>
  (side.ids && side.ids.includes(category.id)) ||
  (side.groups && side.groups.includes(category.group));

// Protective phrases — lower the score
const PROTECTIVE_PHRASES = [
  { phrase: "take your time",                         points: -12, label: "Caller encouraged patience" },
  { phrase: "you can call us back",                   points: -12, label: "Offered callback verification" },
  { phrase: "call us back at the number",             points: -12, label: "Offered callback verification" },
  { phrase: "call the number on the back of your card", points: -15, label: "Directed to verify via card" },
  { phrase: "number on the back of your card",        points: -15, label: "Directed to verify via card" },
  { phrase: "verify by calling your bank",            points: -15, label: "Directed to verify with bank" },
  { phrase: "we do not ask for payment",              points: -20, label: "Disclaimed payment requests" },
  { phrase: "we will never ask for gift cards",       points: -20, label: "Disclaimed gift cards" },
  { phrase: "we never ask for gift cards",            points: -20, label: "Disclaimed gift cards" },
  { phrase: "we will never ask for your password",    points: -20, label: "Disclaimed password requests" },
  { phrase: "we will never ask for your pin",         points: -20, label: "Disclaimed pin requests" },
  { phrase: "never ask for your password",            points: -15, label: "Disclaimed password requests" },
  { phrase: "never ask for your pin",                 points: -15, label: "Disclaimed pin requests" },
  { phrase: "look for the letter in the mail",        points: -20, label: "Directed to mail — legitimate gov style" },
  { phrase: "look for a letter",                      points: -15, label: "Directed to mail" },
  { phrase: "we have sent you a letter",              points: -15, label: "Directed to mail" },
  { phrase: "sent you a letter",                      points: -15, label: "Directed to mail" },
  { phrase: "you do not need to call us back",        points: -15, label: "No callback required — non-pressure" },
  { phrase: "no obligation",                          points: -10, label: "No pressure language" },
  { phrase: "we are not asking you to do anything",   points: -20, label: "Non-demand language" },
  { phrase: "not asking for any personal information",points: -20, label: "Non-demand language" },
  { phrase: "this is a recorded line",                points:  -5, label: "Disclosed call recording" },
  { phrase: "do not wire",                           points: -20, label: "Warned against wiring funds" },
  { phrase: "never wire money",                      points: -20, label: "Warned against wiring money" },
];

// Relationship language — flags emotional manipulation context
const RELATIONSHIP_PHRASES = [
  "grandma", "grandpa", "grandmother", "grandfather",
  "your grandson", "your granddaughter", "your grandchild",
  "your son", "your daughter", "your child",
  "your loved one", "family member in trouble",
];


// ============================================================================
// 04. ANALYSIS ENGINE
// ============================================================================

function normalizeText(text) {
  return text
    .toLowerCase()
    .replace(/['']/g, "'")
    .replace(/[""]/g, '"')
    // Normalize digit-word number patterns so "6-digit" matches "six digit" phrases
    .replace(/\b6[\s-]?digit/g, "six digit")
    .replace(/\b4[\s-]?digit/g, "four digit");
}

/**
 * analyzeTranscript — the core detection function.
 * Pure function: takes transcript text, returns a result object.
 * Does NOT touch the DOM or any global state.
 *
 * ROADMAP — Victim State Detection (v2, not yet implemented)
 * ----------------------------------------------------------
 * This function currently analyzes only the caller's side of the conversation.
 * A future "Victim State Detection" pass would scan what the *protected user*
 * says for compliance phrases that indicate active manipulation in progress:
 *   "I'm going to the bank now" / "I'm at the ATM" / "I'm buying gift cards"
 *   "I won't tell anyone" / "I'm reading you the code" / "I already sent it"
 *
 * Implementation sketch: add a VICTIM_STATE_DB array (parallel to SCAM_DB),
 * accept an optional `victimText` second argument, run a second detection pass,
 * return a `victimState` field in the result object, and use it in
 * renderResults() to escalate the Safety Pause message when both signals fire.
 *
 * DO NOT implement before v1 real-user testing.
 * Full notes and risk analysis: ROADMAP.md
 */
function analyzeTranscript(rawText) {
  if (!rawText || !rawText.trim()) {
    return buildSafeResult("No transcript provided.");
  }

  const text = normalizeText(rawText);
  const words = text.split(/\s+/);

  // ── Phase 1: Category matching ────────────────────────────────────────────
  const matchedCategories   = [];   // { category, matchedPhrases, pointsAdded }
  let pointsAdded           = [];   // { phrase, category, points }
  let totalScore            = 0;
  let hasHighRiskSignal     = false;
  let hasEducationalOnly    = true; // will be flipped if any non-educational match
  let highRiskOverrideReason = null;

  // Negation/prohibition gate (HIGH_RISK_IDS only): a matched phrase
  // immediately preceded by a negation marker ("never share...", "don't
  // install...") is a warning against the behavior, not elicitation.
  // It counts at ~20% value and does not arm the isHighRisk override on
  // its own. A non-negated hit in the same category still arms it at
  // full value.
  const NEGATION_MARKERS = [
    "never", "don't", "do not", "won't", "will not",
    "shouldn't", "should not", "refuse to", "avoid",
  ];
  // Word-boundary test for NEGATION_MARKERS so e.g. "never" does not match
  // inside "whenever" and "avoid" does not match inside "avoidable" /
  // "unavoidable" / "avoidance" / "avoiding" (substring false positives that
  // would otherwise mark a real demand as negated/safe).
  const escapeForRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const hasNegationMarker = (s) =>
    NEGATION_MARKERS.some((m) => new RegExp(`\\b${escapeForRegExp(m)}\\b`).test(s));
  const NEGATION_WINDOW = 24; // ~3-4 words immediately before the matched phrase
  // Start of the sentence containing position `pos` (the char right after
  // the nearest ./!/? before it, or 0 if this is the first sentence).
  const sentenceStartBefore = (pos) => {
    for (let i = pos - 1; i >= 0; i--) {
      if (text[i] === "." || text[i] === "!" || text[i] === "?") return i + 1;
    }
    return 0;
  };
  // Negation marker must be in the SAME sentence as <phrase> -- clamp the
  // 24-char lookbehind so it never crosses into a PREVIOUS sentence (fixes
  // cross-sentence bleed-through, e.g. "Don't worry. Read me the code.").
  const hasNegationBefore = (pos) => {
    const windowStart = Math.max(0, pos - NEGATION_WINDOW, sentenceStartBefore(pos));
    const preceding = text.slice(windowStart, pos);
    return hasNegationMarker(preceding);
  };
  const isNegatedAt = (idx) => {
    if (idx === -1) return false;
    if (hasNegationBefore(idx)) return true;

    // Coordinated-object negation: "never ask you for A or <phrase>". A
    // negation marker can sit well outside NEGATION_WINDOW of <phrase> itself
    // when it instead governs an "A or B" pair and "A" is long ("...for a
    // password or remote access"). If <phrase> is immediately preceded
    // (ignoring whitespace) by the word "or", treat the marker as governing
    // <phrase> too if it appears anywhere earlier in the SAME SENTENCE as
    // that "or" -- "or" inherently continues the same clause, so this is
    // narrower (and safer) than sentence-scoping the match itself.
    const beforeText = text.slice(0, idx).replace(/\s+$/, "");
    const orMatch = beforeText.match(/\bor$/);
    if (orMatch) {
      const orIdx = beforeText.length - orMatch[0].length;
      const sentenceStart = sentenceStartBefore(orIdx);
      const beforeOr = text.slice(sentenceStart, orIdx);
      if (hasNegationMarker(beforeOr)) return true;
    }

    return false;
  };
  const isNegatedMatch = (phrase) => isNegatedAt(text.indexOf(phrase));

  // Narrative / reported-speech gate (HIGH_RISK_IDS only): a matched phrase
  // that appears inside a third-person description of how a scam works
  // ("Scammers often ask people to purchase gift cards...", "The caller
  // said he was from the Social Security Administration and that my social
  // security number had been used...") or inside a conditional "if this
  // happens, that's a scam" warning is a description/warning, not a live
  // demand. Like a negated hit, it counts at ~20% value and does not arm
  // the isHighRisk override on its own.
  const NARRATIVE_MARKERS = [
    "scammers", "scammer", "fraudsters", "fraudster", "con artists", "con artist",
    "the caller said", "the caller usually", "the caller claimed", "the caller will",
    "they may", "they might", "they often", "they will", "they usually", "they typically",
    "they ask", "they say", "they tell", "they claim",
    "they pose", "they're posing", "they are posing",
    "he said", "he told", "he asked", "he claimed",
    "she said", "she told", "she asked", "she claimed",
    "if anyone calls", "if someone calls",
    "if you ever get that call", "if you get a call like this",
  ];
  // Result-labeling markers that follow the matched phrase in the same
  // sentence ("...buy gift cards, that is always a scam.") -- the phrase is
  // the OBJECT of a warning, not part of a live request.
  const NARRATIVE_RESULT_MARKERS = [
    "is a scam", "is always a scam", "was a scam",
    "that's a scam", "that's the scam", "that is the scam", "is the scam",
  ];
  // End of the sentence containing position `pos` (the index of the nearest
  // ./!/? at or after it, or text.length if this is the last sentence).
  const sentenceEndAfter = (pos) => {
    for (let i = pos; i < text.length; i++) {
      if (text[i] === "." || text[i] === "!" || text[i] === "?") return i;
    }
    return text.length;
  };
  const isNarrativeFramedAt = (idx, phrase) => {
    if (idx === -1) return false;

    // Reported-speech / description marker earlier in the same sentence
    // ("Scammers often ask people to purchase gift cards...", "They may
    // tell you to ... install remote access software").
    const before = text.slice(sentenceStartBefore(idx), idx);
    if (NARRATIVE_MARKERS.some((m) => before.includes(m))) return true;

    // Result-label marker after the phrase, same sentence
    // ("...buy gift cards, that is always a scam.").
    const after = text.slice(idx + phrase.length, sentenceEndAfter(idx + phrase.length));
    if (NARRATIVE_RESULT_MARKERS.some((m) => after.includes(m))) return true;

    return false;
  };
  const isNarrativeFramed = (phrase) => isNarrativeFramedAt(text.indexOf(phrase), phrase);

  // Live Demand check (Advisory Register Cap escape valve, Phase 4): unlike
  // isNegatedMatch/isNarrativeFramed above -- which look only at a phrase's
  // FIRST occurrence for point-scoring purposes -- this scans EVERY
  // occurrence of `phrase` in the transcript. It returns true as soon as one
  // occurrence is neither negated nor narrative-framed, i.e. the phrase is
  // used at least once as a direct ask, even if an earlier occurrence of the
  // same wording was part of a third-person warning or description. This is
  // intentionally more thorough (and more conservative) than the scoring
  // gates above, because it is the safety check that allows a HIGH RISK score
  // to be capped down to SUSPICIOUS -- it must not fire on transcripts where a
  // live demand is actually present.
  const hasLiveOccurrence = (phrase) => {
    let idx = text.indexOf(phrase);
    while (idx !== -1) {
      if (!isNegatedAt(idx) && !isNarrativeFramedAt(idx, phrase)) return true;
      idx = text.indexOf(phrase, idx + phrase.length);
    }
    return false;
  };

  for (const category of SCAM_DB) {
    const hits = category.phrases.filter((p) => text.includes(p));
    if (hits.length === 0) continue;

    // Points: full for first match. Additional matches in the same category are
    // diminishing returns -- 20% by default, but categories that feed the
    // cross-category ">=60 points" escape hatches (HIGH_RISK_IDS, and any
    // category whose base points are already >=40) keep the original 50% so
    // those thresholds (e.g. hasArmedFinancialEscalation) remain reachable
    // exactly as before. [OPTION-F]
    let categoryPoints = 0;
    let categoryHasNonNegatedHit = false;
    const categoryHitDetails = [];
    hits.forEach((phrase, idx) => {
      const repeatRate = (HIGH_RISK_IDS.has(category.id) || category.points >= 40) ? 0.5 : 0.2;
      let pts = idx === 0 ? category.points : Math.round(category.points * repeatRate);
      const isContextAwareCategory = CONTEXT_AWARE_IDS.has(category.id);
      const negated = isContextAwareCategory && isNegatedMatch(phrase);
      const narrativeFramed = isContextAwareCategory && !negated && isNarrativeFramed(phrase);
      if (negated || narrativeFramed) {
        pts = Math.round(category.points * 0.2);
      } else {
        categoryHasNonNegatedHit = true;
      }
      categoryPoints += pts;
      pointsAdded.push({ phrase, category: category.label, points: pts, negated, narrativeFramed });
      categoryHitDetails.push(phrase);
    });

    totalScore += categoryPoints;

    matchedCategories.push({
      id:             category.id,
      label:          category.label,
      group:          category.group,
      tactic:         category.tactic || null,
      matchedPhrases: categoryHitDetails,
      points:         categoryPoints,
      armed:          categoryHasNonNegatedHit,
    });

    if (category.isHighRisk && HIGH_RISK_IDS.has(category.id) && categoryHasNonNegatedHit) {
      hasHighRiskSignal     = true;
      highRiskOverrideReason = category.label;
    }

    if (!category.isEducational) {
      hasEducationalOnly = false;
    }
  }

  // ── Phase 1b: Manipulation combo multiplier ──────────────────────────────
  // When 2+ manipulation tactics fire together, add 40% of their combined
  // score as a bonus. A sophisticated scammer who avoids financial keywords
  // but uses urgency + secrecy + authority is still identifiably dangerous.
  const manipulationHits = matchedCategories.filter((c) => MANIPULATION_IDS.has(c.id));
  if (manipulationHits.length >= 2) {
    const manipulationBase  = manipulationHits.reduce((sum, c) => sum + c.points, 0);
    const manipulationBonus = Math.round(manipulationBase * 0.4);
    totalScore += manipulationBonus;
    pointsAdded.push({
      phrase: `${manipulationHits.length} manipulation tactics combined (${manipulationHits.map((c) => c.label).join(", ")})`,
      category: "Manipulation Combo",
      points: manipulationBonus,
    });
  }

  // ── Phase 1c: URGENCY context gate ──────────────────────────────────────
  // URGENCY phrases ("right now", "immediately", "act now") appear in thousands
  // of innocent calls — telemarketing, family calls, time-limited offers.
  // They only carry predictive weight when a Financial or Impersonation category
  // has already fired in the same transcript. Remove the contribution otherwise.
  const hasFinancialOrImpersonation = matchedCategories.some(
    (c) => c.group === "Financial" || c.group === "Impersonation"
  );
  if (!hasFinancialOrImpersonation) {
    const urgencyIdx = matchedCategories.findIndex((c) => c.id === "URGENCY");
    if (urgencyIdx !== -1) {
      const urgencyMatch = matchedCategories[urgencyIdx];
      totalScore -= urgencyMatch.points;
      const urgencyPhrases = new Set(urgencyMatch.matchedPhrases);
      pointsAdded = pointsAdded.filter((p) => !urgencyPhrases.has(p.phrase));
      matchedCategories.splice(urgencyIdx, 1);
      // Re-evaluate hasEducationalOnly now that URGENCY is removed.
      // The flag was set to false when URGENCY fired in the main loop — that
      // decision was premature because URGENCY was not yet gated on context.
      // Recalculate from the surviving categories.
      hasEducationalOnly = matchedCategories.length > 0 &&
        matchedCategories.every((c) => {
          const dbEntry = SCAM_DB.find((db) => db.id === c.id);
          return dbEntry?.isEducational === true;
        });
    }
  }

  // ── Phase 1d: Conversation-level risk combos ─────────────────────────────
  // Some scam shapes are only visible across the WHOLE transcript: no single
  // category match is decisive on its own, but two signals appearing
  // together are. Each combo below requires an "armed" match on each side —
  // for HIGH_RISK_IDS categories that means a non-negated hit (Phase 1's
  // negation gate), so a transcript that only WARNS about these patterns
  // ("never share your code", "never allow remote access") cannot trigger a
  // combo bonus on its own.
  const armedCategories = matchedCategories.filter((c) => c.armed);
  for (const combo of RISK_COMBOS) {
    const sideAMatches = armedCategories.filter((c) => inRiskComboSide(c, combo.sideA));
    const sideBMatches = armedCategories.filter(
      (c) => inRiskComboSide(c, combo.sideB) && !sideAMatches.includes(c)
    );
    if (sideAMatches.length === 0 || sideBMatches.length === 0) continue;

    const topA = sideAMatches.reduce((best, c) => (c.points > best.points ? c : best));
    const topB = sideBMatches.reduce((best, c) => (c.points > best.points ? c : best));
    const comboBonus = Math.round((topA.points + topB.points) * COMBO_BONUS_RATE);
    if (comboBonus <= 0) continue;

    totalScore += comboBonus;
    pointsAdded.push({
      phrase:   `${topA.label} + ${topB.label}`,
      category: `Cumulative Risk: ${combo.label}`,
      points:   comboBonus,
      combo:    combo.id,
    });
  }

  // ── Phase 2: Protective phrase matching ───────────────────────────────────
  const pointsRemoved   = [];
  const protectiveHits  = [];
  for (const pp of PROTECTIVE_PHRASES) {
    if (text.includes(pp.phrase)) {
      totalScore += pp.points;  // negative value
      pointsRemoved.push({ phrase: pp.phrase, label: pp.label, points: pp.points });
      protectiveHits.push(pp.label);
    }
  }

  // Clamp score
  totalScore = Math.max(0, Math.min(100, totalScore));

  // ── Phase 3: Relationship language ───────────────────────────────────────
  const relationshipMatches = RELATIONSHIP_PHRASES.filter((p) => text.includes(p));

  // ── Phase 4: Determine risk level ─────────────────────────────────────────
  let level;

  // FRAUD_ADVISORY matched: the transcript is actively warning against scam tactics.
  // A bank saying "we never ask for gift cards" should not trigger HIGH RISK override —
  // the scam phrases appear in the warning, not in a demand. Fall through to score-based
  // classification when FRAUD_ADVISORY is present.
  const hasFraudAdvisory = matchedCategories.some((c) => c.id === "FRAUD_ADVISORY");

  // "Protective-language laundering": a caller can recite genuine-sounding
  // disclaimers ("we will never ask for your password / PIN / gift cards",
  // "take your time", "we are not asking you to do anything") and STILL make
  // a live, armed request for a different payment method later in the same
  // call. Those same disclaimer phrases earn PROTECTIVE_PHRASES deductions
  // (Phase 2) that can drag totalScore below the hasFraudAdvisory escape
  // hatch below, even when a substantial, multi-phrase armed Financial
  // request (e.g. "wire transfer ... transfer funds", or four separate
  // gift-card phrases) is present. >=60 points means the category fired its
  // full first hit plus at least one diminishing-returns hit — a sustained
  // request, not a one-off mention.
  const hasArmedFinancialEscalation = matchedCategories.some(
    (c) => c.group === "Financial" && c.armed && c.points >= 60
  );

  // Advisory Register Cap + Live Demand Escape Valve: a transcript can read
  // entirely as educational / scam-awareness / consumer-protection / news /
  // victim-storytelling content -- describing in detail how a scam unfolds,
  // using the same vocabulary a live scammer would use -- and still
  // accumulate totalScore >= HIGH_RISK_MIN with no armed HIGH_RISK_IDS
  // category (so hasHighRiskSignal is false and the override above does not
  // fire). "advisoryRegister" detects that register: FRAUD_ADVISORY matched,
  // OR at least one Narrative Gate marker is present anywhere in the
  // transcript. "hasLiveDemand" is the escape valve: true if ANY matched
  // Financial or Credential category phrase has a live (non-negated,
  // non-narrative) occurrence anywhere in the text -- i.e. a direct ask is
  // actually being made to the listener ("read me the code", "buy gift
  // cards", "wire the funds", "install AnyDesk", etc.). When the transcript
  // is in the advisory register AND no live demand is present, the raw-score
  // HIGH RISK fallthrough below is capped at SUSPICIOUS instead. If a live
  // demand IS present, hasLiveDemand is true and this cap never engages --
  // existing detection logic (including the override above) applies normally.
  const LIVE_DEMAND_GROUPS = new Set(["Financial", "Credential"]);
  // Impersonation-group categories whose OWN phrase list directly encodes a
  // financial ask (not just a pretext/identity claim) -- e.g. GRANDPARENT_SCAM's
  // "i need bail money" / "send money right away". A live (non-narrative,
  // non-negated) occurrence of one of THESE phrases is itself a live demand,
  // even though the category's group is Impersonation rather than Financial.
  const LIVE_DEMAND_CATEGORY_IDS = new Set(["GRANDPARENT_SCAM"]);
  const hasLiveDemand = matchedCategories.some(
    (c) => (LIVE_DEMAND_GROUPS.has(c.group) || LIVE_DEMAND_CATEGORY_IDS.has(c.id)) &&
      c.matchedPhrases.some((phrase) => hasLiveOccurrence(phrase))
  );
  const advisoryRegister = hasFraudAdvisory || NARRATIVE_MARKERS.some((m) => text.includes(m));

  if (
    (hasHighRiskSignal && (!hasFraudAdvisory || totalScore >= 60)) ||
    (hasFraudAdvisory && hasArmedFinancialEscalation)
  ) {
    // Any high-risk signal → immediate HIGH RISK (OTP, remote access, SSN, gift cards, wire).
    // FRAUD_ADVISORY suppresses this override only when totalScore is below 60.
    // A genuine bank fraud warning won't co-score 60+ on scam indicators.
    // A scammer who opens with a disclaimer and then requests an OTP will still score 60+.
    // The second clause catches the laundering pattern above even when
    // totalScore itself was dragged down by the disclaimer's own deductions.
    level = RISK_LEVEL.HIGH_RISK;
  } else if (hasEducationalOnly && matchedCategories.length > 0 && totalScore < SCORE.CAUTION_MIN) {
    // Educational-only match (FRAUD_ADVISORY, BANK_IMPERSONATION warning), low score → informational
    level = RISK_LEVEL.EDUCATIONAL;
  } else if (matchedCategories.length === 0 || totalScore < SCORE.CAUTION_MIN) {
    level = RISK_LEVEL.SAFE;
  } else if (totalScore < SCORE.SUSPICIOUS_MIN) {
    level = RISK_LEVEL.CAUTION;
  } else if (totalScore < SCORE.HIGH_RISK_MIN) {
    level = RISK_LEVEL.SUSPICIOUS;
  } else if (advisoryRegister && !hasLiveDemand) {
    // Advisory Register Cap: totalScore >= HIGH_RISK_MIN but reached without
    // an armed HIGH_RISK_IDS override (hasHighRiskSignal is false) and without
    // FRAUD_ADVISORY+armed-financial-escalation. The transcript is in an
    // advisory/narrative register AND no live demand is being made to the
    // listener -- cap one band below the raw score instead of HIGH RISK.
    level = RISK_LEVEL.SUSPICIOUS;
  } else {
    level = RISK_LEVEL.HIGH_RISK;
  }

  // ── Phase 5: Confidence ───────────────────────────────────────────────────
  // More categories + more phrase hits = higher confidence
  const uniquePhraseCount = pointsAdded.length;
  const baseConfidence = matchedCategories.length > 0
    ? Math.min(95, 40 + (matchedCategories.length * 12) + (uniquePhraseCount * 4))
    : 10;
  const confidence = hasHighRiskSignal ? Math.max(baseConfidence, 88) : baseConfidence;

  // ── Phase 6: Risk / protective factor summaries ───────────────────────────
  // Only "armed" (non-negated) categories are an active risk signal. A
  // category whose only hits were negated ("never share your code", "never
  // ask for ... or remote access") is a protective/warning mention, not a
  // detection -- it should not be cited as a reason for this result.
  // unarmedCategories is exposed so the UI can show those mentions as
  // reassuring context instead of silently dropping them.
  const unarmedCategories = matchedCategories.filter((c) => !c.armed);
  const riskFactors = armedCategories.map(
    (c) => `${c.label} detected (${c.matchedPhrases.length} matching phrase${c.matchedPhrases.length > 1 ? "s" : ""})`
  );
  const protectiveFactors = protectiveHits;

  // ── Phase 7: Manipulation tactics ────────────────────────────────────────
  const tactics = [...new Set(
    matchedCategories.filter((c) => c.tactic).map((c) => c.tactic)
  )];

  // ── Phase 8: Recommendations ──────────────────────────────────────────────
  const recommendations = buildRecommendations(level, armedCategories);

  // ── Phase 9: Summary text ─────────────────────────────────────────────────
  const summary = buildSummaryText(level, armedCategories, highRiskOverrideReason);

  return {
    level,
    score:               Math.round(totalScore),
    confidence:          Math.round(confidence),
    matchedCategories,
    armedCategories,
    unarmedCategories,
    pointsAdded,
    pointsRemoved,
    riskFactors,
    protectiveFactors,
    tactics,
    relationshipMatches,
    recommendations,
    summary,
    highRiskOverrideReason,
    rawText,
  };
}

function buildSafeResult(reason) {
  return {
    level:              RISK_LEVEL.SAFE,
    score:              0,
    confidence:         0,
    matchedCategories:  [],
    armedCategories:    [],
    unarmedCategories:  [],
    pointsAdded:        [],
    pointsRemoved:      [],
    riskFactors:        [],
    protectiveFactors:  [],
    tactics:            [],
    relationshipMatches:[],
    recommendations:    ["No issues detected. Enjoy your call."],
    summary:            reason || "No scam indicators detected.",
    highRiskOverrideReason: null,
    rawText:            "",
  };
}

function buildRecommendations(level, categories) {
  const recs = [];
  const ids  = new Set(categories.map((c) => c.id));

  if (level === RISK_LEVEL.SAFE) {
    return ["No action needed. This call appears safe."];
  }

  if (level === RISK_LEVEL.EDUCATIONAL) {
    return ["This appears to be a legitimate fraud warning. Listen carefully but do not provide personal information unless you initiated the call."];
  }

  if (ids.has("OTP_REQUEST")) {
    recs.push("NEVER share a verification code with anyone who called you. Hang up immediately.");
  }
  if (ids.has("GIFT_CARDS")) {
    recs.push("No legitimate organization ever asks for payment in gift cards. Hang up.");
  }
  if (ids.has("WIRE_TRANSFER") || ids.has("ZELLE_P2P")) {
    recs.push("Do not wire money or use peer-to-peer payment apps at the request of someone who called you.");
  }
  if (ids.has("REMOTE_ACCESS")) {
    recs.push("Do not install any software or allow remote access to your computer. Hang up and call your family.");
  }
  if (ids.has("SSN_REQUEST") || ids.has("PERSONAL_INFO_HARVEST")) {
    recs.push("Do not share your Social Security number, date of birth, or account numbers.");
  }
  if (ids.has("IRS_GOV") || ids.has("SSA_IMPERSONATION") || ids.has("LAW_ENFORCEMENT")) {
    recs.push("Government agencies send letters first. They do not call to demand immediate payment.");
  }
  if (ids.has("GRANDPARENT_SCAM")) {
    recs.push("Hang up and call your family member directly at a number you already know to verify.");
  }
  if (ids.has("SECRECY")) {
    recs.push("Anyone asking you to keep a call secret from family is likely running a scam.");
  }

  if (recs.length === 0) {
    if (level === RISK_LEVEL.CAUTION) {
      recs.push("Be cautious. Do not share personal information. You can always say you will call back.");
    } else {
      recs.push("Hang up and contact a trusted family member before taking any action.");
    }
  }

  recs.push("If in doubt, hang up. You can always call back a legitimate organization on a number you find yourself.");

  // ── Safety Pause — Founder requirement ───────────────────────────────────
  // Financial risk detected: insert deliberate pause before action.
  // Scam victims are most vulnerable in the hour AFTER the call ends.
  const financialRiskIds = new Set([
    "GIFT_CARDS", "WIRE_TRANSFER", "ZELLE_P2P", "CRYPTO",
    "LOTTERY_PRIZE", "EMPLOYMENT_SCAM", "INVESTMENT_SCAM",
    "OTP_REQUEST", "SSN_REQUEST", "ACCOUNT_CREDENTIALS",
    "PACKAGE_DELIVERY", "CHARITY_SCAM",
    // Phase 1 additions — new categories that culminate in a payment demand
    "ADVANCE_FEE_FRAUD", "GOVERNMENT_GRANT_SCAM", "STUDENT_LOAN_FORGIVENESS_SCAM",
    "RENTAL_SCAM", "JURY_DUTY_SCAM", "IMMIGRATION_SCAM",
  ]);
  const hasFinancialRisk = categories.some((c) => financialRiskIds.has(c.id));

  if (hasFinancialRisk && level !== RISK_LEVEL.SAFE) {
    recs.push(
      "Safety Pause: Wait at least 24 hours before transferring any money or sharing any information. A legitimate caller will always understand."
    );
    recs.push(
      "Talk to a trusted family member or close friend before taking any action requested in this call."
    );
  } else if ([RISK_LEVEL.SUSPICIOUS, RISK_LEVEL.HIGH_RISK].includes(level)) {
    recs.push(
      "Safety Pause: Do not act on anything from this call today. Wait 24 hours and speak with someone you trust first."
    );
  }

  return recs;
}

function buildSummaryText(level, categories, overrideReason) {
  if (level === RISK_LEVEL.SAFE) {
    return "This call appears safe. No scam patterns were detected.";
  }
  if (level === RISK_LEVEL.EDUCATIONAL) {
    return "This call contains language typical of a fraud advisory. This may be a legitimate warning, but do not provide personal information unless you are certain who you are speaking with.";
  }

  const topCat = categories[0]?.label || "suspicious patterns";

  if (level === RISK_LEVEL.CAUTION) {
    return `This call contains some concerning language related to ${topCat}. Proceed with caution and do not share personal information.`;
  }
  if (level === RISK_LEVEL.SUSPICIOUS) {
    return `This call shows multiple warning signs. ${topCat} was detected. We recommend hanging up and consulting a family member before taking any action.`;
  }
  if (level === RISK_LEVEL.HIGH_RISK) {
    const reason = overrideReason ? `"${overrideReason}" is a known scam indicator.` : "";
    return `SCAM DETECTED. ${reason} Do not send money, share codes, or allow computer access. Hang up immediately.`;
  }
  return "Analysis complete.";
}

// Human-readable explanation per category
const CATEGORY_EXPLANATIONS = {
  GIFT_CARDS:           "Scammers use gift cards because they are untraceable and irreversible. No legitimate organization — including the IRS, Social Security, or your bank — will ever ask you to pay with gift cards.",
  WIRE_TRANSFER:        "Wire transfers cannot be recalled once sent. Scammers demand wires because the money disappears instantly.",
  ZELLE_P2P:            "Peer-to-peer payments like Zelle, Venmo, and Cash App are instant and irreversible. Treat them like handing someone cash.",
  CRYPTO:               "Cryptocurrency payments are anonymous and cannot be reversed. This is a strong indicator of fraud.",
  LOTTERY_PRIZE:        "You cannot win a lottery you did not enter. Any prize that requires a payment or personal information first is a scam.",
  OVERPAYMENT:          "This is a classic scam: the 'overpayment' is fake, but any money you send back is real.",
  UTILITY_THREAT:       "Real utility companies send written notices before any disconnection and never demand immediate phone payment.",
  IRS_GOV:              "The IRS contacts taxpayers by mail first. They never demand immediate payment by phone, and never threaten arrest.",
  SSA_IMPERSONATION:    "The Social Security Administration will never call to suspend your benefits or demand payment.",
  MEDICARE_IMPERSONATION: "Medicare will never call to ask for your Medicare number or offer free equipment over the phone.",
  TECH_SUPPORT:         "Microsoft and Apple will never call you unsolicited about a virus. These calls are always scams.",
  BANK_IMPERSONATION:   "While banks do call about fraud, they will never ask for your password, PIN, or a verification code you did not request.",
  LAW_ENFORCEMENT:      "Real law enforcement does not call to demand immediate payment to avoid arrest.",
  GRANDPARENT_SCAM:     "This is the grandparent scam. Call your family member directly on a number you already know before sending any money.",
  OTP_REQUEST:          "A verification code is the key to your account. Anyone who calls and asks for it is trying to take over your account. Never share it.",
  SSN_REQUEST:          "Your Social Security number is used to steal your identity. Never give it to someone who called you.",
  REMOTE_ACCESS:        "Allowing someone to remotely access your computer gives them full control — including access to your bank accounts and files.",
  ACCOUNT_CREDENTIALS:  "No legitimate company will ever ask for your password or PIN. This is always a scam.",
  PERSONAL_INFO_HARVEST:"Scammers collect personal details to steal your identity or access your accounts.",
  URGENCY:              "Creating pressure to act 'right now' is designed to stop you from thinking clearly or consulting family.",
  FEAR_THREAT:          "Threatening arrest or legal action is a manipulation tactic. Legitimate government agencies send written notices.",
  SECRECY:              "Anyone asking you to hide a call from your family is trying to isolate you. That is a scam tactic.",
  AUTHORITY_CLAIM:      "Scammers claim government authority to intimidate. Ask for their name and badge number, then look up the real number and call back.",
  ROMANCE_EXPLOITATION: "Online or phone romance scams are common. Someone you've never met in person asking for money is almost certainly a scam.",
  CONFUSION_OVERWHELM:  "Using complex official-sounding language is designed to confuse and overwhelm. Slow down and ask someone you trust.",
  FRAUD_ADVISORY:       "This language is consistent with a legitimate fraud warning.",
};


// ============================================================================
// 05. TRUST SYSTEM
// ============================================================================

function getDaysSince(dateString) {
  if (!dateString) return 0;
  const diff = Date.now() - new Date(dateString).getTime();
  return Math.floor(diff / (1000 * 60 * 60 * 24));
}

function normalizeContact(raw) {
  return {
    id:               raw.id || generateId(),
    name:             (raw.name || "").trim(),
    phone:            normalizePhone(raw.phone || ""),
    relationship:     (raw.relationship || "").trim(),
    addedAt:          raw.addedAt || new Date().toISOString(),
    isImported:       Boolean(raw.isImported),
    verifiedFamily:   Boolean(raw.verifiedFamily),
    isVip:            Boolean(raw.isVip),
    guardianApproved: Boolean(raw.guardianApproved || raw.verifiedFamily || raw.isVip),
  };
}

function normalizePhone(phone) {
  return phone.replace(/\D/g, "");
}

function phonesMatch(a, b) {
  return normalizePhone(a) === normalizePhone(b) && normalizePhone(a).length >= 7;
}

function generateId() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
}

/**
 * getCallerTrustStatus — returns TRUST_STATUS for a contact in the given mode.
 * This is the single source of truth for all trust-gated decisions.
 */
function getCallerTrustStatus(contact, protection) {
  if (!contact) return TRUST_STATUS.UNKNOWN;
  const level = protection || getProtectionLevel();

  if (level === PROTECTION_LEVEL.NORMAL) {
    return TRUST_STATUS.TRUSTED;  // Normal Mode: no observation, no gating
  }

  if (level === PROTECTION_LEVEL.GUARDIAN) {
    if (contact.guardianApproved) return TRUST_STATUS.TRUSTED;
    return TRUST_STATUS.OBSERVATION;  // Not approved → observation (never auto-expires)
  }

  // SENIOR MODE
  if (contact.isImported || contact.verifiedFamily || contact.guardianApproved) {
    return TRUST_STATUS.TRUSTED;
  }
  const days = getDaysSince(contact.addedAt);
  if (days < OBSERVATION_WINDOW_DAYS) return TRUST_STATUS.OBSERVATION;
  return TRUST_STATUS.TRUSTED;
}

function getTrustBadge(contact, protection) {
  const status = getCallerTrustStatus(contact, protection);
  if (status === TRUST_STATUS.OBSERVATION) return TRUST_BADGE.OBSERVATION;
  if (contact.verifiedFamily)              return TRUST_BADGE.VERIFIED;

  const days = getDaysSince(contact.addedAt);
  if (days < 7)   return TRUST_BADGE.NEW;
  if (days < 60)  return TRUST_BADGE.ESTABLISHED;
  return TRUST_BADGE.TRUSTED;
}

function getTrustBadgeClass(badge) {
  const map = {
    [TRUST_BADGE.VERIFIED]:    "trust-badge-verified",
    [TRUST_BADGE.TRUSTED]:     "trust-badge-trusted",
    [TRUST_BADGE.ESTABLISHED]: "trust-badge-established",
    [TRUST_BADGE.OBSERVATION]: "trust-badge-observation",
    [TRUST_BADGE.NEW]:         "trust-badge-new",
  };
  return map[badge] || "trust-badge-new";
}


/**
 * getPrimaryTrustedContact — returns the first contact with TRUSTED status
 * and a phone number, or null if none exists.
 * Used by the Safety Pause card and all trusted-contact call buttons.
 * Only TRUSTED contacts are returned — observation-period contacts are excluded.
 */
function getPrimaryTrustedContact() {
  const contacts = loadTrustedContacts();
  const level    = getProtectionLevel();
  return contacts.find(
    (c) => c.phone && getCallerTrustStatus(c, level) === TRUST_STATUS.TRUSTED
  ) || null;
}

// ============================================================================
// 06. STORAGE — Contacts, History, Settings
// ============================================================================

// ── Trusted Contacts ──────────────────────────────────────────────────────

function loadTrustedContacts() {
  try {
    return (JSON.parse(localStorage.getItem(STORAGE.TRUSTED_CONTACTS)) || []).map(normalizeContact);
  } catch { return []; }
}

function saveTrustedContacts(contacts) {
  localStorage.setItem(STORAGE.TRUSTED_CONTACTS, JSON.stringify(contacts));
}

function findContactByPhone(phone) {
  const contacts = loadTrustedContacts();
  const norm = normalizePhone(phone);
  return contacts.find((c) => c.phone === norm) || null;
}

function addContact(data) {
  const contacts = loadTrustedContacts();
  const contact  = normalizeContact(data);
  contacts.push(contact);
  saveTrustedContacts(contacts);
  return contact;
}

function updateContact(id, data) {
  const contacts = loadTrustedContacts();
  const idx = contacts.findIndex((c) => c.id === id);
  if (idx === -1) return null;
  contacts[idx] = normalizeContact({ ...contacts[idx], ...data, id });
  saveTrustedContacts(contacts);
  return contacts[idx];
}

function deleteContact(id) {
  const contacts = loadTrustedContacts().filter((c) => c.id !== id);
  saveTrustedContacts(contacts);
}

function approveForGuardianMode(id) {
  return updateContact(id, { guardianApproved: true });
}

// ── Guardian Contacts ──────────────────────────────────────────────────────

function loadGuardianContacts() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE.GUARDIAN_CONTACTS)) || [];
  } catch { return []; }
}

function saveGuardianContacts(contacts) {
  localStorage.setItem(STORAGE.GUARDIAN_CONTACTS, JSON.stringify(contacts));
}

function addGuardianContact(data) {
  const contacts = loadGuardianContacts();
  if (contacts.length >= MAX_GUARDIAN_CONTACTS) return null;
  const contact = { id: generateId(), name: data.name.trim(), phone: normalizePhone(data.phone) };
  contacts.push(contact);
  saveGuardianContacts(contacts);
  return contact;
}

function deleteGuardianContact(id) {
  saveGuardianContacts(loadGuardianContacts().filter((c) => c.id !== id));
}

// ── History ────────────────────────────────────────────────────────────────
// Stores: timestamp, risk level, categories only. NO transcript. (Decision 1B)

function loadHistory() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE.HISTORY)) || [];
  } catch { return []; }
}

function saveHistory(history) {
  localStorage.setItem(STORAGE.HISTORY, JSON.stringify(history));
}

function addHistoryEntry(result) {
  const history = loadHistory();
  history.unshift({
    id:         generateId(),
    timestamp:  new Date().toISOString(),
    level:      result.level,
    score:      result.score,
    categories: result.armedCategories.map((c) => c.label),
  });
  if (history.length > MAX_HISTORY_ENTRIES) history.pop();
  saveHistory(history);
}

function clearHistory() {
  saveHistory([]);
}

// ── Settings ───────────────────────────────────────────────────────────────

function loadSettings() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE.SETTINGS)) || {};
  } catch { return {}; }
}

function saveSettings(patch) {
  const settings = { ...loadSettings(), ...patch };
  localStorage.setItem(STORAGE.SETTINGS, JSON.stringify(settings));
  return settings;
}

function getProtectionLevel() {
  try {
    return localStorage.getItem(STORAGE.PROTECTION) || PROTECTION_LEVEL.NORMAL;
  } catch { return PROTECTION_LEVEL.NORMAL; }
}

function setProtectionLevel(level) {
  localStorage.setItem(STORAGE.PROTECTION, level);
}

function isDeveloperMode() {
  // Activated via ?dev=1 URL param or triple-tap on hidden target. Not a user-facing setting.
  try { return localStorage.getItem(STORAGE.DEV_MODE) === "true"; }
  catch { return false; }
}

function applyDeveloperMode(enabled) {
  document.documentElement.classList.toggle("fga-dev-mode", enabled);
  localStorage.setItem(STORAGE.DEV_MODE, String(enabled));
}


// ============================================================================
// 07. UI — PROTECTION MODE
// ============================================================================

function renderProtectionMode() {
  const level = getProtectionLevel();
  ["normal", "senior", "guardian"].forEach((l) => {
    const btn = document.getElementById(`mode-btn-${l}`);
    if (btn) btn.setAttribute("aria-pressed", String(l === level));
  });

  const summaryEl = document.getElementById("mode-summary");
  if (summaryEl) summaryEl.textContent = t(`mode.summary.${level}`);

  // Guardian contacts section: visible in senior + guardian only
  const gcSection = document.getElementById("guardian-contacts-section");
  if (gcSection) gcSection.classList.toggle("hidden", level === PROTECTION_LEVEL.NORMAL);
}

function setAndRenderProtectionMode(level) {
  setProtectionLevel(level);
  renderProtectionMode();
  renderTrustedContacts();  // Re-render badges for new mode
  renderGuardianContacts();
  announcePolite(t(`mode.summary.${level}`));
}


// ============================================================================
// 08. UI — CALLER SCREENING
// ============================================================================

function screenCaller() {
  const phoneRaw = document.getElementById("caller-phone")?.value || "";
  const nameRaw  = document.getElementById("caller-name")?.value  || "";

  if (!phoneRaw.trim()) {
    showInlineError("Please enter a phone number to screen.", "caller-phone");
    return;
  }

  const matchedContact = findContactByPhone(phoneRaw);
  const level          = getProtectionLevel();
  const settings       = loadSettings();
  const trustStatus    = matchedContact
    ? getCallerTrustStatus(matchedContact, level)
    : TRUST_STATUS.UNKNOWN;

  // Update call state
  callState.matchedContact = matchedContact;

  // Render trust display
  renderCallerTrustDisplay(matchedContact, trustStatus, level, nameRaw);

  // Determine which answer buttons to show
  const answerButtonsEl   = document.getElementById("answer-buttons");
  const normalBtn         = document.getElementById("answer-normal-btn");
  const guardianBtn       = document.getElementById("answer-guardian-btn");
  const answerChoiceEl    = document.getElementById("answer-choice");
  const screenBtn         = document.getElementById("screen-caller-btn");

  screenBtn?.classList.add("hidden");
  answerChoiceEl?.classList.remove("hidden");
  answerButtonsEl?.classList.remove("hidden");

  const autoUnknown = settings.autoUnknownProtection !== false;

  if (trustStatus === TRUST_STATUS.TRUSTED && level === PROTECTION_LEVEL.NORMAL) {
    // Normal mode, trusted contact → show both buttons
    normalBtn?.classList.remove("hidden");
  } else if (trustStatus === TRUST_STATUS.TRUSTED && level !== PROTECTION_LEVEL.GUARDIAN) {
    // Trusted in Senior mode → show both
    normalBtn?.classList.remove("hidden");
  } else if (trustStatus === TRUST_STATUS.UNKNOWN && !autoUnknown) {
    // Unknown caller, auto-protect off → show both
    normalBtn?.classList.remove("hidden");
  } else {
    // Default: Guardian answer only (unknown callers, Guardian mode, Observation)
    normalBtn?.classList.add("hidden");
  }

  // Consent message
  renderConsentMessage(trustStatus);
}

function renderCallerTrustDisplay(contact, trustStatus, level, nameInput) {
  const el = document.getElementById("caller-trust-display");
  if (!el) return;

  el.classList.remove("hidden");
  el.innerHTML = "";

  if (contact) {
    const badge     = getTrustBadge(contact, level);
    const badgeClass= getTrustBadgeClass(badge);

    const nameEl = document.createElement("p");
    nameEl.className = "contact-card-name";
    nameEl.textContent = contact.name;

    const metaEl = document.createElement("p");
    metaEl.className = "contact-card-phone";
    metaEl.textContent = contact.relationship || "Contact";

    const badgeEl = document.createElement("span");
    badgeEl.className = `trust-badge ${badgeClass}`;
    badgeEl.textContent = badge;

    // Guardian Mode — unapproved notice
    if (level === PROTECTION_LEVEL.GUARDIAN && !contact.guardianApproved) {
      const noticeEl = document.createElement("p");
      noticeEl.className = "contact-observation-notice";
      noticeEl.textContent = "Not yet approved for Guardian Mode. Answer with Family Guardian required.";
      el.append(nameEl, metaEl, badgeEl, noticeEl);
    } else if (trustStatus === TRUST_STATUS.OBSERVATION) {
      const days = getDaysSince(contact.addedAt);
      const remaining = OBSERVATION_WINDOW_DAYS - days;
      const noticeEl = document.createElement("p");
      noticeEl.className = "contact-observation-notice";
      noticeEl.textContent = `Observation period: ${remaining} day${remaining !== 1 ? "s" : ""} remaining. Full monitoring active.`;
      el.append(nameEl, metaEl, badgeEl, noticeEl);
    } else {
      el.append(nameEl, metaEl, badgeEl);
    }
  } else {
    const unknownEl = document.createElement("p");
    unknownEl.className = "contact-card-name";
    unknownEl.textContent = nameInput || "Unknown Caller";
    const subEl = document.createElement("p");
    subEl.className = "contact-card-phone";
    subEl.textContent = "Not in your contact list";
    const badgeEl = document.createElement("span");
    badgeEl.className = "trust-badge trust-badge-new";
    badgeEl.textContent = "Unknown";
    el.append(unknownEl, subEl, badgeEl);
  }
}

function renderConsentMessage(trustStatus) {
  const block  = document.getElementById("consent-block");
  const msgEl  = document.getElementById("consent-message");
  if (!block || !msgEl) return;

  let msgKey = "consent.unknown";
  if (trustStatus === TRUST_STATUS.TRUSTED)     msgKey = "consent.established";
  if (trustStatus === TRUST_STATUS.OBSERVATION) msgKey = "consent.observation";

  msgEl.textContent = t(msgKey);
  block.classList.remove("hidden");
}

function handleAnswerGuardian() {
  callState.active      = true;
  callState.answeredWith= "guardian";

  // Reset live-analysis state for this new call.
  callState.lastAnalyzedText      = "";
  callState.liveHighRiskAlerted   = false;
  callState.liveSuspiciousAlerted = false;

  document.getElementById("answer-buttons")?.classList.add("hidden");
  document.getElementById("hang-up-btn")?.classList.remove("hidden");
  document.getElementById("live-call-controls")?.classList.remove("hidden");

  announcePolite("Family Guardian monitoring is active for this call.");
}

function handleAnswerNormal() {
  callState.active      = true;
  callState.answeredWith= "normal";

  document.getElementById("answer-buttons")?.classList.add("hidden");
  document.getElementById("hang-up-btn")?.classList.remove("hidden");

  announcePolite("Call answered normally. You can still analyze a transcript below.");
}

function handleHangUp() {
  const hadResult = callState.lastResult !== null;
  callState.active = false;

  // Stop listening if active
  if (isListening) stopListening();

  // Reset screening UI
  document.getElementById("hang-up-btn")?.classList.add("hidden");
  document.getElementById("live-call-controls")?.classList.add("hidden");
  document.getElementById("live-emergency-banner")?.classList.add("hidden");
  document.getElementById("caller-trust-display")?.classList.add("hidden");
  document.getElementById("consent-block")?.classList.add("hidden");
  document.getElementById("continue-call-status")?.classList.add("hidden");
  document.getElementById("answer-choice")?.classList.remove("hidden");
  document.getElementById("screen-caller-btn")?.classList.remove("hidden");
  document.getElementById("answer-buttons")?.classList.add("hidden");

  if (hadResult) {
    showCallEndedModal();
  }
}


// ============================================================================
// 09. UI — RESULTS RENDERING
// ============================================================================

function runAnalysis() {
  const transcriptEl = document.getElementById("transcript");
  const rawText      = transcriptEl?.value || "";

  if (!rawText.trim()) {
    showInlineError("Please enter a transcript to analyze.", "transcript");
    return;
  }

  const result    = analyzeTranscript(rawText);
  callState.lastResult = result;

  addHistoryEntry(result);
  renderHistory();
  renderResults(result);

  // Auto-show stop alert in Senior/Guardian mode on HIGH RISK
  const level = getProtectionLevel();
  if (
    result.level === RISK_LEVEL.HIGH_RISK &&
    level !== PROTECTION_LEVEL.NORMAL
  ) {
    showStopAlert(result);
  } else if (
    result.level === RISK_LEVEL.SUSPICIOUS &&
    level !== PROTECTION_LEVEL.NORMAL
  ) {
    showSuspiciousWarning(result);
  }

  // Live emergency banner if call is active
  if (callState.active && result.level === RISK_LEVEL.HIGH_RISK) {
    const banner = document.getElementById("live-emergency-banner");
    banner?.classList.remove("hidden");
  }

  // Scroll results into view
  document.getElementById("results")?.scrollIntoView({ behavior: "smooth", block: "start" });
}

// Automatic periodic analysis while Start Listening is active.
//
// Reuses analyzeTranscript() unchanged — only the trigger (timer vs. manual
// "Analyze Call" click) and side effects differ from runAnalysis():
//   - no history entry is added (manual Analyze Call remains the only way
//     to log a result to history)
//   - no scrollIntoView (would be jarring every few seconds)
//   - Stop Alert / Suspicious Warning modals are shown at most once per
//     call (one-shot guards), to avoid repeating every interval
//   - the live emergency banner is sticky: shown on HIGH RISK, never
//     auto-hidden if a later check scores lower (cleared only on hang-up
//     or transcript reset, same as today)
function runLiveAnalysis() {
  const transcriptEl = document.getElementById("transcript");
  const rawText      = (transcriptEl?.value || "").trim();

  // Nothing to analyze, or transcript unchanged since the last check —
  // skip to avoid redundant work and UI churn.
  if (!rawText || rawText === callState.lastAnalyzedText) return;
  callState.lastAnalyzedText = rawText;

  const result = analyzeTranscript(rawText);
  callState.lastResult = result;

  // Update the results card (including Explanation Engine sections) in
  // place so it reflects the latest state of the call.
  renderResults(result);

  const level = getProtectionLevel();

  if (
    result.level === RISK_LEVEL.HIGH_RISK &&
    level !== PROTECTION_LEVEL.NORMAL &&
    !callState.liveHighRiskAlerted
  ) {
    callState.liveHighRiskAlerted = true;
    showStopAlert(result);
  } else if (
    result.level === RISK_LEVEL.SUSPICIOUS &&
    level !== PROTECTION_LEVEL.NORMAL &&
    !callState.liveSuspiciousAlerted
  ) {
    callState.liveSuspiciousAlerted = true;
    showSuspiciousWarning(result);
  }

  // Live emergency banner if call is active. Sticky by design: only ever
  // adds the "remove hidden" — nothing in this function hides it again.
  if (callState.active && result.level === RISK_LEVEL.HIGH_RISK) {
    document.getElementById("live-emergency-banner")?.classList.remove("hidden");
  }
}

function renderSafePauseCard(level) {
  const card = document.getElementById("safety-pause-card");
  if (!card) return;

  const configs = {
    [RISK_LEVEL.CAUTION]: {
      heading: "Take Your Time",
      message:  "There is no need to rush. If someone asked you to do something on this call, you can wait. A legitimate caller will always understand.",
      btnText:  "Talk to Someone You Trust",
    },
    [RISK_LEVEL.SUSPICIOUS]: {
      heading: "Stop Before You Act",
      message:  "This call has warning signs. Do not send money, share codes, or give anyone access to your computer. Talk to someone you trust first.",
      btnText:  "Call Someone You Trust",
    },
    [RISK_LEVEL.HIGH_RISK]: {
      heading: "Do Not Act on This Call",
      message:  "This looks like a scam. If you haven't already, hang up. Do not send money, share codes, or allow computer access.",
      btnText:  "Call Someone You Trust Now",
    },
  };

  const config = configs[level];
  if (!config) {
    card.classList.add("hidden");
    return;
  }

  const headingEl = document.getElementById("safety-pause-heading");
  const messageEl = document.getElementById("safety-pause-message");
  const btnEl     = document.getElementById("safety-pause-contact-btn");

  if (headingEl) headingEl.textContent = config.heading;
  if (messageEl) messageEl.textContent = config.message;

  if (btnEl) {
    const contact = getPrimaryTrustedContact();
    if (contact) {
      btnEl.textContent = `Call ${contact.name}`;
      btnEl.setAttribute("href", `tel:${contact.phone}`);
    } else {
      btnEl.textContent = config.btnText;
      btnEl.setAttribute("href", "#contacts-section");
    }
  }

  // Set level class for left-border color; removing hidden via class replacement
  card.className = `safety-pause-card level-${cssLevelClass(level)}`;
}

function renderResults(result) {
  const resultsSection = document.getElementById("results");
  if (!resultsSection) return;

  // Reset transient cards on every render
  document.getElementById("safe-result-card")?.classList.add("hidden");
  document.getElementById("safety-pause-card")?.classList.add("hidden");
  document.getElementById("high-risk-explainer")?.classList.add("hidden");

  // SAFE / EDUCATIONAL: show a reassuring card and exit early (unless dev mode wants full output)
  const isNonAlert = result.level === RISK_LEVEL.SAFE || result.level === RISK_LEVEL.EDUCATIONAL;
  if (isNonAlert && !isDeveloperMode()) {
    const safeCard = document.getElementById("safe-result-card");
    const safeMsg  = safeCard?.querySelector(".safe-result-message");
    if (safeCard) {
      if (result.level === RISK_LEVEL.EDUCATIONAL) {
        if (safeMsg) safeMsg.textContent = "This appears to be a fraud awareness message. No scam demand was detected.";
        safeCard.className = "safe-result-card level-educational";
      } else {
        if (safeMsg) safeMsg.textContent = "This call looks safe. No scam patterns were found.";
        safeCard.className = "safe-result-card";
      }
      safeCard.classList.remove("hidden");
    }
    document.getElementById("scam-alert-card")?.classList.add("hidden");
    document.getElementById("action-recommendation")?.classList.add("hidden");
    document.getElementById("view-report-btn")?.classList.add("hidden");
    document.getElementById("trusted-caller-alert")?.classList.add("hidden");
    resultsSection.classList.remove("hidden");
    return;
  }

  resultsSection.classList.remove("hidden");

  // ── E1. Scam Alert Card ──────────────────────────────────────────────────
  const alertCard  = document.getElementById("scam-alert-card");
  const alertEmoji = document.getElementById("scam-alert-emoji");
  const alertTitle = document.getElementById("scam-alert-title");
  const alertMsg   = document.getElementById("scam-alert-message");

  const showCard = [RISK_LEVEL.CAUTION, RISK_LEVEL.SUSPICIOUS, RISK_LEVEL.HIGH_RISK].includes(result.level);

  if (alertCard) {
    alertCard.classList.toggle("hidden", !showCard);
    if (showCard) {
      alertCard.className = `scam-alert-card level-${result.level.toLowerCase().replace(/\s/g, "-")}`;
      if (alertEmoji) alertEmoji.textContent = levelEmoji(result.level);
      if (alertTitle) alertTitle.textContent = result.level;
      if (alertMsg)   alertMsg.textContent   = result.summary;
    }
  }

  // ── E2. Action Recommendation ─────────────────────────────────────────────
  const actionEl    = document.getElementById("action-recommendation");
  const actionText  = document.getElementById("action-recommendation-text");
  if (actionEl) {
    actionEl.classList.toggle("hidden", !showCard);
    if (actionText) actionText.textContent = result.recommendations[0] || "";
  }

  // ── Safety Pause Card ─────────────────────────────────────────────────────
  // Core behavior-change intervention. Visible to all users when risk is elevated.
  if (showCard) {
    renderSafePauseCard(result.level);
  }

  // ── E3. View Report Button ────────────────────────────────────────────────
  document.getElementById("view-report-btn")?.classList.toggle("hidden", !showCard);

  // ── E4. Trusted Caller Alert ──────────────────────────────────────────────
  const trustedAlertEl   = document.getElementById("trusted-caller-alert");
  const trustedAlertText = document.getElementById("trusted-caller-alert-text");
  const isTrustedCaller  = callState.matchedContact &&
    getCallerTrustStatus(callState.matchedContact, getProtectionLevel()) === TRUST_STATUS.TRUSTED;

  if (trustedAlertEl) {
    const show = isTrustedCaller && result.level !== RISK_LEVEL.SAFE;
    trustedAlertEl.classList.toggle("hidden", !show);
    if (show && trustedAlertText) {
      trustedAlertText.textContent =
        ` This call is from ${callState.matchedContact.name}, who is on your contact list — but the call content matches known scam patterns. This may be a spoofed number. Do not act on requests in this call without verifying.`;
    }
  }

  // ── E4b. High-Risk Explainer ──────────────────────────────────────────────
  // Plain-language detail card for HIGH RISK results, visible to all users
  // (not gated by Developer Mode).
  renderHighRiskExplainer(result);

  // ── Dev Mode panels ───────────────────────────────────────────────────────
  if (isDeveloperMode()) {
    renderDevPanels(result);
  }
}

/**
 * renderHighRiskExplainer — plain-language detail card for HIGH RISK results.
 *
 * Surfaces data the engine already computes (score, matched categories,
 * CATEGORY_EXPLANATIONS, full recommendations array) directly to all users —
 * not just Developer Mode. Presentation only: no detection logic, scoring,
 * categories, or thresholds are changed by this function.
 *
 * Hidden for every level except HIGH RISK.
 */
function renderHighRiskExplainer(result) {
  const section = document.getElementById("high-risk-explainer");
  if (!section) return;

  const show = result.level === RISK_LEVEL.HIGH_RISK;
  section.classList.toggle("hidden", !show);
  if (!show) return;

  // 1. Risk score
  const scoreEl = document.getElementById("high-risk-score-value");
  if (scoreEl) scoreEl.textContent = result.score;

  // 2. Detected categories as badges -- only categories that actively
  //    contributed to this result ("armed"). A category whose only mention
  //    was negated/protective ("never share your code") is not an active
  //    detection and should not appear as a badge.
  const badgesList = document.getElementById("high-risk-category-badges");
  if (badgesList) {
    badgesList.innerHTML = result.armedCategories
      .map((c) => `<li class="high-risk-badge">${c.label}</li>`)
      .join("");
  }

  // 3. Why this was flagged — every ARMED category plus its plain-language
  //    explanation (same CATEGORY_EXPLANATIONS data already used in the
  //    Developer Mode "human explanations" panel), followed by any
  //    unarmed/protective-context mentions so the user understands those
  //    topics came up but were not counted against the call.
  const whyList = document.getElementById("high-risk-why-list");
  if (whyList) {
    const armedItems = result.armedCategories.map((c) => {
      const explanation = CATEGORY_EXPLANATIONS[c.id];
      return explanation
        ? `<li><strong>${c.label}:</strong> ${explanation}</li>`
        : `<li><strong>${c.label}</strong></li>`;
    });
    const protectiveItems = result.unarmedCategories.map(
      (c) => `<li><strong>${c.label}:</strong> Mentioned in a protective/warning context — not counted as active risk.</li>`
    );
    whyList.innerHTML = armedItems.concat(protectiveItems).join("");
  }

  // 4. What the caller may be trying to do — derived from the category that
  //    triggered the HIGH RISK override (highRiskOverrideReason), falling
  //    back to the top ARMED category if no single override fired. Hidden
  //    entirely if no explanation text exists for that category (existing
  //    data must support it, per scope).
  const intentBlock = document.getElementById("high-risk-intent-block");
  const intentText  = document.getElementById("high-risk-intent-text");
  if (intentBlock && intentText) {
    const primaryCategory =
      result.matchedCategories.find((c) => c.label === result.highRiskOverrideReason) ||
      result.armedCategories[0] ||
      null;
    const explanation = primaryCategory ? CATEGORY_EXPLANATIONS[primaryCategory.id] : null;
    if (primaryCategory && explanation) {
      intentText.textContent = `${primaryCategory.label}: ${explanation}`;
      intentBlock.classList.remove("hidden");
    } else {
      intentBlock.classList.add("hidden");
    }
  }

  // 5. Full recommended actions, including Safety Pause guidance.
  //    result.recommendations already contains the Safety Pause lines
  //    appended by buildRecommendations() — this renders the full array,
  //    not just recommendations[0] (which #action-recommendation shows).
  const actionsList = document.getElementById("high-risk-actions-list");
  if (actionsList) {
    actionsList.innerHTML = result.recommendations
      .map((r) => `<li>${r}</li>`)
      .join("");
  }

  // 6. Trusted Contact / "Call [Name]" action: already rendered above by
  //    renderSafePauseCard() for every CAUTION/SUSPICIOUS/HIGH RISK result
  //    (#safety-pause-contact-btn shows "Call {contact.name}" with a tel:
  //    link when getPrimaryTrustedContact() returns a contact). Not
  //    duplicated here.
}

function renderDevPanels(result) {
  // AI Summary
  const summaryEl = document.getElementById("ai-summary-text");
  if (summaryEl) summaryEl.textContent = result.summary;

  // Explainable summary -- driven by ARMED categories only (the ones that
  // actually contributed to the verdict). If every match was negated yet the
  // level is still non-SAFE (only possible via cumulative score, an edge
  // case not currently reachable in practice), fall back to all matched
  // categories rather than rendering an empty "...because  were detected."
  // sentence. Any unarmed/protective mentions are appended as a reassuring
  // second sentence.
  const explainEl = document.getElementById("explainable-summary");
  if (explainEl) {
    if (result.level === RISK_LEVEL.SAFE) {
      explainEl.textContent = "This call appears SAFE because no scam indicators were found in the transcript.";
    } else {
      const primary = result.armedCategories.length > 0 ? result.armedCategories : result.matchedCategories;
      let text = `This call was classified as ${result.level} because ${primary.map((c) => c.label).join(", ")} ${primary.length === 1 ? "was" : "were"} detected.`;
      if (result.armedCategories.length > 0 && result.unarmedCategories.length > 0) {
        text += ` ${result.unarmedCategories.map((c) => c.label).join(", ")} ${result.unarmedCategories.length === 1 ? "was" : "were"} also mentioned, but in a protective/warning context and not counted as active risk.`;
      }
      explainEl.textContent = text;
    }
  }

  // Detailed explanation
  const explanationEl = document.getElementById("detailed-explanation-text");
  if (explanationEl) explanationEl.textContent = result.summary;

  // Human explanations -- only for categories that actively contributed
  // (armed). A category mentioned only in a protective/warning context
  // shouldn't have its "why this is dangerous" explanation displayed
  // alongside the real reasons for this result.
  const humanListEl = document.getElementById("human-explanations-list");
  const humanWrap   = document.getElementById("human-explanations");
  if (humanListEl && humanWrap) {
    humanListEl.innerHTML = "";
    const explanations = result.armedCategories
      .filter((c) => CATEGORY_EXPLANATIONS[c.id])
      .map((c) => CATEGORY_EXPLANATIONS[c.id]);

    if (explanations.length > 0) {
      humanWrap.classList.remove("hidden");
      explanations.forEach((exp) => {
        const p = document.createElement("p");
        p.textContent = exp;
        humanListEl.appendChild(p);
      });
    } else {
      humanWrap.classList.add("hidden");
    }
  }

  // Relationship context
  const relCard    = document.getElementById("relationship-context-card");
  const relSummary = document.getElementById("relationship-context-summary");
  const relList    = document.getElementById("relationship-context-list");
  if (relCard) {
    const hasRelationship = result.relationshipMatches.length > 0;
    relCard.classList.toggle("hidden", !hasRelationship);
    if (hasRelationship && relSummary && relList) {
      relSummary.textContent = "This call used family relationship language, which is a common emotional manipulation tactic.";
      relList.innerHTML = result.relationshipMatches
        .map((p) => `<li>${p}</li>`).join("");
    }
  }

  // Score ring
  const ring = document.getElementById("risk-score-ring");
  const scoreEl = document.getElementById("risk-score");
  if (ring) {
    ring.style.setProperty("--score-pct", result.score);
    ring.setAttribute("aria-valuenow", result.score);
    ring.className = `risk-score-ring level-${cssLevelClass(result.level)}`;
    if (scoreEl) scoreEl.textContent = result.score;
  }

  // Confidence
  const fill  = document.getElementById("confidence-fill");
  const val   = document.getElementById("confidence-value");
  const disp  = document.getElementById("confidence-display");
  if (fill) {
    fill.style.width = `${result.confidence}%`;
    fill.className   = `confidence-fill level-${cssLevelClass(result.level)}`;
  }
  if (val)  val.textContent = `${result.confidence}%`;
  if (disp) disp.setAttribute("aria-valuenow", result.confidence);

  // Risk level badge
  const badgeEl = document.getElementById("risk-level-badge");
  if (badgeEl) {
    badgeEl.textContent = result.level;
    badgeEl.className   = `risk-level-badge risk-level-${cssLevelClass(result.level)}`;
  }

  // Classification helper
  const helperEl = document.getElementById("classification-helper");
  if (helperEl) {
    helperEl.textContent = result.highRiskOverrideReason
      ? `Escalated: ${result.highRiskOverrideReason} detected`
      : `Score: ${result.score} / 100`;
  }

  // Manipulation tactics
  renderListCard("manipulation-tactics-card", "manipulation-tactics-list",
    result.tactics, (t) => t);

  // Risk factors
  renderListCard("risk-factors-card", "risk-factors-list",
    result.riskFactors, (f) => f);

  // Protective factors
  renderListCard("protective-factors-card", "protective-factors-list",
    result.protectiveFactors, (f) => f);

  // Points added
  renderListCard("points-added-card", "points-added-list",
    result.pointsAdded, (p) => `+${p.points} — "${p.phrase}" (${p.category})`);

  // Points removed
  renderListCard("points-removed-card", "points-removed-list",
    result.pointsRemoved, (p) => `${p.points} — ${p.label}`);

  // Scam categories
  renderListCard("scam-categories-card", "scam-categories-list",
    result.matchedCategories, (c) => `${c.group}: ${c.label}`);

  // Matched phrases
  const allPhrases = result.matchedCategories.flatMap((c) => c.matchedPhrases);
  renderListCard("matched-phrases-card", "matched-phrases-list",
    allPhrases, (p) => `"${p}"`);

  // Recommended actions
  renderListCard("recommended-actions-card", "recommended-actions-list",
    result.recommendations, (r) => r);

  // Warning card
  const warnCard = document.getElementById("warning-card");
  const warnText = document.getElementById("warning-text");
  if (warnCard) {
    const showWarn = result.level !== RISK_LEVEL.SAFE && result.level !== RISK_LEVEL.EDUCATIONAL;
    warnCard.classList.toggle("hidden", !showWarn);
    if (showWarn && warnText) warnText.textContent = result.recommendations[0] || "";
  }

  // Identity theft warning -- only for ARMED matches. A credential category
  // mentioned only in a protective warning ("never share your password")
  // should not trigger this.
  const idWarn = document.getElementById("user-id-warning");
  if (idWarn) {
    const hasCred = result.armedCategories.some((c) =>
      ["SSN_REQUEST", "PERSONAL_INFO_HARVEST", "ACCOUNT_CREDENTIALS"].includes(c.id)
    );
    idWarn.classList.toggle("hidden", !hasCred);
  }

  // Trusted contact action panel
  const level = getProtectionLevel();
  const panel = document.getElementById("trusted-contact-action-panel");
  if (panel) {
    const show = level !== PROTECTION_LEVEL.NORMAL &&
      [RISK_LEVEL.SUSPICIOUS, RISK_LEVEL.HIGH_RISK].includes(result.level);
    panel.classList.toggle("hidden", !show);
  }

  // Guardian report sharing
  const sharePanel = document.getElementById("guardian-report-sharing");
  if (sharePanel) {
    const show = level !== PROTECTION_LEVEL.NORMAL &&
      result.level !== RISK_LEVEL.SAFE;
    sharePanel.classList.toggle("hidden", !show);
  }

  // Debug panel
  const debugContent = document.getElementById("debug-panel-content");
  if (debugContent) {
    debugContent.textContent = JSON.stringify(
      { level: result.level, score: result.score, confidence: result.confidence,
        categories: result.matchedCategories.map((c) => c.id),
        pointsAdded: result.pointsAdded, pointsRemoved: result.pointsRemoved,
        highRiskOverride: result.highRiskOverrideReason },
      null, 2
    );
  }

  document.getElementById("debug-panel")?.classList.remove("hidden");
}

function renderListCard(cardId, listId, items, textFn) {
  const card = document.getElementById(cardId);
  const list = document.getElementById(listId);
  if (!card || !list) return;
  card.classList.toggle("hidden", items.length === 0);
  if (items.length > 0) {
    list.innerHTML = items.map((item) => `<li>${textFn(item)}</li>`).join("");
  }
}

function resetResults() {
  const transcriptEl = document.getElementById("transcript");
  if (transcriptEl) transcriptEl.value = "";

  document.getElementById("results")?.classList.add("hidden");
  document.getElementById("live-emergency-banner")?.classList.add("hidden");
  document.getElementById("debug-panel")?.classList.add("hidden");
  callState.lastResult = null;

  announcePolite("Transcript cleared.");
}

function levelEmoji(level) {
  const map = {
    [RISK_LEVEL.SAFE]:        "✅",
    [RISK_LEVEL.EDUCATIONAL]: "ℹ️",
    [RISK_LEVEL.CAUTION]:     "⚠️",
    [RISK_LEVEL.SUSPICIOUS]:  "🚨",
    [RISK_LEVEL.HIGH_RISK]:   "🛑",
  };
  return map[level] || "❓";
}

function cssLevelClass(level) {
  return level.toLowerCase().replace(/\s+/g, "-");
}


// ============================================================================
// 10. UI — CONTACTS MANAGER
// ============================================================================

function renderTrustedContacts() {
  const list    = document.getElementById("trusted-contacts-list");
  if (!list) return;
  const contacts = loadTrustedContacts();
  const level    = getProtectionLevel();
  list.innerHTML = "";

  if (contacts.length === 0) {
    list.innerHTML = `<li class="history-empty-state">No trusted contacts yet. Add one above.</li>`;
    return;
  }

  contacts.forEach((contact) => {
    const badge     = getTrustBadge(contact, level);
    const badgeClass= getTrustBadgeClass(badge);
    const trustStatus = getCallerTrustStatus(contact, level);

    const li = document.createElement("li");
    li.className = "contact-card";
    li.innerHTML = `
      <div class="contact-card-header">
        <div class="contact-card-identity">
          <p class="contact-card-name">${escHtml(contact.name)}</p>
          <p class="contact-card-phone">${formatPhone(contact.phone)}</p>
          ${contact.relationship ? `<p class="contact-card-relationship">${escHtml(contact.relationship)}</p>` : ""}
        </div>
        <div class="contact-card-actions">
          <span class="trust-badge ${badgeClass}">${escHtml(badge)}</span>
          <button type="button" class="btn-contact-edit" data-id="${contact.id}" aria-label="Edit ${escHtml(contact.name)}">Edit</button>
          <button type="button" class="btn-contact-remove" data-id="${contact.id}" aria-label="Remove ${escHtml(contact.name)}">Remove</button>
        </div>
      </div>
      ${trustStatus === TRUST_STATUS.OBSERVATION && level === PROTECTION_LEVEL.SENIOR
        ? `<p class="contact-observation-notice">Observation period: ${OBSERVATION_WINDOW_DAYS - getDaysSince(contact.addedAt)} day(s) remaining. Full monitoring active during calls.</p>`
        : ""}
      ${level === PROTECTION_LEVEL.GUARDIAN && !contact.guardianApproved
        ? `<div class="contact-guardian-notice">
             <span>Requires Guardian approval before trusted calls.</span>
             <button type="button" class="btn-guardian-approve" data-id="${contact.id}">Approve for Guardian Mode</button>
           </div>`
        : ""}
    `;
    list.appendChild(li);
  });
}

function handleContactFormSubmit(e) {
  e.preventDefault();
  const nameEl  = document.getElementById("contact-name-input");
  const phoneEl = document.getElementById("contact-phone-input");
  const relEl   = document.getElementById("contact-relationship-input");
  const feedbackEl = document.getElementById("trusted-contact-form-feedback");

  const name  = nameEl?.value.trim()  || "";
  const phone = phoneEl?.value.trim() || "";
  const rel   = relEl?.value.trim()   || "";

  if (!name || !phone) {
    showFormFeedback(feedbackEl, "Name and phone number are required.");
    return;
  }

  if (editingContactId) {
    updateContact(editingContactId, { name, phone, relationship: rel });
    cancelContactEdit();
  } else {
    addContact({ name, phone, relationship: rel });
  }

  nameEl.value  = "";
  phoneEl.value = "";
  if (relEl) relEl.value = "";
  clearFormFeedback(feedbackEl);
  renderTrustedContacts();
}

function startContactEdit(id) {
  const contacts = loadTrustedContacts();
  const contact  = contacts.find((c) => c.id === id);
  if (!contact) return;

  editingContactId = id;

  const nameEl  = document.getElementById("contact-name-input");
  const phoneEl = document.getElementById("contact-phone-input");
  const relEl   = document.getElementById("contact-relationship-input");
  const submitBtn = document.getElementById("contact-submit-btn");
  const cancelBtn = document.getElementById("contact-cancel-edit-btn");

  if (nameEl)  nameEl.value  = contact.name;
  if (phoneEl) phoneEl.value = formatPhone(contact.phone);
  if (relEl)   relEl.value   = contact.relationship;
  if (submitBtn) submitBtn.textContent = t("contacts.form.save");
  cancelBtn?.classList.remove("hidden");
  nameEl?.focus();
}

function cancelContactEdit() {
  editingContactId = null;
  const submitBtn = document.getElementById("contact-submit-btn");
  const cancelBtn = document.getElementById("contact-cancel-edit-btn");
  if (submitBtn) submitBtn.textContent = t("contacts.form.add");
  cancelBtn?.classList.add("hidden");
}


// ============================================================================
// 11. UI — GUARDIAN CONTACTS
// ============================================================================

function renderGuardianContacts() {
  const list = document.getElementById("guardian-contacts-list");
  if (!list) return;
  const contacts = loadGuardianContacts();
  list.innerHTML = "";

  if (contacts.length === 0) {
    list.innerHTML = `<li class="history-empty-state">No Guardian contacts yet. Add up to ${MAX_GUARDIAN_CONTACTS}.</li>`;
    return;
  }

  contacts.forEach((c) => {
    const li = document.createElement("li");
    li.className = "guardian-contact-card";
    li.innerHTML = `
      <div class="guardian-contact-card-identity">
        <p class="guardian-contact-card-name">${escHtml(c.name)}</p>
        <p class="guardian-contact-card-phone">${formatPhone(c.phone)}</p>
      </div>
      <button type="button" class="btn-contact-remove" data-guardian-id="${c.id}" aria-label="Remove ${escHtml(c.name)}">Remove</button>
    `;
    list.appendChild(li);
  });

  // Show/hide add button based on limit
  const submitBtn = document.getElementById("guardian-contact-submit-btn");
  if (submitBtn) {
    submitBtn.disabled = contacts.length >= MAX_GUARDIAN_CONTACTS;
  }
}

function handleGuardianContactFormSubmit(e) {
  e.preventDefault();
  const nameEl     = document.getElementById("guardian-contact-name");
  const phoneEl    = document.getElementById("guardian-contact-phone");
  const feedbackEl = document.getElementById("guardian-contact-form-feedback");

  const name  = nameEl?.value.trim()  || "";
  const phone = phoneEl?.value.trim() || "";

  if (!name || !phone) {
    showFormFeedback(feedbackEl, "Name and phone number are required.");
    return;
  }

  const added = addGuardianContact({ name, phone });
  if (!added) {
    showFormFeedback(feedbackEl, `Maximum ${MAX_GUARDIAN_CONTACTS} Guardian contacts allowed.`);
    return;
  }

  if (nameEl)  nameEl.value  = "";
  if (phoneEl) phoneEl.value = "";
  clearFormFeedback(feedbackEl);
  renderGuardianContacts();
}

function simulateGuardianAlert(result) {
  const contacts = loadGuardianContacts();
  if (contacts.length === 0) return;

  const logEl   = document.getElementById("guardian-alert-log");
  const logList = document.getElementById("guardian-alert-log-list");
  if (!logEl || !logList) return;

  logEl.classList.remove("hidden");

  const time = new Date().toLocaleTimeString(activeLanguage, { hour: "2-digit", minute: "2-digit" });
  contacts.forEach((c) => {
    const li = document.createElement("li");
    li.className = "guardian-alert-log-entry";
    li.textContent = `${time} — ${result.level} detected. Remember to call ${c.name}.`;
    logList.insertBefore(li, logList.firstChild);
  });
}


// ============================================================================
// 12. UI — HISTORY
// ============================================================================

function renderHistory() {
  const listEl = document.getElementById("analysis-history-list");
  const clearBtn = document.getElementById("clear-history-btn");
  if (!listEl) return;

  const history = loadHistory();
  listEl.innerHTML = "";

  if (history.length === 0) {
    listEl.innerHTML = `<p class="history-empty-state">${t("history.empty")}</p>`;
    clearBtn?.classList.add("hidden");
    return;
  }

  clearBtn?.classList.remove("hidden");

  history.forEach((entry) => {
    const div = document.createElement("div");
    div.className = "history-entry";

    const levelClass = `history-level-${cssLevelClass(entry.level)}`;
    const time = new Date(entry.timestamp).toLocaleString(activeLanguage, {
      month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"
    });

    div.innerHTML = `
      <span class="history-entry-time">${time}</span>
      <span class="history-entry-level ${levelClass}">${entry.level}</span>
      <span class="history-entry-categories">${entry.categories.join(", ") || "—"}</span>
    `;
    listEl.appendChild(div);
  });
}


// ============================================================================
// 13. UI — SETTINGS
// ============================================================================

function initSettings() {
  const settings = loadSettings();

  // Protected user name
  const nameEl = document.getElementById("protected-user-name");
  if (nameEl) {
    nameEl.value = settings.protectedName || "";
    nameEl.addEventListener("input", () => {
      saveSettings({ protectedName: nameEl.value.trim() });
      renderProtectedUserDisplay();
    });
  }

  // Language
  const langEl = document.getElementById("language-select");
  if (langEl) {
    langEl.value = settings.language || "en-US";
    langEl.addEventListener("change", () => {
      activeLanguage = langEl.value;
      saveSettings({ language: langEl.value });
      applyI18n();
      renderProtectionMode();
      renderHistory();
    });
  }

  // Auto-unknown protection
  const autoEl = document.getElementById("auto-unknown-protection");
  if (autoEl) {
    autoEl.checked = settings.autoUnknownProtection !== false;
    autoEl.addEventListener("change", () => {
      saveSettings({ autoUnknownProtection: autoEl.checked });
    });
  }

}

function renderProtectedUserDisplay() {
  const settings = loadSettings();
  const displayEl = document.getElementById("protected-user-display");
  if (!displayEl) return;
  displayEl.textContent = settings.protectedName
    ? `${t("protecting.label")} ${settings.protectedName}`
    : "";
}


// ============================================================================
// 14. MODALS
// ============================================================================

function showModal(id) {
  const modal = document.getElementById(id);
  if (!modal) return;
  modal.classList.remove("hidden");
  // Focus first button inside
  const firstBtn = modal.querySelector("button");
  firstBtn?.focus();
}

function hideModal(id) {
  document.getElementById(id)?.classList.add("hidden");
}

function showStopAlert(result) {
  showModal("stop-alert");
  announceAssertive(t("stop-alert.title") + ". " + t("stop-alert.subtitle"));

  // Simulate guardian alert if applicable
  const level = getProtectionLevel();
  if (level !== PROTECTION_LEVEL.NORMAL) {
    simulateGuardianAlert(result);
  }
}

function showSuspiciousWarning(result) {
  const body = document.getElementById("suspicious-warning-body");
  if (body) {
    body.textContent = result.summary;
  }
  showModal("suspicious-warning-modal");
}

function showCallEndedModal() {
  // Personalize "Call a Trusted Person" button with the contact's real name
  const contactBtn = document.getElementById("call-ended-contact-btn");
  if (contactBtn) {
    const contact = getPrimaryTrustedContact();
    contactBtn.textContent = contact ? `Call ${contact.name}` : t("call-ended.contact-trusted");
  }

  // Safety Pause reminder when risk was elevated
  const statusEl = document.getElementById("call-ended-status");
  if (statusEl && callState.lastResult) {
    const r = callState.lastResult;
    const elevated = [RISK_LEVEL.CAUTION, RISK_LEVEL.SUSPICIOUS, RISK_LEVEL.HIGH_RISK].includes(r.level);
    if (elevated) {
      statusEl.textContent =
        "Safety Pause: Before taking any action from that call — wait 24 hours and talk to someone you trust.";
      statusEl.classList.remove("hidden");
    } else {
      statusEl.classList.add("hidden");
    }
  }
  showModal("call-ended-modal");
}

function showAlertReportModal(result) {
  const r       = result || callState.lastResult;
  const content = document.getElementById("alert-report-content");
  if (!content || !r) return;

  content.innerHTML = `
    <p><strong>Risk Level:</strong> ${r.level}</p>
    <p><strong>Score:</strong> ${r.score} / 100</p>
    <p><strong>Time:</strong> ${new Date().toLocaleString(activeLanguage)}</p>
    ${r.armedCategories.length > 0
      ? `<p><strong>Categories Detected:</strong></p><ul>${r.armedCategories.map((c) => `<li>${c.label}</li>`).join("")}</ul>`
      : "<p>No scam categories detected.</p>"}
    ${r.unarmedCategories.length > 0
      ? `<p><strong>Also Mentioned:</strong></p><ul>${r.unarmedCategories.map((c) => `<li>${c.label} — Mentioned in a protective/warning context, not counted as active risk.</li>`).join("")}</ul>`
      : ""}
    <p><strong>Summary:</strong> ${r.summary}</p>
    <p><strong>Recommendation:</strong> ${r.recommendations[0] || "—"}</p>
    <p style="margin-top:1rem;font-size:0.8125rem;color:#64748B;">This report contains no call transcript or audio. It includes only the detection result and categories.</p>
  `;

  showModal("alert-report-modal");
}

// showSyncModal() removed — "Sync from Phone" was a dead-end promise.
// Button and modal HTML also removed. Re-introduce when real OS contact access exists (v3).

function showTrustedContactModal(title, body) {
  const titleEl = document.getElementById("trusted-contact-modal-title");
  const bodyEl  = document.getElementById("trusted-contact-modal-body");
  if (titleEl) titleEl.textContent = title;
  if (bodyEl)  bodyEl.textContent  = body;
  showModal("trusted-contact-modal");
}


// ============================================================================
// 15. SPEECH (live transcription)
// ============================================================================

function startListening() {
  const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!SpeechRecognition) {
    showInlineError("Speech recognition is not supported in this browser. Please use Chrome or Edge.", null);
    return;
  }

  // Mic consent gate
  const micConsentGiven = localStorage.getItem(STORAGE.MIC_CONSENT) === "true";
  if (!micConsentGiven) {
    document.getElementById("speech-disclosure")?.classList.remove("hidden");
    return;
  }

  speechRecognition = new SpeechRecognition();
  speechRecognition.continuous    = true;
  speechRecognition.interimResults = true;
  speechRecognition.lang           = activeLanguage;

  speechRecognition.onresult = (event) => {
    const transcriptEl = document.getElementById("transcript");
    if (!transcriptEl) return;
    let transcript = "";
    for (let i = 0; i < event.results.length; i++) {
      transcript += event.results[i][0].transcript;
    }
    transcriptEl.value = transcript;
  };

  speechRecognition.onend = () => {
    if (isListening) speechRecognition.start(); // auto-restart if still meant to be on
  };

  speechRecognition.onerror = () => stopListening();

  speechRecognition.start();
  isListening = true;

  document.getElementById("start-listening-btn")?.setAttribute("disabled", "");
  document.getElementById("stop-listening-btn")?.removeAttribute("disabled");
  document.getElementById("listening-status")?.classList.remove("hidden");

  // Start automatic periodic analysis (guard against double-start).
  if (!callState.liveAnalysisTimer) {
    callState.liveAnalysisTimer = setInterval(runLiveAnalysis, LIVE_ANALYSIS_INTERVAL_MS);
  }
}

function stopListening() {
  isListening = false;
  if (speechRecognition) {
    speechRecognition.onend = null;
    speechRecognition.stop();
    speechRecognition = null;
  }

  // Stop automatic periodic analysis.
  if (callState.liveAnalysisTimer) {
    clearInterval(callState.liveAnalysisTimer);
    callState.liveAnalysisTimer = null;
  }

  document.getElementById("start-listening-btn")?.removeAttribute("disabled");
  document.getElementById("stop-listening-btn")?.setAttribute("disabled", "");
  document.getElementById("listening-status")?.classList.add("hidden");
}

function grantMicConsent() {
  localStorage.setItem(STORAGE.MIC_CONSENT, "true");
  document.getElementById("speech-disclosure")?.classList.add("hidden");
  startListening();
}


// ============================================================================
// ACCESSIBILITY UTILITIES
// ============================================================================

function announcePolite(msg) {
  const el = document.getElementById("sr-polite");
  if (!el) return;
  el.textContent = "";
  requestAnimationFrame(() => { el.textContent = msg; });
}

function announceAssertive(msg) {
  const el = document.getElementById("sr-assertive");
  if (!el) return;
  el.textContent = "";
  requestAnimationFrame(() => { el.textContent = msg; });
}

function showInlineError(msg, inputId) {
  if (inputId) {
    document.getElementById(inputId)?.focus();
  }
  announceAssertive(msg);
  // Simple alert fallback — in production, inline error UI per field
  console.warn("FGA:", msg);
}

function showFormFeedback(el, msg) {
  if (!el) return;
  el.textContent = msg;
  el.classList.remove("hidden");
}

function clearFormFeedback(el) {
  if (!el) return;
  el.textContent = "";
  el.classList.add("hidden");
}

function escHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatPhone(digits) {
  const d = String(digits).replace(/\D/g, "");
  if (d.length === 10) return `(${d.slice(0,3)}) ${d.slice(3,6)}-${d.slice(6)}`;
  if (d.length === 11 && d[0] === "1") return `+1 (${d.slice(1,4)}) ${d.slice(4,7)}-${d.slice(7)}`;
  return digits;
}


// ============================================================================
// 16. EVENT HANDLERS
// ============================================================================

function attachEventHandlers() {

  // ── Protection mode buttons ─────────────────────────────────────────────
  ["normal", "senior", "guardian"].forEach((level) => {
    document.getElementById(`mode-btn-${level}`)?.addEventListener("click", () => {
      setAndRenderProtectionMode(level);
    });
  });

  // ── Caller screening ────────────────────────────────────────────────────
  document.getElementById("screen-caller-btn")?.addEventListener("click", screenCaller);
  document.getElementById("answer-guardian-btn")?.addEventListener("click", handleAnswerGuardian);
  document.getElementById("answer-normal-btn")?.addEventListener("click", handleAnswerNormal);
  document.getElementById("hang-up-btn")?.addEventListener("click", handleHangUp);

  // Screen on Enter in phone input
  document.getElementById("caller-phone")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") screenCaller();
  });

  // ── Live listening ──────────────────────────────────────────────────────
  document.getElementById("start-listening-btn")?.addEventListener("click", startListening);
  document.getElementById("stop-listening-btn")?.addEventListener("click",  stopListening);
  document.getElementById("accept-microphone-btn")?.addEventListener("click", grantMicConsent);

  // ── Transcript ──────────────────────────────────────────────────────────
  document.getElementById("analyze-btn")?.addEventListener("click", runAnalysis);
  document.getElementById("reset-transcript-btn")?.addEventListener("click", resetResults);

  // ── View report ─────────────────────────────────────────────────────────
  document.getElementById("view-report-btn")?.addEventListener("click", () => showAlertReportModal());

  // ── Trusted contacts form ───────────────────────────────────────────────
  document.getElementById("trusted-contact-form")?.addEventListener("submit", handleContactFormSubmit);
  document.getElementById("contact-cancel-edit-btn")?.addEventListener("click", () => {
    cancelContactEdit();
    document.getElementById("contact-name-input")?.focus();
  });

  // ── Guardian contacts form ──────────────────────────────────────────────
  document.getElementById("guardian-contact-form")?.addEventListener("submit", handleGuardianContactFormSubmit);

  // ── History clear ───────────────────────────────────────────────────────
  document.getElementById("clear-history-btn")?.addEventListener("click", () => {
    clearHistory();
    renderHistory();
    announcePolite("History cleared.");
  });

  // ── Delegated: contact edit, remove, approve ────────────────────────────
  document.getElementById("trusted-contacts-list")?.addEventListener("click", (e) => {
    const target = e.target;
    const editId    = target.closest("[data-id]")?.dataset.id;
    const removeBtn = target.classList.contains("btn-contact-remove");
    const editBtn   = target.classList.contains("btn-contact-edit");
    const approveBtn = target.classList.contains("btn-guardian-approve");

    if (editBtn && editId)    startContactEdit(editId);
    if (approveBtn && editId) {
      approveForGuardianMode(editId);
      renderTrustedContacts();
      announcePolite("Contact approved for Guardian Mode.");
    }
    if (removeBtn && editId) {
      if (confirm("Remove this contact from your trusted list?")) {
        deleteContact(editId);
        renderTrustedContacts();
      }
    }
  });

  // ── Delegated: guardian contact remove ─────────────────────────────────
  document.getElementById("guardian-contacts-list")?.addEventListener("click", (e) => {
    const gId = e.target.dataset.guardianId;
    if (gId && e.target.classList.contains("btn-contact-remove")) {
      deleteGuardianContact(gId);
      renderGuardianContacts();
    }
  });

  // ── Trusted contact action panel ────────────────────────────────────────
  document.getElementById("call-trusted-contact-btn")?.addEventListener("click", () => {
    const contact = getPrimaryTrustedContact();
    if (contact?.phone) {
      window.location.href = `tel:${contact.phone}`;
    } else {
      document.getElementById("contacts-section")?.scrollIntoView({ behavior: "smooth" });
      announcePolite("Add a trusted contact so you can call them in one tap during a suspicious call.");
    }
  });

  document.getElementById("send-warning-btn")?.addEventListener("click", () => {
    const contact = getPrimaryTrustedContact();
    if (contact?.phone) {
      window.location.href = `tel:${contact.phone}`;
    } else {
      document.getElementById("contacts-section")?.scrollIntoView({ behavior: "smooth" });
      announcePolite("Add a trusted contact so you can reach them quickly.");
    }
  });

  document.getElementById("share-guardian-report-btn")?.addEventListener("click", () => {
    const contact = getPrimaryTrustedContact();
    if (contact?.phone) {
      window.location.href = `tel:${contact.phone}`;
    } else {
      document.getElementById("contacts-section")?.scrollIntoView({ behavior: "smooth" });
      announcePolite("Add a trusted contact so you can reach them quickly.");
    }
  });

  // ── Stop Alert modal ────────────────────────────────────────────────────
  document.getElementById("stop-alert-hangup-btn")?.addEventListener("click", () => {
    hideModal("stop-alert");
    handleHangUp();
    resetResults();
  });

  document.getElementById("stop-alert-continue-btn")?.addEventListener("click", () => {
    hideModal("stop-alert");
    // "Continue the Call" — the call keeps going. Family Guardian has already
    // been notified (see showStopAlert); View Details and Call a Trusted Person
    // remain available from the Call Ended screen once the call wraps up.
    //
    // Visible confirmation for sighted users, not just a screen-reader
    // announcement: #continue-call-status is a normal on-screen status line
    // (role="status" aria-live="polite"), so setting its text both shows it
    // and announces it. Clear-then-rAF mirrors announcePolite()'s pattern so
    // the message re-announces even if this is shown more than once.
    const status = document.getElementById("continue-call-status");
    if (status) {
      status.textContent = "";
      status.classList.remove("hidden");
      requestAnimationFrame(() => {
        status.textContent = t("stop-alert.continue-status");
      });
    }
  });

  // ── Suspicious warning modal ────────────────────────────────────────────
  document.getElementById("suspicious-hangup-btn")?.addEventListener("click", () => {
    hideModal("suspicious-warning-modal");
    handleHangUp();
  });

  document.getElementById("suspicious-continue-btn")?.addEventListener("click", () => {
    hideModal("suspicious-warning-modal");
    // "I understand the risk" — announce so the user knows the warning was registered,
    // not silently dismissed.
    announcePolite("Warning noted. Family Guardian is still monitoring this call.");
  });

  // Backdrop tap intentionally disabled: tapping outside a scam warning should
  // not silently dismiss it. The user must make an explicit choice.
  // document.getElementById("suspicious-warning-backdrop") — no click-to-dismiss.

  // ── Call ended modal ────────────────────────────────────────────────────
  document.getElementById("call-ended-continue-btn")?.addEventListener("click", () => {
    hideModal("call-ended-modal");
  });

  document.getElementById("call-ended-report-btn")?.addEventListener("click", () => {
    hideModal("call-ended-modal");
    showAlertReportModal();
  });

  document.getElementById("call-ended-contact-btn")?.addEventListener("click", () => {
    hideModal("call-ended-modal");
    document.getElementById("call-trusted-contact-btn")?.click();
  });

  // ── Alert report modal ──────────────────────────────────────────────────
  document.getElementById("alert-report-close-btn")?.addEventListener("click", () => {
    hideModal("alert-report-modal");
  });

  document.getElementById("alert-report-backdrop")?.addEventListener("click", () => {
    hideModal("alert-report-modal");
  });

  document.getElementById("alert-report-share-btn")?.addEventListener("click", () => {
    const contact = getPrimaryTrustedContact();
    if (contact?.phone) {
      window.location.href = `tel:${contact.phone}`;
    } else {
      const statusEl = document.getElementById("alert-report-share-status");
      if (statusEl) {
        statusEl.textContent = "Add a trusted contact in Settings to call them directly from here.";
        statusEl.classList.remove("hidden");
      }
    }
  });

  // ── Trusted contact modal ───────────────────────────────────────────────
  document.getElementById("trusted-contact-modal-close-btn")?.addEventListener("click", () => {
    hideModal("trusted-contact-modal");
  });

  document.getElementById("trusted-contact-modal-backdrop")?.addEventListener("click", () => {
    hideModal("trusted-contact-modal");
  });

  // ── Keyboard: Escape closes any open modal ──────────────────────────────
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    const openModal = document.querySelector(".modal:not(.hidden)");
    if (openModal && openModal.id !== "stop-alert") {
      // Stop alert cannot be escaped — must use a button
      hideModal(openModal.id);
    }
  });
}


// ============================================================================
// 16. INIT
// ============================================================================

function init() {
  // Language from settings
  const settings = loadSettings();
  activeLanguage = settings.language || "en-US";

  // Apply i18n strings to all data-i18n elements
  applyI18n();

  // Sync language select to saved value
  const langEl = document.getElementById("language-select");
  if (langEl) langEl.value = activeLanguage;

  // Developer mode — activated via ?dev=1 URL param or triple-tap hidden target.
  // The visible toggle was removed from Settings to prevent accidental activation by seniors.
  const devParam   = new URLSearchParams(window.location.search).get("dev") === "1";
  const devStored  = localStorage.getItem(STORAGE.DEV_MODE) === "true";
  applyDeveloperMode(devParam || devStored);

  // Triple-tap hidden tap-target to toggle dev mode
  let devTapCount = 0;
  let devTapTimer = null;
  const tapTarget = document.getElementById("dev-mode-tap-target");
  if (tapTarget) {
    tapTarget.addEventListener("click", () => {
      devTapCount++;
      clearTimeout(devTapTimer);
      devTapTimer = setTimeout(() => { devTapCount = 0; }, 800);
      if (devTapCount >= 3) {
        devTapCount = 0;
        const next = !isDeveloperMode();
        applyDeveloperMode(next);
        announcePolite(next ? "Developer tools enabled." : "Developer tools disabled.");
      }
    });
  }

  // Engine version display
  const versionEl = document.getElementById("engine-version-display");
  if (versionEl) versionEl.textContent = SCORING_ENGINE_VERSION;

  // Protection mode
  renderProtectionMode();

  // Protected user display
  renderProtectedUserDisplay();

  // Contacts
  renderTrustedContacts();
  renderGuardianContacts();

  // History
  renderHistory();

  // Settings
  initSettings();

  // Event handlers
  attachEventHandlers();

  console.log(`Family Guardian AI v2 — Detection Engine ${SCORING_ENGINE_VERSION} — Ready.`);
}

// Boot when DOM is ready
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
