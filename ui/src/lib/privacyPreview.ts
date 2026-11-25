import type { PrivacyConfig } from "../types";

export const DEFAULT_PRIVACY_CONFIG: PrivacyConfig = {
  excluded_apps: [
    "1password",
    "bitwarden",
    "keepass",
    "keepassxc",
    "keychain",
    "keychain access",
    "vault-zero",
    "lastpass",
    "dashlane",
    "proton pass",
    "enpass"
  ],
  excluded_window_patterns: [
    "incognito",
    "inprivate",
    "private browsing",
    "private window",
    "tor browser",
    "password manager",
    "vault-zero"
  ],
  custom_regex_exclusions: [],
  redact_pii: true,
  audio_consent_granted: false
};

export interface ExclusionMatch {
  excluded: boolean;
  ruleKind?: "excluded_app" | "excluded_window" | "custom_regex";
  matchedRule?: string;
}

export interface ScrubPreview {
  cleaned: string;
  redactions: number;
  categories: string[];
}

export function isValidLuhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19 || !/^\d+$/.test(digits)) {
    return false;
  }
  if (/^0+$/.test(digits)) return false;
  let sum = 0;
  let doubleDigit = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (doubleDigit) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

export function evaluatePrivacyExclusion(
  appName: string,
  windowTitle: string,
  config: PrivacyConfig = DEFAULT_PRIVACY_CONFIG
): ExclusionMatch {
  const appLower = appName.toLowerCase();
  const winLower = windowTitle.toLowerCase();

  for (const blockedApp of config.excluded_apps) {
    const needle = blockedApp.toLowerCase();
    if (needle && (appLower.includes(needle) || winLower.includes(needle))) {
      return { excluded: true, ruleKind: "excluded_app", matchedRule: blockedApp };
    }
  }

  for (const pattern of config.excluded_window_patterns) {
    const needle = pattern.toLowerCase();
    if (needle && (winLower.includes(needle) || appLower.includes(needle))) {
      return { excluded: true, ruleKind: "excluded_window", matchedRule: pattern };
    }
  }

  for (const rawRegex of config.custom_regex_exclusions) {
    try {
      const re = new RegExp(rawRegex, "i");
      if (re.test(appName) || re.test(windowTitle)) {
        return { excluded: true, ruleKind: "custom_regex", matchedRule: rawRegex };
      }
    } catch {
      // Ignore malformed user regex in live preview
    }
  }

  return { excluded: false };
}

export function previewPiiScrub(input: string, redactPii = true): ScrubPreview {
  if (!redactPii || !input) {
    return { cleaned: input, redactions: 0, categories: [] };
  }

  let text = input;
  let redactions = 0;
  const categories = new Set<string>();

  text = text.replace(/\bBearer\s+[A-Za-z0-9\-._~+/]{8,}=*/gi, () => {
    redactions += 1;
    categories.add("bearer_token");
    return "Bearer [REDACTED:TOKEN]";
  });

  text = text.replace(
    /\b(password|passwd|pwd|api_key|access_token|secret)(\s*[:=]\s*)(["']?)([^\s&;,'"]{4,})(["']?)/gi,
    (full, key: string, sep: string, q1: string, val: string, q2: string) => {
      if (val.startsWith("[REDACTED:")) return full;
      redactions += 1;
      categories.add("credential_assignment");
      const tag = /token|key|secret/i.test(key) ? "[REDACTED:TOKEN]" : "[REDACTED:PASSWORD]";
      return `${key}${sep}${q1}${tag}${q2}`;
    }
  );

  text = text.replace(/\b(\d{3})-(\d{2})-(\d{4})\b/g, (full, area: string, group: string, serial: string) => {
    const a = Number(area);
    const g = Number(group);
    const s = Number(serial);
    if (a === 0 || a === 666 || a >= 900 || g === 0 || s === 0) return full;
    redactions += 1;
    categories.add("ssn");
    return "[REDACTED:SSN]";
  });

  text = text.replace(/\b(?:\d[ -]*?){13,19}\b/g, (raw) => {
    const digits = raw.replace(/\D/g, "");
    if (digits.length >= 13 && digits.length <= 19 && isValidLuhn(digits)) {
      redactions += 1;
      categories.add("payment_card");
      return "[REDACTED:PAYMENT_CARD]";
    }
    return raw;
  });

  return {
    cleaned: text,
    redactions,
    categories: Array.from(categories)
  };
}
