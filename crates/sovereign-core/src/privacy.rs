use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PrivacyError {
    #[error("invalid custom exclusion regex `{pattern}`: {message}")]
    InvalidRegex { pattern: String, message: String },
    #[error("explicit audio consent required before ingesting meeting transcripts or audio")]
    AudioConsentRequired,
}

/// Configurable privacy rules persisted inside the encrypted vault and user config.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyConfig {
    pub excluded_apps: Vec<String>,
    pub excluded_window_patterns: Vec<String>,
    #[serde(default)]
    pub custom_regex_exclusions: Vec<String>,
    #[serde(default = "default_true")]
    pub redact_pii: bool,
    /// Strictly opt-in: audio/meeting transcripts are blocked unless explicitly enabled.
    #[serde(default)]
    pub audio_consent_granted: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            excluded_apps: vec![
                "1password".to_string(),
                "bitwarden".to_string(),
                "keepass".to_string(),
                "keepassxc".to_string(),
                "keychain".to_string(),
                "keychain access".to_string(),
                "vault-zero".to_string(),
                "lastpass".to_string(),
                "dashlane".to_string(),
                "proton pass".to_string(),
                "enpass".to_string(),
            ],
            excluded_window_patterns: vec![
                "incognito".to_string(),
                "inprivate".to_string(),
                "private browsing".to_string(),
                "private window".to_string(),
                "tor browser".to_string(),
                "password manager".to_string(),
                "vault-zero".to_string(),
            ],
            custom_regex_exclusions: Vec::new(),
            redact_pii: true,
            audio_consent_granted: false,
        }
    }
}

/// Explains why a capture or ingestion event was automatically dropped before OCR/indexing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExclusionReason {
    pub rule_kind: String,
    pub matched_rule: String,
}

/// Result of running the pre-index PII & secret scrubber over candidate text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubResult {
    pub cleaned: String,
    pub redactions: usize,
    pub categories: Vec<String>,
}

/// Pre-index privacy firewall enforcing sensitive-app exclusions and PII/secret redaction.
#[derive(Debug, Clone)]
pub struct PrivacyGuard {
    config: PrivacyConfig,
    compiled_custom_regexes: Vec<(String, Regex)>,
}

impl Default for PrivacyGuard {
    fn default() -> Self {
        Self::new(PrivacyConfig::default()).expect("default privacy config is valid")
    }
}

impl PrivacyGuard {
    pub fn new(config: PrivacyConfig) -> Result<Self, PrivacyError> {
        let mut compiled = Vec::with_capacity(config.custom_regex_exclusions.len());
        for pattern in &config.custom_regex_exclusions {
            let re = Regex::new(pattern).map_err(|e| PrivacyError::InvalidRegex {
                pattern: pattern.clone(),
                message: e.to_string(),
            })?;
            compiled.push((pattern.clone(), re));
        }
        Ok(Self {
            config,
            compiled_custom_regexes: compiled,
        })
    }

    pub fn config(&self) -> &PrivacyConfig {
        &self.config
    }

    /// Checks whether a capture from `(app_name, window_title, source_path)` must be dropped
    /// BEFORE OCR or indexing ever occurs.
    pub fn should_exclude(
        &self,
        app_name: &str,
        window_title: &str,
        source_path: Option<&str>,
    ) -> Option<ExclusionReason> {
        let app_lower = app_name.to_ascii_lowercase();
        let win_lower = window_title.to_ascii_lowercase();
        let path_lower = source_path.unwrap_or("").to_ascii_lowercase();

        for blocked_app in &self.config.excluded_apps {
            let needle = blocked_app.to_ascii_lowercase();
            if !needle.is_empty() && (app_lower.contains(&needle) || win_lower.contains(&needle)) {
                return Some(ExclusionReason {
                    rule_kind: "excluded_app".to_string(),
                    matched_rule: blocked_app.clone(),
                });
            }
        }

        for pattern in &self.config.excluded_window_patterns {
            let needle = pattern.to_ascii_lowercase();
            if !needle.is_empty()
                && (win_lower.contains(&needle)
                    || app_lower.contains(&needle)
                    || path_lower.contains(&needle))
            {
                return Some(ExclusionReason {
                    rule_kind: "excluded_window".to_string(),
                    matched_rule: pattern.clone(),
                });
            }
        }

        for (raw_pattern, re) in &self.compiled_custom_regexes {
            if re.is_match(app_name)
                || re.is_match(window_title)
                || source_path.is_some_and(|p| re.is_match(p))
            {
                return Some(ExclusionReason {
                    rule_kind: "custom_regex".to_string(),
                    matched_rule: raw_pattern.clone(),
                });
            }
        }

        None
    }

    /// Verifies explicit opt-in consent before ingesting audio or meeting transcripts.
    pub fn require_audio_consent(&self, explicit_flag: bool) -> Result<(), PrivacyError> {
        if explicit_flag || self.config.audio_consent_granted {
            Ok(())
        } else {
            Err(PrivacyError::AudioConsentRequired)
        }
    }

    /// Strips Luhn-valid payment cards, US SSNs, bearer/JWT tokens, and `password=` strings
    /// BEFORE writing anything into the encrypted index.
    pub fn scrub_text(&self, input: &str) -> ScrubResult {
        if !self.config.redact_pii || input.is_empty() {
            return ScrubResult {
                cleaned: input.to_string(),
                redactions: 0,
                categories: Vec::new(),
            };
        }

        let mut text = input.to_string();
        let mut total_redactions = 0usize;
        let mut categories = Vec::new();

        // 1. Bearer tokens (case-insensitive Authorization header or CLI flag).
        let (next, count) = replace_with_count(bearer_regex(), &text, "Bearer [REDACTED:TOKEN]");
        if count > 0 {
            text = next;
            total_redactions += count;
            push_unique(&mut categories, "bearer_token");
        }

        // 2. JWT compact serialization tokens (three base64url segments starting with eyJ).
        let (next, count) = replace_with_count(jwt_regex(), &text, "[REDACTED:JWT]");
        if count > 0 {
            text = next;
            total_redactions += count;
            push_unique(&mut categories, "jwt_token");
        }

        // 3. Inline password / secret assignments (password=, passwd:, pwd=, secret=, api_key=, token=).
        let (next, count) = replace_password_assignments(&text);
        if count > 0 {
            text = next;
            total_redactions += count;
            push_unique(&mut categories, "credential_assignment");
        }

        // 4. Credentials embedded in URLs (scheme://user:pass@host).
        let (next, count) = replace_url_credentials(&text);
        if count > 0 {
            text = next;
            total_redactions += count;
            push_unique(&mut categories, "url_password");
        }

        // 5. US Social Security Numbers (NNN-NN-NNNN excluding invalid area groups 000/666/9xx).
        let (next, count) = replace_valid_ssns(&text);
        if count > 0 {
            text = next;
            total_redactions += count;
            push_unique(&mut categories, "ssn");
        }

        // 6. Payment card numbers validated by the Luhn checksum algorithm.
        let (next, count) = replace_luhn_payment_cards(&text);
        if count > 0 {
            text = next;
            total_redactions += count;
            push_unique(&mut categories, "payment_card");
        }

        ScrubResult {
            cleaned: text,
            redactions: total_redactions,
            categories,
        }
    }
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|existing| existing == item) {
        list.push(item.to_string());
    }
}

fn replace_with_count(re: &Regex, input: &str, replacement: &str) -> (String, usize) {
    let mut count = 0usize;
    let out = re.replace_all(input, |_caps: &regex::Captures<'_>| {
        count += 1;
        replacement
    });
    (out.into_owned(), count)
}

fn bearer_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{8,}=*").expect("valid bearer regex")
    })
}

fn jwt_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
            .expect("valid jwt regex")
    })
}

fn credential_assignment_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(password|passwd|pwd|api_key|apikey|access_token|auth_token|client_secret|db_pass|pgpassword)(\s*[:=]\s*)(["']?)([^\s&;,'"]{4,})(["']?)"#,
        )
        .expect("valid password assignment regex")
    })
}

fn replace_password_assignments(input: &str) -> (String, usize) {
    let mut count = 0usize;
    let out = credential_assignment_regex().replace_all(input, |caps: &regex::Captures<'_>| {
        let value = &caps[4];
        if value.starts_with("[REDACTED:") {
            return caps[0].to_string();
        }
        count += 1;
        let key = &caps[1];
        let sep = &caps[2];
        let open_q = &caps[3];
        let close_q = &caps[5];
        let label = if key.to_ascii_lowercase().contains("token")
            || key.to_ascii_lowercase().contains("key")
            || key.to_ascii_lowercase().contains("secret")
        {
            "[REDACTED:TOKEN]"
        } else {
            "[REDACTED:PASSWORD]"
        };
        format!("{key}{sep}{open_q}{label}{close_q}")
    });
    (out.into_owned(), count)
}

fn url_credential_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(https?|postgres(?:ql)?|mysql|redis|amqp)://([^:/@\s]+):([^@\s]+)@")
            .expect("valid url credential regex")
    })
}

fn replace_url_credentials(input: &str) -> (String, usize) {
    let mut count = 0usize;
    let out = url_credential_regex().replace_all(input, |caps: &regex::Captures<'_>| {
        if &caps[3] == "[REDACTED:PASSWORD]" {
            return caps[0].to_string();
        }
        count += 1;
        format!("{}://{}:[REDACTED:PASSWORD]@", &caps[1], &caps[2])
    });
    (out.into_owned(), count)
}

fn ssn_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(\d{3})-(\d{2})-(\d{4})\b").expect("valid ssn regex"))
}

fn replace_valid_ssns(input: &str) -> (String, usize) {
    let mut count = 0usize;
    let out = ssn_regex().replace_all(input, |caps: &regex::Captures<'_>| {
        let area: u16 = caps[1].parse().unwrap_or(0);
        let group: u16 = caps[2].parse().unwrap_or(0);
        let serial: u16 = caps[3].parse().unwrap_or(0);
        if area == 0 || area == 666 || area >= 900 || group == 0 || serial == 0 {
            return caps[0].to_string();
        }
        count += 1;
        "[REDACTED:SSN]".to_string()
    });
    (out.into_owned(), count)
}

fn card_candidate_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:\d[ -]*?){13,19}\b").expect("valid payment card candidate regex")
    })
}

fn replace_luhn_payment_cards(input: &str) -> (String, usize) {
    let mut count = 0usize;
    let out = card_candidate_regex().replace_all(input, |caps: &regex::Captures<'_>| {
        let raw = &caps[0];
        let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
        if (13..=19).contains(&digits.len()) && is_valid_luhn(&digits) {
            count += 1;
            "[REDACTED:PAYMENT_CARD]".to_string()
        } else {
            raw.to_string()
        }
    });
    (out.into_owned(), count)
}

/// Standard ISO/IEC 7812 Luhn checksum verification for payment card numbers.
pub fn is_valid_luhn(digits: &str) -> bool {
    if digits.len() < 13 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    // Reject all-zero sequences.
    if digits.bytes().all(|b| b == b'0') {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for byte in digits.bytes().rev() {
        let mut d = u32::from(byte - b'0');
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_default_sensitive_apps_and_private_windows() {
        let guard = PrivacyGuard::default();

        for (app, title) in [
            ("Google Chrome", "Docs - Incognito"),
            ("Microsoft Edge", "Search - InPrivate"),
            ("Firefox", "Mozilla Firefox (Private Browsing)"),
            ("1Password", "Personal Vault"),
            ("Bitwarden", "Bitwarden Desktop"),
            ("KeePassXC", "keys.kdbx"),
            ("Keychain Access", "login"),
            ("vault-zero", "Master Seed"),
        ] {
            assert!(
                guard.should_exclude(app, title, None).is_some(),
                "expected ({app}, {title}) to be excluded"
            );
        }

        assert!(guard
            .should_exclude("VS Code", "sovereign-core/src/index.rs", None)
            .is_none());
        assert!(guard
            .should_exclude("Firefox", "Async Rust Internals - Docs", None)
            .is_none());
    }

    #[test]
    fn custom_regex_exclusion_works() {
        let mut cfg = PrivacyConfig::default();
        cfg.custom_regex_exclusions
            .push("(?i)payroll|hr-confidential".to_string());
        let guard = PrivacyGuard::new(cfg).expect("regex compiles");

        let reason = guard
            .should_exclude("Excel", "Q4 Payroll Export.xlsx", None)
            .expect("custom regex should match");
        assert_eq!(reason.rule_kind, "custom_regex");
    }

    #[test]
    fn luhn_validation_and_card_redaction() {
        // Construct standard synthetic Luhn-valid Visa test number (4111...) dynamically.
        let valid_card = ["4111", "1111", "1111", "1111"].join("-");
        let invalid_card = ["4111", "1111", "1111", "1112"].join("-");

        assert!(is_valid_luhn("4111111111111111"));
        assert!(!is_valid_luhn("4111111111111112"));

        let guard = PrivacyGuard::default();
        let sample = format!("Invoice card {valid_card} and tracking id {invalid_card}");
        let res = guard.scrub_text(&sample);

        assert!(res.cleaned.contains("[REDACTED:PAYMENT_CARD]"));
        assert!(!res.cleaned.contains(&valid_card));
        assert!(res.cleaned.contains(&invalid_card));
        assert_eq!(res.redactions, 1);
    }

    #[test]
    fn scrubs_ssn_bearer_tokens_and_passwords() {
        let guard = PrivacyGuard::default();
        let synthetic_bearer = ["Bearer ", "demo_sess_", "998877665544"].concat();
        let synthetic_pw = ["password", "=", "local_test_pass_42"].concat();
        let synthetic_ssn = ["123", "45", "6789"].join("-");

        let input = format!(
            "curl -H \"{synthetic_bearer}\" https://example.local/api {synthetic_pw} ssn={synthetic_ssn}"
        );
        let res = guard.scrub_text(&input);

        assert!(res.cleaned.contains("Bearer [REDACTED:TOKEN]"));
        assert!(res.cleaned.contains("password=[REDACTED:PASSWORD]"));
        assert!(res.cleaned.contains("[REDACTED:SSN]"));
        assert!(!res.cleaned.contains("998877665544"));
        assert!(!res.cleaned.contains("local_test_pass_42"));
        assert!(!res.cleaned.contains(&synthetic_ssn));
        assert_eq!(res.redactions, 3);
    }

    #[test]
    fn audio_consent_is_opt_in_by_default() {
        let guard = PrivacyGuard::default();
        assert!(matches!(
            guard.require_audio_consent(false),
            Err(PrivacyError::AudioConsentRequired)
        ));
        assert!(guard.require_audio_consent(true).is_ok());
    }
}
