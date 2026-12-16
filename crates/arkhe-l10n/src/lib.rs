//! Camada de localização compartilhada do Arkhe OS.
//!
//! - Idioma padrão: `pt-BR`.
//! - Idioma opcional suportado: `en-US`.
//! - Precedência de resolução: `ARKHE_LANG` -> `LANG` -> `pt-BR`.
//! - Catálogos embutidos em tempo de compilação (sem I/O em disco e sem dependência de `thiserror`).

use std::env;
use std::fmt;

/// Idiomas suportados pelos catálogos embutidos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Locale {
    #[default]
    PtBr,
    EnUs,
}

impl Locale {
    pub const fn as_str(self) -> &'static str {
        match self {
            Locale::PtBr => "pt-BR",
            Locale::EnUs => "en-US",
        }
    }

    pub fn from_tag(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let base = trimmed
            .split(['.', '@'])
            .next()
            .unwrap_or("")
            .trim()
            .replace('_', "-")
            .to_ascii_lowercase();

        if base.is_empty() || base == "c" || base == "posix" {
            return None;
        }
        if base == "en" || base.starts_with("en-") {
            return Some(Locale::EnUs);
        }
        if base == "pt" || base.starts_with("pt-") {
            return Some(Locale::PtBr);
        }
        None
    }

    pub fn from_env_vars(arkhe_lang: Option<&str>, lang: Option<&str>) -> Self {
        if let Some(locale) = arkhe_lang.and_then(Self::from_tag) {
            return locale;
        }
        if let Some(locale) = lang.and_then(Self::from_tag) {
            return locale;
        }
        Locale::PtBr
    }

    pub fn active() -> Self {
        let arkhe_lang = env::var("ARKHE_LANG").ok();
        let lang = env::var("LANG").ok();
        Self::from_env_vars(arkhe_lang.as_deref(), lang.as_deref())
    }

    /// Negocia o idioma a partir de um cabeçalho HTTP `Accept-Language` (RFC 9110).
    ///
    /// Suporta múltiplos intervalos com pesos opcionais `;q=0.0..=1.0`, ignora entradas
    /// com `q=0` ou malformadas, preserva a ordem de declaração em caso de empate e
    /// aplica fallback determinístico para `Locale::PtBr`.
    pub fn from_accept_language(header: Option<&str>) -> Self {
        let Some(raw) = header else {
            return Locale::PtBr;
        };
        let mut best: Option<(Locale, u16, usize)> = None;
        for (idx, part) in raw.split(',').enumerate() {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut segments = trimmed.split(';');
            let range = segments.next().unwrap_or("").trim();
            if range.is_empty() {
                continue;
            }
            let mut q_milli: u16 = 1000;
            let mut valid_q = true;
            for param in segments {
                let param = param.trim();
                if let Some(val) = param
                    .strip_prefix("q=")
                    .or_else(|| param.strip_prefix("Q="))
                {
                    match parse_q_milli(val.trim()) {
                        Some(q) => q_milli = q,
                        None => {
                            valid_q = false;
                            break;
                        }
                    }
                }
            }
            if !valid_q || q_milli == 0 {
                continue;
            }
            let candidate = if range == "*" {
                Some(Locale::PtBr)
            } else {
                Self::from_tag(range)
            };
            if let Some(locale) = candidate {
                let replace = match best {
                    None => true,
                    Some((_, best_q, best_idx)) => {
                        q_milli > best_q || (q_milli == best_q && idx < best_idx)
                    }
                };
                if replace {
                    best = Some((locale, q_milli, idx));
                }
            }
        }
        best.map(|(locale, _, _)| locale).unwrap_or(Locale::PtBr)
    }
}

fn parse_q_milli(raw: &str) -> Option<u16> {
    if raw.is_empty() || raw.len() > 5 {
        return None;
    }
    let val: f32 = raw.parse().ok()?;
    if !val.is_finite() || !(0.0..=1.0).contains(&val) {
        return None;
    }
    Some((val * 1000.0).round() as u16)
}

impl fmt::Display for Locale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

mod generated {
    use super::Locale;
    include!(concat!(env!("OUT_DIR"), "/catalog_gen.rs"));
}

pub fn keys() -> &'static [&'static str] {
    generated::KEYS
}

pub fn contains_key(key: &str) -> bool {
    generated::lookup(Locale::PtBr, key).is_some()
}

pub fn t_for(locale: Locale, key: &str) -> &str {
    generated::lookup(locale, key)
        .or_else(|| generated::lookup(Locale::PtBr, key))
        .unwrap_or(key)
}

pub fn t(key: &str) -> &str {
    t_for(Locale::active(), key)
}

pub fn t_fmt_for(locale: Locale, key: &str, args: &[(&str, &str)]) -> String {
    let mut rendered = t_for(locale, key).to_string();
    for (name, value) in args {
        let placeholder = format!("{{{name}}}");
        rendered = rendered.replace(&placeholder, value);
    }
    rendered
}

pub fn t_fmt(key: &str, args: &[(&str, &str)]) -> String {
    t_fmt_for(Locale::active(), key, args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_resolution_precedence() {
        assert_eq!(Locale::from_env_vars(None, None), Locale::PtBr);
        assert_eq!(Locale::from_env_vars(None, Some("C.UTF-8")), Locale::PtBr);
        assert_eq!(
            Locale::from_env_vars(None, Some("en_US.UTF-8")),
            Locale::EnUs
        );
        assert_eq!(
            Locale::from_env_vars(Some("pt-BR"), Some("en_US.UTF-8")),
            Locale::PtBr
        );
        assert_eq!(
            Locale::from_env_vars(Some("en-US"), Some("pt_BR.UTF-8")),
            Locale::EnUs
        );
    }

    #[test]
    fn catalog_keys_resolve_in_both_locales() {
        assert!(!keys().is_empty());
        for &k in keys() {
            assert!(contains_key(k));
            assert!(!t_for(Locale::PtBr, k).is_empty());
            assert!(!t_for(Locale::EnUs, k).is_empty());
        }
    }

    #[test]
    fn accept_language_negotiates_pt_br_and_en_us_with_deterministic_fallback() {
        assert_eq!(Locale::from_accept_language(None), Locale::PtBr);
        assert_eq!(Locale::from_accept_language(Some("")), Locale::PtBr);
        assert_eq!(Locale::from_accept_language(Some("*")), Locale::PtBr);
        assert_eq!(Locale::from_accept_language(Some("pt-BR")), Locale::PtBr);
        assert_eq!(Locale::from_accept_language(Some("en-US")), Locale::EnUs);
        assert_eq!(
            Locale::from_accept_language(Some("en-GB, pt-BR;q=0.9")),
            Locale::EnUs
        );
        assert_eq!(
            Locale::from_accept_language(Some("fr-FR, en;q=0.7, pt-BR;q=0.9")),
            Locale::PtBr
        );
        assert_eq!(
            Locale::from_accept_language(Some("fr-FR, en-US;q=0.8, pt-BR;q=0.5")),
            Locale::EnUs
        );
        assert_eq!(
            Locale::from_accept_language(Some("en-US;q=0, pt-BR;q=0.5")),
            Locale::PtBr
        );
        assert_eq!(
            Locale::from_accept_language(Some("en-US;q=0")),
            Locale::PtBr
        );
        assert_eq!(
            Locale::from_accept_language(Some("de-DE, fr-FR;q=0.9")),
            Locale::PtBr
        );
        assert_eq!(
            Locale::from_accept_language(Some("en-US;q=invalid, pt-BR;q=0.8")),
            Locale::PtBr
        );
    }
}
