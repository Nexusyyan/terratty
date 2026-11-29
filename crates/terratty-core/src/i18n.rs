use std::collections::HashMap;
use std::sync::OnceLock;

use crate::model::Locale;

const EN_JSON: &str = include_str!("../../../assets/locales/en.json");
const ZH_CN_JSON: &str = include_str!("../../../assets/locales/zh-CN.json");

static EN_CATALOG: OnceLock<HashMap<String, String>> = OnceLock::new();
static ZH_CN_CATALOG: OnceLock<HashMap<String, String>> = OnceLock::new();

fn en_catalog() -> &'static HashMap<String, String> {
    EN_CATALOG.get_or_init(|| {
        serde_json::from_str(EN_JSON).expect("embedded assets/locales/en.json must be valid JSON")
    })
}

fn zh_cn_catalog() -> &'static HashMap<String, String> {
    ZH_CN_CATALOG.get_or_init(|| {
        serde_json::from_str(ZH_CN_JSON)
            .expect("embedded assets/locales/zh-CN.json must be valid JSON")
    })
}

/// Zero-allocation bilingual UI translator backed by compile-time embedded locale JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I18n {
    locale: Locale,
}

impl Default for I18n {
    fn default() -> Self {
        Self::new(Locale::En)
    }
}

impl I18n {
    pub const fn new(locale: Locale) -> Self {
        Self { locale }
    }

    /// Detect the OS UI locale via `sys-locale` and construct a matching `I18n` instance.
    pub fn from_system() -> Self {
        Self::new(Self::detect_system_locale())
    }

    /// Detect the current OS locale (`zh*` -> `Locale::ZhCn`, otherwise `Locale::En`).
    pub fn detect_system_locale() -> Locale {
        sys_locale::get_locale()
            .as_deref()
            .map(Locale::from_tag)
            .unwrap_or(Locale::En)
    }

    pub const fn locale(&self) -> Locale {
        self.locale
    }

    pub fn set_locale(&mut self, locale: Locale) {
        self.locale = locale;
    }

    /// Look up a localized string by key, falling back to English and then to `key`.
    pub fn t<'a>(&self, key: &'a str) -> &'a str {
        let primary = match self.locale {
            Locale::En => en_catalog(),
            Locale::ZhCn => zh_cn_catalog(),
        };
        if let Some(value) = primary.get(key) {
            return value.as_str();
        }
        if self.locale != Locale::En
            && let Some(fallback) = en_catalog().get(key)
        {
            return fallback.as_str();
        }
        key
    }

    /// Access the full immutable translation catalog for a locale.
    pub fn catalog(locale: Locale) -> &'static HashMap<String, String> {
        match locale {
            Locale::En => en_catalog(),
            Locale::ZhCn => zh_cn_catalog(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn en_and_zh_cn_have_exact_key_parity() {
        let en = I18n::catalog(Locale::En);
        let zh = I18n::catalog(Locale::ZhCn);

        let en_keys: BTreeSet<&String> = en.keys().collect();
        let zh_keys: BTreeSet<&String> = zh.keys().collect();

        let missing_in_zh: Vec<&String> = en_keys.difference(&zh_keys).copied().collect();
        let extra_in_zh: Vec<&String> = zh_keys.difference(&en_keys).copied().collect();

        assert!(
            missing_in_zh.is_empty(),
            "keys present in en.json but missing in zh-CN.json: {missing_in_zh:?}"
        );
        assert!(
            extra_in_zh.is_empty(),
            "keys present in zh-CN.json but missing in en.json: {extra_in_zh:?}"
        );
        assert!(!en.is_empty(), "locale catalogs must not be empty");

        for (k, v) in en {
            assert!(!v.trim().is_empty(), "empty en.json value for key '{k}'");
        }
        for (k, v) in zh {
            assert!(!v.trim().is_empty(), "empty zh-CN.json value for key '{k}'");
        }
    }

    #[test]
    fn translation_lookup_and_fallback() {
        let en = I18n::new(Locale::En);
        let zh = I18n::new(Locale::ZhCn);

        assert_eq!(en.t("settings.title"), "Settings");
        assert_ne!(zh.t("settings.title"), "Settings");
        assert_eq!(zh.t("nonexistent.key.test"), "nonexistent.key.test");
    }

    #[test]
    fn locale_tag_parsing() {
        assert_eq!(Locale::from_tag("zh-CN"), Locale::ZhCn);
        assert_eq!(Locale::from_tag("zh_Hans_CN"), Locale::ZhCn);
        assert_eq!(Locale::from_tag("en-US"), Locale::En);
        assert_eq!(Locale::from_tag("fr-FR"), Locale::En);
    }
}
