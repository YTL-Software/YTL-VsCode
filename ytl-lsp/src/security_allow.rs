use serde::{Deserialize, Serialize};
use tower_lsp_server::ls_types::notification::Notification;
use ytl_core::locales::Locale;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityAllowWarningParams {
    pub uri: String,
    #[serde(rename = "type")]
    pub allow_type: String,
    pub title: String,
    pub message: String,
}

pub struct SecurityAllowWarning;

impl Notification for SecurityAllowWarning {
    type Params = SecurityAllowWarningParams;
    const METHOD: &'static str = "ytl/securityAllowWarning";
}

pub fn warning_params(uri: &str, allow_type: &str, locale: &Locale) -> SecurityAllowWarningParams {
    SecurityAllowWarningParams {
        uri: uri.to_string(),
        allow_type: allow_type.to_string(),
        title: locale.security_allow_warning.replacen("{}", allow_type, 1),
        message: locale
            .security_allow_warning_msg
            .replacen("{}", allow_type, 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ytl_core::locales::load_locale;

    #[test]
    fn warning_is_localized_and_explains_the_allow_directive() {
        let en = warning_params("file:///test.ytl", "cidr", &load_locale("en"));
        let ru = warning_params("file:///test.ytl", "cidr", &load_locale("ru"));

        assert_eq!(SecurityAllowWarning::METHOD, "ytl/securityAllowWarning");
        assert!(en.message.contains("#allow"));
        assert!(ru.message.contains("#allow"));
        assert!(en.message.contains("data leaks"));
        assert!(ru.message.contains("утечке данных"));
        assert_ne!(en.message, ru.message);
    }
}
