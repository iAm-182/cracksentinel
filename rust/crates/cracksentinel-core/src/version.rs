pub const VERSION: &str = env!("CS_VERSION");
pub const COMMIT: &str = env!("CS_GIT_COMMIT");
pub const BUILD_DATE: &str = env!("CS_BUILD_DATE");

pub fn full_string() -> String {
    format!(
        "CrackSentinel {} (commit {}, built {}, {}/{}, rust)",
        VERSION,
        COMMIT,
        BUILD_DATE,
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

pub fn short() -> &'static str {
    VERSION
}
