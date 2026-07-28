use std::process::ExitCode;

use xodus::tokens::TokenManager;

use crate::commands::streaming;

pub async fn run(
    client: &reqwest::Client,
    tokens: &TokenManager,
    path: String,
    destination: String,
    market: String,
    cik_file: Option<String>,
    development_test_cik: bool,
) -> ExitCode {
    streaming::run(
        client,
        tokens,
        "file://".to_owned() + &path,
        destination,
        false,
        None,
        Some(market),
        cik_file,
        development_test_cik,
    )
    .await
}
