use serde::{Deserialize, Serialize};

const IMDS_ENDPOINT: &str = "http://169.254.169.254/metadata";
const VCEK_CERT_PATH: &str = "/THIM/amd/certification";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImdsAmdCertificationResponse {
    pub vcek_cert: String,
    pub tcbm: String,
    pub certificate_chain: String,
    pub cache_control: String,
}

pub async fn get_vcek_certchain() -> anyhow::Result<String> {
    let client = reqwest::Client::new();

    let url = format!("{IMDS_ENDPOINT}{VCEK_CERT_PATH}");

    let imds_response: ImdsAmdCertificationResponse = client
        .get(url)
        .header("Metadata", "true")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    Ok(imds_response.vcek_cert + &imds_response.certificate_chain)
}

#[tokio::test]
async fn test_get_vcek_cert() {}
