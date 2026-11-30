use serde::{Deserialize, Serialize};
use std::io::Read;
use std::time::Duration;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SharedRep {
    pub found: bool,
    #[serde(default)]
    pub verdict: String,
    #[serde(default)]
    pub score: i32,
    #[serde(default)]
    pub count: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportEntry {
    pub sha: String,
    pub verdict: String,
    pub score: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
}

pub struct Client {
    base: String,
    key: String,
    agent: ureq::Agent,
}

impl Client {
    pub fn new(base_url: &str, key: &str) -> Self {
        Self {
            base: base_url.trim().trim_end_matches('/').to_string(),
            key: key.trim().to_string(),
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(10))
                .build(),
        }
    }

    pub fn enabled(&self) -> bool {
        !self.base.is_empty() && !self.key.is_empty()
    }

    pub fn lookup(&self, sha: &str) -> Result<SharedRep, String> {
        if !self.enabled() {
            return Ok(SharedRep::default());
        }
        let url = format!("{}/v1/lookup/{sha}", self.base);
        let (status, resp) = match self.agent.get(&url).call() {
            Ok(r) => (r.status(), r),
            Err(ureq::Error::Status(code, r)) => (code, r),
            Err(e) => return Err(e.to_string()),
        };
        if status != 200 {
            return Err(format!("lookup status {status}"));
        }
        let mut body = Vec::new();
        resp.into_reader()
            .take(1 << 20)
            .read_to_end(&mut body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&body).map_err(|e| e.to_string())
    }

    pub fn report_batch(&self, entries: &[ReportEntry]) -> Result<(), String> {
        if !self.enabled() || entries.is_empty() {
            return Ok(());
        }
        for chunk in entries.chunks(500) {
            self.post_batch(chunk)?;
        }
        Ok(())
    }

    fn post_batch(&self, entries: &[ReportEntry]) -> Result<(), String> {
        #[derive(Serialize)]
        struct Body<'a> {
            reports: &'a [ReportEntry],
        }
        let payload = serde_json::to_vec(&Body { reports: entries }).map_err(|e| e.to_string())?;
        let url = format!("{}/v1/report", self.base);
        let (status, resp) = match self
            .agent
            .post(&url)
            .set("Content-Type", "application/json")
            .set("Authorization", &format!("Bearer {}", self.key))
            .send_bytes(&payload)
        {
            Ok(r) => (r.status(), r),
            Err(ureq::Error::Status(code, r)) => (code, r),
            Err(e) => return Err(e.to_string()),
        };
        let mut sink = Vec::new();
        let _ = resp.into_reader().take(1 << 20).read_to_end(&mut sink);
        if status != 200 {
            return Err(format!("report status {status}"));
        }
        Ok(())
    }
}

pub fn score_delta(rep: Option<&SharedRep>) -> i32 {
    let Some(r) = rep else {
        return 0;
    };
    if !r.found || r.count < 2 {
        return 0;
    }
    match r.verdict.as_str() {
        "MALICIOUS" => 25,
        "SUSPICIOUS" => 10,
        _ => 0,
    }
}

pub fn describe(rep: &SharedRep) -> String {
    format!(
        "shared telemetry: {} report(s), verdict {} (score {})",
        rep.count, rep.verdict, rep.score
    )
}
