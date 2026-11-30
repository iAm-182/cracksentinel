use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResultEntry {
    pub provider: String,
    pub found: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub not_found: bool,
    pub malicious: i32,
    pub suspicious: i32,
    pub undetected: i32,
    pub harmless: i32,
    pub total: i32,
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub err: String,
    pub queried_at_ms: i64,
}

fn is_false(b: &bool) -> bool {
    !*b
}

struct RateState {
    last_call: Option<Instant>,
    rate_limited: bool,
    disabled: bool,
    lookups: usize,
    quota_err: usize,
}

pub struct Client {
    vt_key: String,
    mb_key: String,
    min_interval: Duration,
    agent: ureq::Agent,
    state: Mutex<RateState>,
}

impl Client {
    pub fn new(vt_key: &str, mb_key: &str, min_interval: Duration) -> Self {
        Self {
            vt_key: vt_key.trim().to_string(),
            mb_key: mb_key.trim().to_string(),
            min_interval,
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(20))
                .build(),
            state: Mutex::new(RateState {
                last_call: None,
                rate_limited: false,
                disabled: false,
                lookups: 0,
                quota_err: 0,
            }),
        }
    }

    pub fn enabled(&self) -> bool {
        !self.vt_key.is_empty() || !self.mb_key.is_empty()
    }

    pub fn disabled(&self) -> bool {
        self.state.lock().map(|s| s.disabled).unwrap_or(false)
    }

    pub fn lookups(&self) -> usize {
        self.state.lock().map(|s| s.lookups).unwrap_or(0)
    }

    fn throttle(&self) -> bool {
        let mut st = self.state.lock().unwrap();
        if st.disabled {
            return false;
        }
        if st.rate_limited {
            if let Some(last) = st.last_call {
                if last.elapsed() < Duration::from_secs(90) {
                    return false;
                }
            }
            st.rate_limited = false;
        }
        if let Some(last) = st.last_call {
            let elapsed = last.elapsed();
            if elapsed < self.min_interval {
                std::thread::sleep(self.min_interval - elapsed);
            }
        }
        st.last_call = Some(Instant::now());
        true
    }

    fn mark_429(&self) {
        let mut st = self.state.lock().unwrap();
        st.rate_limited = true;
        st.quota_err += 1;
        if st.quota_err >= 3 {
            st.disabled = true;
        }
    }

    pub fn lookup_hash(&self, sha: &str) -> ResultEntry {
        if !self.enabled() {
            return ResultEntry {
                err: "no api key configured".to_string(),
                ..Default::default()
            };
        }
        if !self.throttle() {
            return ResultEntry {
                err: "rate-limited".to_string(),
                ..Default::default()
            };
        }
        {
            let mut st = self.state.lock().unwrap();
            st.lookups += 1;
        }
        if !self.vt_key.is_empty() {
            let r = self.lookup_vt(sha);
            if r.err == "rate limited" {
                self.mark_429();
                return r;
            }
            if r.found {
                return r;
            }
            if r.err.is_empty() || r.not_found {
                if !self.mb_key.is_empty() {
                    return self.lookup_mb(sha);
                }
                return r;
            }
            return r;
        }
        if !self.mb_key.is_empty() {
            return self.lookup_mb(sha);
        }
        ResultEntry {
            provider: "virustotal".to_string(),
            not_found: true,
            ..Default::default()
        }
    }

    fn lookup_vt(&self, sha: &str) -> ResultEntry {
        let url = format!("https://www.virustotal.com/api/v3/files/{sha}");
        let (status, resp) = match self.agent.get(&url).set("x-apikey", &self.vt_key).call() {
            Ok(r) => (r.status(), r),
            Err(ureq::Error::Status(code, r)) => (code, r),
            Err(e) => {
                return ResultEntry {
                    provider: "virustotal".to_string(),
                    err: e.to_string(),
                    ..Default::default()
                };
            }
        };
        let mut body = Vec::new();
        let _ = resp.into_reader().take(4 << 20).read_to_end(&mut body);
        match status {
            200 => parse_vt(&body),
            404 => ResultEntry {
                provider: "virustotal".to_string(),
                not_found: true,
                queried_at_ms: now_ms(),
                ..Default::default()
            },
            429 => ResultEntry {
                provider: "virustotal".to_string(),
                err: "rate limited".to_string(),
                ..Default::default()
            },
            code => ResultEntry {
                provider: "virustotal".to_string(),
                err: format!("http {code}"),
                ..Default::default()
            },
        }
    }

    fn lookup_mb(&self, sha: &str) -> ResultEntry {
        let form = format!("query=get_info&hash={sha}");
        let (status, resp) = match self
            .agent
            .post("https://mb-api.abuse.ch/api/v1/")
            .set("Auth-Key", &self.mb_key)
            .set("Content-Type", "application/x-www-form-urlencoded")
            .send_bytes(form.as_bytes())
        {
            Ok(r) => (r.status(), r),
            Err(ureq::Error::Status(code, r)) => (code, r),
            Err(e) => {
                return ResultEntry {
                    provider: "malwarebazaar".to_string(),
                    err: e.to_string(),
                    ..Default::default()
                };
            }
        };
        if status == 429 {
            return ResultEntry {
                provider: "malwarebazaar".to_string(),
                err: "rate limited".to_string(),
                ..Default::default()
            };
        }
        let mut body = Vec::new();
        let _ = resp.into_reader().take(4 << 20).read_to_end(&mut body);
        #[derive(Deserialize)]
        struct MbItem {
            #[serde(default)]
            signature: String,
        }
        #[derive(Deserialize)]
        struct MbResp {
            #[serde(default)]
            query_status: String,
            #[serde(default)]
            data: Vec<MbItem>,
        }
        let doc: MbResp = match serde_json::from_slice(&body) {
            Ok(d) => d,
            Err(e) => {
                return ResultEntry {
                    provider: "malwarebazaar".to_string(),
                    err: e.to_string(),
                    ..Default::default()
                };
            }
        };
        if doc.query_status != "ok" || doc.data.is_empty() {
            return ResultEntry {
                provider: "malwarebazaar".to_string(),
                not_found: true,
                queried_at_ms: now_ms(),
                ..Default::default()
            };
        }
        ResultEntry {
            provider: "malwarebazaar".to_string(),
            found: true,
            malicious: 1,
            total: 1,
            label: doc.data[0].signature.clone(),
            queried_at_ms: now_ms(),
            ..Default::default()
        }
    }
}

pub fn parse_vt(body: &[u8]) -> ResultEntry {
    #[derive(Deserialize, Default)]
    struct Threat {
        #[serde(default)]
        suggested_threat_label: String,
    }
    #[derive(Deserialize, Default)]
    struct Attrs {
        #[serde(default)]
        last_analysis_stats: HashMap<String, i32>,
        #[serde(default)]
        popular_threat_classification: Threat,
    }
    #[derive(Deserialize, Default)]
    struct Data {
        #[serde(default)]
        attributes: Attrs,
    }
    #[derive(Deserialize, Default)]
    struct Doc {
        #[serde(default)]
        data: Data,
    }
    let doc: Doc = match serde_json::from_slice(body) {
        Ok(d) => d,
        Err(e) => {
            return ResultEntry {
                provider: "virustotal".to_string(),
                err: e.to_string(),
                ..Default::default()
            };
        }
    };
    let st = &doc.data.attributes.last_analysis_stats;
    let malicious = *st.get("malicious").unwrap_or(&0);
    let suspicious = *st.get("suspicious").unwrap_or(&0);
    let undetected = *st.get("undetected").unwrap_or(&0);
    let harmless = *st.get("harmless").unwrap_or(&0);
    ResultEntry {
        provider: "virustotal".to_string(),
        found: true,
        not_found: false,
        malicious,
        suspicious,
        undetected,
        harmless,
        total: malicious + suspicious + undetected + harmless,
        label: doc.data.attributes.popular_threat_classification.suggested_threat_label,
        err: String::new(),
        queried_at_ms: now_ms(),
    }
}

pub fn is_benign_crack_or_pua_label(label: &str) -> bool {
    let l = label.trim().to_ascii_lowercase();
    if l.is_empty() {
        return false;
    }
    const KWS: &[&str] = &[
        "pua",
        "pup",
        "hacktool",
        "gamehack",
        "crack",
        "keygen",
        "patcher",
        "riskware",
        "not-a-virus",
        "grayware",
        "unwanted",
        "adware",
    ];
    KWS.iter().any(|kw| l.contains(kw))
}

pub fn is_high_risk_family_label(label: &str) -> bool {
    let l = label.trim().to_ascii_lowercase();
    if l.is_empty() || is_benign_crack_or_pua_label(&l) {
        return false;
    }
    const KWS: &[&str] = &[
        "lumma",
        "redline",
        "stealc",
        "vidar",
        "raccoon",
        "rhadamanthys",
        "mystic",
        "medusa",
        "asyncrat",
        "remcos",
        "xworm",
        "njrat",
        "dcrat",
        "xmrig",
        "coinminer",
        "miner",
        "ransom",
        "stealer",
        "infostealer",
        "keylogger",
        "spyware",
        "backdoor",
        "clipper",
        "banker",
        "rootkit",
        "botnet",
        "dropper",
        "loader",
        "trojan",
    ];
    if KWS.iter().any(|kw| l.contains(kw)) {
        return true;
    }
    for tok in l.split(|c: char| !c.is_ascii_alphanumeric()) {
        if tok == "rat" || tok == "worm" {
            return true;
        }
    }
    false
}

pub fn force_malicious(r: &ResultEntry, is_crack_emu: bool) -> bool {
    if !r.err.is_empty() || !r.found {
        return false;
    }
    if r.provider == "malwarebazaar" && r.malicious >= 1 {
        return true;
    }
    if is_benign_crack_or_pua_label(&r.label) {
        return if is_crack_emu {
            r.malicious >= 25
        } else {
            r.malicious >= 20
        };
    }
    if is_high_risk_family_label(&r.label) {
        return if is_crack_emu {
            r.malicious >= 10
        } else {
            r.malicious >= 6
        };
    }
    if is_crack_emu {
        r.malicious >= 15
    } else {
        r.malicious >= 10
    }
}

pub fn score_delta(r: &ResultEntry) -> i32 {
    if !r.err.is_empty() || !r.found {
        return 0;
    }
    if r.provider == "malwarebazaar" && r.malicious >= 1 {
        return 70;
    }
    let mut n = if r.malicious >= 10 {
        60
    } else if r.malicious >= 5 {
        if is_high_risk_family_label(&r.label) {
            50
        } else {
            35
        }
    } else if r.malicious >= 3 {
        if is_high_risk_family_label(&r.label) {
            25
        } else {
            15
        }
    } else if r.malicious >= 1 {
        6
    } else if r.suspicious >= 2 {
        8
    } else {
        0
    };
    if n == 0 && (r.harmless > 0 || r.undetected > 0) {
        if r.harmless + r.undetected >= 30 {
            n = -10;
        } else {
            n = -5;
        }
    }
    if is_benign_crack_or_pua_label(&r.label) && n > 10 {
        n = 10;
    }
    n
}

pub fn describe(r: &ResultEntry) -> String {
    if !r.err.is_empty() || !r.found {
        return String::new();
    }
    if r.provider == "malwarebazaar" {
        return format!("MalwareBazaar: known malware signature={}", r.label);
    }
    format!(
        "VirusTotal: {} malicious / {} suspicious / {} clean (label: {})",
        r.malicious,
        r.suspicious,
        r.harmless + r.undetected,
        r.label
    )
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_classification_and_force_malicious_policy() {
        assert!(!is_high_risk_family_label("pirate.generator"));
        assert!(is_high_risk_family_label("win32.rat.remcos"));
        assert!(is_benign_crack_or_pua_label("hacktool.win32/crack"));
        assert!(!is_high_risk_family_label("hacktool.trojan.crack"));

        let emu_noise = ResultEntry {
            provider: "virustotal".to_string(),
            found: true,
            malicious: 4,
            label: "hacktool.win32/keygen".to_string(),
            ..Default::default()
        };
        assert!(!force_malicious(&emu_noise, true));
        assert_eq!(score_delta(&emu_noise), 10);

        let stealer = ResultEntry {
            provider: "virustotal".to_string(),
            found: true,
            malicious: 7,
            label: "trojan.lumma/stealer".to_string(),
            ..Default::default()
        };
        assert!(force_malicious(&stealer, false));
        assert!(!force_malicious(&stealer, true));
        assert_eq!(score_delta(&stealer), 50);
    }
}
