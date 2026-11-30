use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Verdict {
    #[default]
    Clean = 0,
    Suspicious = 1,
    Malicious = 2,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Clean => "CLEAN",
            Verdict::Suspicious => "SUSPICIOUS",
            Verdict::Malicious => "MALICIOUS",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim() {
            "MALICIOUS" | "malicious" | "2" => Verdict::Malicious,
            "SUSPICIOUS" | "suspicious" | "1" => Verdict::Suspicious,
            _ => Verdict::Clean,
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Verdict {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Verdict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct VerdictVisitor;
        impl<'de> serde::de::Visitor<'de> for VerdictVisitor {
            type Value = Verdict;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a verdict string or integer (0/1/2)")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Verdict::from_str_lossy(v))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(match v {
                    2 => Verdict::Malicious,
                    1 => Verdict::Suspicious,
                    _ => Verdict::Clean,
                })
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(match v {
                    2 => Verdict::Malicious,
                    1 => Verdict::Suspicious,
                    _ => Verdict::Clean,
                })
            }
        }
        deserializer.deserialize_any(VerdictVisitor)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub rule: String,
    pub category: String,
    pub severity: i32,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeepStringHit {
    pub pattern: String,
    pub output: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeepFuncHit {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pseudocode: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GoDep {
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GoInfo {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub go_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub module_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub main_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub main_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<GoDep>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DotnetInfo {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assembly: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_framework: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub module: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mvid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeepReport {
    pub server_tools: usize,
    pub procedures: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub string_hits: Vec<DeepStringHit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub func_hits: Vec<DeepFuncHit>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub open_output: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub go: Option<GoInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dotnet: Option<DotnetInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    pub elapsed_ms: i64,
    pub rea_available: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DownloadSource {
    pub zone_id: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub zone_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub referrer_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host_domain: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct JudgeResult {
    pub classification: String,
    pub is_trojanized: f64,
    pub is_malicious: f64,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub calibrated: f64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub probabilities: BTreeMap<String, f64>,
    pub confidence: f64,
    pub risk: f64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub family: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub input_tokens: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub output_tokens: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileResult {
    pub path: String,
    pub size: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(rename = "type")]
    pub file_type: String,
    pub score: i32,
    pub verdict: Verdict,
    pub cached: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub skipped: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep: Option<DeepReport>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub imphash: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sections: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub signed: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub packer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature_status: String,
    pub scan_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge: Option<JudgeResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_source: Option<DownloadSource>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub bytes_scanned: i64,
    pub clean: usize,
    pub suspicious: usize,
    pub malicious: usize,
    pub duration_ms: i64,
    pub results: Vec<FileResult>,
}
