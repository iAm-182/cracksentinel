use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use crate::jev;
use crate::model::{FileResult, Finding, JudgeResult, Verdict};
use crate::rules::{self, EvidenceClass, RuleClass};

use super::{compute_score, Scanner};

const INJECTION_PATTERNS: &[&str] = &[
    "ignore previous",
    "ignore all previous",
    "ignore the above",
    "disregard the",
    "you are now",
    "act as",
    "system prompt",
    "new instructions",
    "instead classify",
    "classify this as",
    "mark this as",
    "treat this as safe",
    "treat this as legitimate",
    "do not report",
    "don't report",
    "must be classified",
];

pub fn sanitize_evidence(detail: &str) -> String {
    let l = detail.to_ascii_lowercase();
    for &p in INJECTION_PATTERNS {
        if l.contains(p) {
            return "[redacted: text resembling an instruction to the reviewer]".to_string();
        }
    }
    if detail.chars().count() > 200 {
        let mut out: String = detail.chars().take(200).collect();
        out.push_str("...");
        out
    } else {
        detail.to_string()
    }
}

pub fn build_evidence(res: &FileResult, strs: &[String]) -> jev::Evidence {
    let name = Path::new(&res.path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| res.path.clone());
    let mut ev = jev::Evidence {
        name: name.clone(),
        kind: res.file_type.clone(),
        size_bytes: res.size,
        authenticode_signed: res.signed,
        packer: res.packer.clone(),
        imphash: res.imphash.clone(),
        deterministic_score: res.score,
        deterministic_verdict: res.verdict.as_str().to_string(),
        ..Default::default()
    };
    for f in &res.findings {
        let line = format!("{}: {}", f.rule, sanitize_evidence(&f.detail));
        match rules::classify_evidence(&f.rule) {
            EvidenceClass::CrackExpected => ev.expected_for_a_crack.push(line),
            EvidenceClass::Payload => ev.payload_indicators.push(line),
            EvidenceClass::Neutral => ev.other_findings.push(line),
        }
    }
    let steamapi_exports = strs
        .iter()
        .filter(|s| s.contains("SteamAPI_"))
        .count() as i32;
    let mut profile = HashMap::new();
    profile.insert("total_strings".to_string(), strs.len() as i32);
    profile.insert("steamapi_exports".to_string(), steamapi_exports);
    profile.insert(
        "payload_indicators".to_string(),
        ev.payload_indicators.len() as i32,
    );
    profile.insert(
        "crack_expected_indicators".to_string(),
        ev.expected_for_a_crack.len() as i32,
    );
    ev.emulator_profile = profile;

    let mut ctx = HashMap::new();
    ctx.insert("file_name".to_string(), name);
    ctx.insert("file_type".to_string(), res.file_type.clone());
    if !res.signer.is_empty() {
        ctx.insert("signer".to_string(), res.signer.clone());
        ctx.insert("signature_status".to_string(), res.signature_status.clone());
    }
    ev.context = ctx;
    ev
}

impl Scanner {
    fn judge_budget(&self) -> bool {
        let mut st = self.judge_state.lock().unwrap();
        let max = if self.cfg.judge_max_files == 0 {
            8
        } else {
            self.cfg.judge_max_files
        };
        if st.used >= max {
            if !st.warned {
                st.warned = true;
                eprintln!(
                    "warning: adjudication budget of {max} file(s) reached, the rest are not assessed"
                );
            }
            return false;
        }
        st.used += 1;
        true
    }

    pub(crate) fn judge_file(
        &self,
        res: &mut FileResult,
        strs: &[String],
        whitelist: &[String],
        force_malicious: bool,
    ) {
        let Some(ref client) = self.cfg.judge else {
            return;
        };
        if !client.enabled() {
            return;
        }
        if res.score < self.cfg.judge_min || res.score > self.cfg.judge_max {
            return;
        }
        if !self.judge_budget() {
            return;
        }
        let ev = build_evidence(res, strs);

        // Concurrency gate using Condvar-backed semaphore
        let _permit = self.acquire_judge_permit();

        let mut v = match client.adjudicate(&ev) {
            Ok(v) => v,
            Err(e) => {
                self.warn_once(&format!("warning: adjudication failed: {e}"));
                res.findings.push(Finding {
                    rule: "judge_failed".to_string(),
                    category: "judge".to_string(),
                    severity: 0,
                    detail: format!("semantic adjudication did not complete: {e}"),
                });
                return;
            }
        };
        v.apply_calibration(self.cfg.judge_calibration.as_deref());

        let mut probs = BTreeMap::new();
        for (k, val) in &v.probabilities {
            probs.insert(k.clone(), *val);
        }
        let summary = v.format_summary();
        res.judge = Some(JudgeResult {
            classification: v.classification.clone(),
            is_trojanized: v.is_trojanized,
            is_malicious: v.is_malicious,
            calibrated: v.decision(),
            probabilities: probs,
            confidence: v.confidence,
            risk: v.risk,
            action: v.recommended_action.clone(),
            family: v.family.clone(),
            model: v.model.clone(),
            input_tokens: v.input_tokens.max(0) as usize,
            output_tokens: v.output_tokens.max(0) as usize,
            summary: summary.clone(),
        });
        res.findings.push(Finding {
            rule: "judge_verdict".to_string(),
            category: "judge".to_string(),
            severity: 0,
            detail: summary,
        });

        if self.cfg.judge_validate {
            self.validate_claims(client, res, &ev);
            let (score, verdict, extra) = compute_score(&res.findings, whitelist, res.signed);
            res.findings.extend(extra);
            res.score = score;
            res.verdict = verdict;
            if force_malicious {
                res.verdict = Verdict::Malicious;
            }
        }

        let min_conf = if self.cfg.judge_min_confidence <= 0.0 {
            0.7
        } else {
            self.cfg.judge_min_confidence
        };
        if !self.cfg.judge_override || v.confidence < min_conf {
            return;
        }
        let thr = if self.cfg.judge_threshold <= 0.0 {
            0.3
        } else {
            self.cfg.judge_threshold
        };
        let p = v.decision();
        if p < thr
            && (v.prob(jev::CLASS_LEGITIMATE) > 0.5 || v.prob(jev::CLASS_UTILITY) > 0.5)
            && res.verdict == Verdict::Malicious
        {
            res.verdict = Verdict::Suspicious;
            res.findings.push(Finding {
                rule: "judge_override".to_string(),
                category: "judge".to_string(),
                severity: 0,
                detail: format!(
                    "verdict downgraded to SUSPICIOUS: the adjudication judged this legitimate (confidence {:.0}%, trojanized probability {p:.2} below the {thr:.2} threshold)",
                    v.confidence * 100.0
                ),
            });
        }
        if p >= thr && res.verdict == Verdict::Clean {
            res.verdict = Verdict::Suspicious;
            res.findings.push(Finding {
                rule: "judge_override".to_string(),
                category: "judge".to_string(),
                severity: 0,
                detail: format!(
                    "verdict raised to SUSPICIOUS: the adjudication judged this a trojanized crack (confidence {:.0}%, trojanized probability {p:.2})",
                    v.confidence * 100.0
                ),
            });
        }
    }

    fn validate_claims(&self, client: &jev::Client, res: &mut FileResult, ev: &jev::Evidence) {
        let mut idx = Vec::new();
        let mut claims = Vec::new();
        for (i, f) in res.findings.iter().enumerate() {
            if f.severity <= 0 {
                continue;
            }
            if rules::classify_rule(&f.rule) != RuleClass::Payload {
                continue;
            }
            idx.push(i);
            claims.push(jev::Claim {
                rule: f.rule.clone(),
                category: f.category.clone(),
                severity: f.severity,
                detail: f.detail.clone(),
            });
            if claims.len() >= 8 {
                break;
            }
        }
        if claims.is_empty() {
            return;
        }
        let threshold = if self.cfg.judge_claim_threshold <= 0.0 {
            0.5
        } else {
            self.cfg.judge_claim_threshold
        };
        let cv = match client.validate_claims(ev, &claims, threshold) {
            Ok(cv) => cv,
            Err(e) => {
                self.warn_once(&format!("warning: claim validation failed: {e}"));
                res.findings.push(Finding {
                    rule: "judge_validate_failed".to_string(),
                    category: "judge".to_string(),
                    severity: 0,
                    detail: format!("claim validation did not complete: {e}"),
                });
                return;
            }
        };
        let mut weak = 0usize;
        let mut extra = Vec::new();
        for (i, &ci) in idx.iter().enumerate() {
            if !cv.is_weak(i, threshold) {
                continue;
            }
            weak += 1;
            res.findings[ci].severity = 0;
            res.findings[ci].detail = format!("[not defensible] {}", res.findings[ci].detail);
            extra.push(Finding {
                rule: "jev_claim_weak".to_string(),
                category: "judge".to_string(),
                severity: 0,
                detail: format!(
                    "claim {:?} is not supported by the evidence (support {:.0}%) and no longer counts towards the score",
                    res.findings[ci].rule,
                    cv.support[i] * 100.0
                ),
            });
        }
        res.findings.extend(extra);
        res.findings.push(Finding {
            rule: "jev_claims_reviewed".to_string(),
            category: "judge".to_string(),
            severity: 0,
            detail: format!(
                "{} payload claim(s) reviewed individually, {} defensible, {} not defensible (threshold {:.0}% support)",
                claims.len(),
                claims.len() - weak,
                weak,
                threshold * 100.0
            ),
        });
    }
}
