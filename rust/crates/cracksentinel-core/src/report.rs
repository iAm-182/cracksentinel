use chrono::Local;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::jev;
use crate::model::{FileResult, Summary, Verdict};

pub fn print_summary(sum: &Summary, top_n: usize) {
    println!();
    println!("================ SCAN SUMMARY ================");
    println!("Target files scanned : {}", sum.files_scanned);
    println!("Files skipped        : {}", sum.files_skipped);
    println!(
        "Bytes scanned        : {:.1} MB",
        sum.bytes_scanned as f64 / 1024.0 / 1024.0
    );
    println!("Duration             : {} ms", sum.duration_ms);
    println!("CLEAN                : {}", sum.clean);
    println!("SUSPICIOUS           : {}", sum.suspicious);
    println!("MALICIOUS            : {}", sum.malicious);
    println!("----------------------------------------------");

    let mut flagged: Vec<&FileResult> = sum
        .results
        .iter()
        .filter(|r| !r.skipped && r.verdict != Verdict::Clean)
        .collect();
    flagged.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    if flagged.len() > top_n {
        flagged.truncate(top_n);
    }
    if flagged.is_empty() {
        println!("No flagged files.");
        return;
    }
    println!("Top {} flagged files:", flagged.len());
    for r in &flagged {
        println!("\n[{}] score={}  {}", r.verdict, r.score, r.path);
        if !r.imphash.is_empty() {
            println!(
                "    imphash={} signed={} packer={}",
                r.imphash, r.signed, r.packer
            );
        }
        if let Some(ref ds) = r.download_source {
            if !ds.host_url.is_empty() || !ds.referrer_url.is_empty() {
                println!(
                    "    origin: zone={} host={} referrer={}",
                    ds.zone_name, ds.host_url, ds.referrer_url
                );
            }
        }
        if let Some(ref j) = r.judge {
            println!("    {}", j.summary);
        }
        for f in &r.findings {
            if f.severity <= 0 {
                continue;
            }
            println!("    - [{}] {}: {}", f.category, f.rule, f.detail);
        }
    }

    let mut disagree: Vec<&FileResult> = Vec::new();
    for r in &sum.results {
        if r.skipped {
            continue;
        }
        let Some(ref j) = r.judge else {
            continue;
        };
        let judge_mal = j.classification == jev::CLASS_TROJANIZED;
        let conflict = (r.verdict == Verdict::Malicious && !judge_mal)
            || (r.verdict == Verdict::Clean && judge_mal);
        if conflict {
            disagree.push(r);
        }
    }
    if !disagree.is_empty() {
        println!();
        println!("----------------------------------------------");
        println!(
            "NEEDS A HUMAN: {} file(s) where the scanner and the adjudicator disagree",
            disagree.len()
        );
        for r in disagree {
            let summary = r.judge.as_ref().map(|j| j.summary.as_str()).unwrap_or("");
            println!(
                "  - {}\n      scanner: {} ({})  |  adjudicator: {}",
                r.path, r.verdict, r.score, summary
            );
        }
    }
}

pub fn write_json(path: &Path, sum: &Summary) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(sum).map_err(|e| e.to_string())?;
    fs::write(path, data).map_err(|e| e.to_string())
}

pub fn write_markdown(path: &Path, sum: &Summary, target: &str) -> Result<(), String> {
    let mut sb = String::new();
    sb.push_str("# GameCrack Scanner Report\n\n");
    let _ = writeln!(sb, "- Target: `{target}`");
    let _ = writeln!(
        sb,
        "- Files scanned: {} (skipped {})",
        sum.files_scanned, sum.files_skipped
    );
    let _ = writeln!(
        sb,
        "- Bytes scanned: {:.1} MB",
        sum.bytes_scanned as f64 / 1024.0 / 1024.0
    );
    let _ = writeln!(sb, "- Duration: {} ms", sum.duration_ms);
    let _ = writeln!(
        sb,
        "- Verdict: CLEAN={} SUSPICIOUS={} MALICIOUS={}\n",
        sum.clean, sum.suspicious, sum.malicious
    );

    let mut flagged: Vec<&FileResult> = sum
        .results
        .iter()
        .filter(|r| !r.skipped && r.verdict != Verdict::Clean)
        .collect();
    flagged.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    sb.push_str("| Verdict | Score | File | Type | Judge | Top rule | Detail |\n");
    sb.push_str("|---|---|---|---|---|---|---|\n");
    for r in flagged {
        let (mut top, mut det) = ("-", "-");
        for f in &r.findings {
            if f.severity > 0 {
                top = &f.rule;
                det = &f.detail;
                break;
            }
        }
        let judge = if let Some(ref j) = r.judge {
            format!(
                "{} (troj {:.0}%, mal {:.0}%, conf {:.0}%)",
                j.classification,
                j.is_trojanized * 100.0,
                j.is_malicious * 100.0,
                j.confidence * 100.0
            )
        } else {
            "-".to_string()
        };
        let _ = writeln!(
            sb,
            "| {} | {} | `{}` | {} | {} | {} | {} |",
            r.verdict,
            r.score,
            r.path,
            r.file_type,
            judge,
            top,
            det.replace('|', r"\|")
        );
    }
    fs::write(path, sb).map_err(|e| e.to_string())
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_html(sum: &Summary, target: &str, tool_version: &str) -> String {
    let mut flagged: Vec<&FileResult> = Vec::new();
    let mut clean_rows: Vec<&FileResult> = Vec::new();
    for r in &sum.results {
        if r.skipped {
            continue;
        }
        if r.verdict == Verdict::Clean {
            clean_rows.push(r);
        } else {
            flagged.push(r);
        }
    }
    flagged.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    clean_rows.sort_by(|a, b| a.path.cmp(&b.path));
    let clean = clean_rows.len();

    let mut b = String::with_capacity(16 * 1024);
    b.push_str(
        r#"<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CrackSentinel report — "#,
    );
    b.push_str(&html_escape(target));
    b.push_str(
        r#"</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--fg:#e6edf3;--mut:#8b949e;
--mal:#f85149;--sus:#d29922;--cln:#3fb950;--acc:#58a6ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 ui-monospace,SFMono-Regular,"Cascadia Code",Consolas,monospace}
header{padding:22px 26px;border-bottom:1px solid var(--line);background:var(--panel)}
h1{margin:0 0 4px;font-size:18px;letter-spacing:.4px}
.sub{color:var(--mut);font-size:12px;word-break:break-all}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin-top:16px}
.card{background:#0d1117;border:1px solid var(--line);border-radius:8px;
padding:9px 15px;min-width:104px}
.card .n{font-size:22px;font-weight:700;line-height:1.1}
.card .l{color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.7px}
.mal{color:var(--mal)}.sus{color:var(--sus)}.cln{color:var(--cln)}.acc{color:var(--acc)}
main{padding:18px 26px 60px}
.bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:16px}
button{background:#21262d;color:var(--fg);border:1px solid var(--line);border-radius:6px;
padding:6px 13px;cursor:pointer;font:inherit;font-size:12px}
button:hover{border-color:var(--acc)}
button.on{background:var(--acc);color:#04121f;border-color:var(--acc);font-weight:600}
input{background:#0d1117;color:var(--fg);border:1px solid var(--line);border-radius:6px;
padding:6px 11px;font:inherit;font-size:12px;min-width:270px}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th{text-align:left;color:var(--mut);font-weight:600;font-size:11px;text-transform:uppercase;
letter-spacing:.6px;border-bottom:1px solid var(--line);padding:9px 10px;cursor:pointer;
white-space:nowrap;user-select:none}
th:hover{color:var(--acc)}
td{padding:8px 10px;border-bottom:1px solid #21262d;vertical-align:top}
tr.row{cursor:pointer}
tr.row:hover td{background:#161b22}
tr.hide{display:none}
.vd{font-weight:700;white-space:nowrap}
.sc{display:inline-block;min-width:34px;text-align:center;border-radius:4px;
padding:1px 7px;font-weight:700;font-size:12px}
.sc.mal{background:rgba(248,81,73,.16);color:var(--mal)}
.sc.sus{background:rgba(210,153,34,.16);color:var(--sus)}
.sc.cln{background:rgba(63,185,80,.14);color:var(--cln)}
.p{color:var(--acc);word-break:break-all}
.hash{color:var(--mut);font-size:11px}
details{margin-top:7px}
summary{cursor:pointer;color:var(--acc);font-size:12px;outline:none}
.finding{display:grid;grid-template-columns:52px 128px 1fr;gap:9px;
padding:5px 0;border-bottom:1px dotted #21262d;font-size:12px}
.finding .sv{text-align:right;font-weight:700}
.finding .rg{color:var(--acc)}
.finding .ct{color:var(--mut);font-size:11px}
.finding .dt{color:var(--fg);word-break:break-word}
.empty{color:var(--mut);padding:40px;text-align:center}
.jline{display:flex;gap:7px;align-items:center;margin-bottom:5px;flex-wrap:wrap}
.jt{color:var(--mut);font-size:11px}
footer{padding:16px 26px;color:var(--mut);font-size:11px;border-top:1px solid var(--line)}
@media(max-width:820px){.finding{grid-template-columns:44px 1fr}.finding .ct{grid-column:2}}
</style></head><body>
"#,
    );

    let generated = Local::now().format("%Y-%m-%d %H:%M:%S");
    let _ = writeln!(b, "<header>");
    let _ = writeln!(b, "<h1>CrackSentinel report</h1>");
    let _ = writeln!(
        b,
        "<div class=\"sub\">target: {}<br>tool: {} &middot; generated: {}</div>",
        html_escape(target),
        html_escape(tool_version),
        generated
    );
    b.push_str("<div class=\"cards\">");
    let mut card = |n: usize, label: &str, cls: &str| {
        let _ = write!(
            b,
            "<div class=\"card\"><div class=\"n {cls}\">{n}</div><div class=\"l\">{label}</div></div>"
        );
    };
    card(sum.malicious, "malicious", "mal");
    card(sum.suspicious, "suspicious", "sus");
    card(clean, "clean", "cln");
    card(sum.files_scanned, "scanned", "acc");
    card(sum.files_skipped, "skipped", "");
    let _ = write!(
        b,
        "<div class=\"card\"><div class=\"n acc\">{}</div><div class=\"l\">ms</div></div>",
        sum.duration_ms
    );
    b.push_str("</div></header>");

    b.push_str(r#"<section style="margin:18px 26px 0;padding:14px 18px;border-radius:10px;border:1px solid var(--line);background:var(--panel)">"#);
    if sum.malicious > 0 {
        let _ = write!(
            b,
            r#"<div class="mal" style="font-weight:700;font-size:14px">KESIMPULAN: TIDAK AMAN ({} File MALICIOUS) — JANGAN DIJALANKAN!</div><div class="sub" style="margin-top:4px;color:var(--fg)">Ditemukan indikasi malware kuat (stealer, koneksi webhook Discord/Telegram, perusak Defender, miner, atau dropper). Segera karantina atau hapus file merah di bawah.</div>"#,
            sum.malicious
        );
    } else if sum.suspicious > 0 {
        let _ = write!(
            b,
            r#"<div class="sus" style="font-weight:700;font-size:14px">KESIMPULAN: PERIKSA DETAIL ({} File SUSPICIOUS, 0 MALICIOUS)</div><div class="sub" style="margin-top:4px;color:var(--fg)">Jika temuan pada file crack (misal <code>steam_api64.dll</code>) hanya berupa kemampuan teknis crack (<code>imp_injection</code>, <code>imp_keylogger</code>, <code>packed</code>, <code>emu_steamapi</code>) tanpa indikasi curi password/webhook/script rahasia, game cenderung aman. Waspada bila ada <code>stealer</code>, <code>webhook</code>, <code>ps_encoded</code>, <code>archive_encrypted</code>, atau <code>masquerading_pe</code>.</div>"#,
            sum.suspicious
        );
    } else {
        let _ = write!(
            b,
            r#"<div class="cln" style="font-weight:700;font-size:14px">KESIMPULAN: AMAN DIMAINKAN ({clean} File Bersih)</div><div class="sub" style="margin-top:4px;color:var(--fg)">Seluruh file telah diperiksa dan tidak ditemukan indikator virus, stealer, miner, script tersembunyi, maupun penyamaran executable.</div>"#
        );
    }
    b.push_str("</section>");

    b.push_str(
        r#"<main>
<div class="bar">
<button class="on" data-f="all">All</button>
<button data-f="malicious">Malicious</button>
<button data-f="suspicious">Suspicious</button>
<button data-f="clean">Clean</button>
<input id="q" placeholder="filter by path, rule or detail...">
<span class="sub" id="cnt"></span>
</div>
"#,
    );

    if flagged.is_empty() && clean == 0 {
        b.push_str(r#"<div class="empty">No files were scanned.</div>"#);
    } else {
        b.push_str(
            r#"<table id="tbl"><thead><tr>
<th data-s="0">Verdict</th><th data-s="1">Score</th><th data-s="2">File</th>
<th data-s="3">Type</th><th data-s="4">SHA-256</th><th data-s="5">Findings</th>
</tr></thead><tbody>
"#,
        );
        for r in flagged.into_iter().chain(clean_rows.into_iter()) {
            write_html_row(&mut b, r);
        }
        b.push_str("</tbody></table>");
    }

    b.push_str(
        r#"</main>
<footer>CrackSentinel &middot; defensive scanner &middot; read the report, do not run the samples</footer>
<script>
(function(){
 var tb=document.getElementById('tbl'); if(!tb) return;
 var rows=Array.prototype.slice.call(tb.querySelectorAll('tbody tr'));
 var btns=Array.prototype.slice.call(document.querySelectorAll('.bar button'));
 var q=document.getElementById('q'), cnt=document.getElementById('cnt');
 var mode='all';
 function apply(){
  var term=(q.value||'').toLowerCase(), n=0;
  rows.forEach(function(r){
   var show = mode==='all' || r.dataset.v===mode;
   if(show && term){ show = (r.textContent||'').toLowerCase().indexOf(term)>=0; }
   r.classList.toggle('hide',!show); if(show) n++;
  });
  cnt.textContent=n+' shown';
 }
 btns.forEach(function(b){ b.addEventListener('click',function(){
   btns.forEach(function(x){x.classList.remove('on')}); b.classList.add('on');
   mode=b.dataset.f; apply();
 })});
 q.addEventListener('input',apply);
 tb.querySelectorAll('th').forEach(function(th){
  th.addEventListener('click',function(){
   var i=+th.dataset.s, asc=th.dataset.dir!=='asc';
   th.dataset.dir=asc?'asc':'desc';
   var body=tb.querySelector('tbody');
   var list=Array.prototype.slice.call(body.querySelectorAll('tr'));
   list.sort(function(a,b){
    var x=a.children[i].textContent.trim(), y=b.children[i].textContent.trim();
    var nx=parseFloat(x), ny=parseFloat(y);
    if(!isNaN(nx)&&!isNaN(ny)) return asc?nx-ny:ny-nx;
    return asc?x.localeCompare(y):y.localeCompare(x);
   });
   list.forEach(function(r){body.appendChild(r)});
  });
 });
 apply();
})();
</script>
</body></html>"#,
    );
    b
}

pub fn write_html(path: &Path, sum: &Summary, target: &str, tool_version: &str) -> Result<(), String> {
    let html = render_html(sum, target, tool_version);
    fs::write(path, html).map_err(|e| e.to_string())
}

fn write_html_row(b: &mut String, r: &FileResult) {
    let cls = match r.verdict {
        Verdict::Malicious => "mal",
        Verdict::Suspicious => "sus",
        Verdict::Clean => "cln",
    };
    let short = if r.sha256.len() > 16 {
        &r.sha256[..16]
    } else {
        &r.sha256
    };
    let v_str = r.verdict.as_str();
    let _ = write!(
        b,
        "<tr class=\"row\" data-v=\"{}\"><td class=\"vd {cls}\">{v_str}</td><td><span class=\"sc {cls}\">{}</span></td><td class=\"p\">{}</td><td>{}</td><td class=\"hash\">{}</td><td>",
        v_str.to_ascii_lowercase(),
        r.score,
        html_escape(&r.path),
        html_escape(&r.file_type),
        html_escape(short)
    );
    if let Some(ref j) = r.judge {
        let jc = match j.classification.as_str() {
            jev::CLASS_LEGITIMATE | jev::CLASS_UTILITY => "cln",
            jev::CLASS_TROJANIZED => "mal",
            _ => "sus",
        };
        let _ = write!(
            b,
            "<div class=\"jline\"><span class=\"sc {jc}\">{}</span><span class=\"jt\">trojanized {:.0}% &middot; malicious {:.0}% &middot; conf {:.0}%</span></div>",
            html_escape(&j.classification),
            j.is_trojanized * 100.0,
            j.is_malicious * 100.0,
            j.confidence * 100.0
        );
    }
    if r.findings.is_empty() {
        b.push_str("<span class=\"ct\">no findings</span>");
    } else {
        let n = r.findings.iter().filter(|f| f.severity > 0).count();
        let _ = write!(
            b,
            "<details><summary>{n} finding(s) &middot; {}</summary>",
            html_escape(&top_rules(r))
        );
        for f in &r.findings {
            let scls = if f.severity >= 70 {
                "mal"
            } else if f.severity > 0 {
                "sus"
            } else {
                "cln"
            };
            let _ = write!(
                b,
                "<div class=\"finding\"><div class=\"sv {scls}\">{}</div><div><div class=\"rg\">{}</div><div class=\"ct\">{}</div></div><div class=\"dt\">{}</div></div>",
                f.severity,
                html_escape(&f.rule),
                html_escape(&f.category),
                html_escape(&f.detail)
            );
        }
        if !r.imphash.is_empty() {
            let _ = write!(
                b,
                "<div class=\"finding\"><div class=\"sv cln\">0</div><div><div class=\"rg\">imphash</div><div class=\"ct\">pe</div></div><div class=\"dt\">{} (signed={}, packer={})</div></div>",
                html_escape(&r.imphash),
                r.signed,
                html_escape(&r.packer)
            );
        }
        if let Some(ref ds) = r.download_source {
            if !ds.host_url.is_empty() || !ds.referrer_url.is_empty() {
                let _ = write!(
                    b,
                    "<div class=\"finding\"><div class=\"sv cln\">0</div><div><div class=\"rg\">download_origin</div><div class=\"ct\">motw</div></div><div class=\"dt\">zone={} host={} referrer={}</div></div>",
                    html_escape(&ds.zone_name),
                    html_escape(&ds.host_url),
                    html_escape(&ds.referrer_url)
                );
            }
        }
        b.push_str("</details>");
    }
    b.push_str("</td></tr>");
}

fn top_rules(r: &FileResult) -> String {
    let parts: Vec<&str> = r
        .findings
        .iter()
        .filter(|f| f.severity > 0)
        .take(4)
        .map(|f| f.rule.as_str())
        .collect();
    if parts.is_empty() {
        "-".to_string()
    } else {
        parts.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Finding;

    #[test]
    fn html_report_escapes_untrusted_paths_and_details() {
        let sum = Summary {
            files_scanned: 1,
            malicious: 1,
            results: vec![FileResult {
                path: r"C:\tmp\<script>alert(1)</script>.exe".to_string(),
                file_type: "pe".to_string(),
                score: 90,
                verdict: Verdict::Malicious,
                findings: vec![Finding {
                    rule: "discord_webhook".to_string(),
                    category: "c2".to_string(),
                    severity: 45,
                    detail: "<img src=x onerror=alert(1)>".to_string(),
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let html = render_html(&sum, "<evil>", "2.6.0");
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<img src=x"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("KESIMPULAN: TIDAK AMAN"));
    }
}
