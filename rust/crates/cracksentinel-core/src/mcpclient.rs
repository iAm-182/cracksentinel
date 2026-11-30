use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::procutil::hide_window;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tool {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(rename = "inputSchema", default)]
    pub input_schema: Value,
}

struct Inner {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
    closed: bool,
}

pub struct Client {
    inner: Arc<Mutex<Inner>>,
}

impl Client {
    pub fn spawn(command: &[String], env: &[(String, String)], timeout: Duration) -> Result<Self, String> {
        if command.is_empty() {
            return Err("empty command".to_string());
        }
        let mut cmd = Command::new(&command[0]);
        if command.len() > 1 {
            cmd.args(&command[1..]);
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        hide_window(&mut cmd);

        let mut child = cmd.spawn().map_err(|e| e.to_string())?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "failed to open stdin".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "failed to open stdout".to_string())?;

        let inner = Arc::new(Mutex::new(Inner {
            child,
            stdin: BufWriter::new(stdin),
            stdout: BufReader::with_capacity(1 << 20, stdout),
            next_id: 1,
            closed: false,
        }));

        if !timeout.is_zero() {
            let weak = Arc::downgrade(&inner);
            std::thread::spawn(move || {
                std::thread::sleep(timeout);
                if let Some(arc) = weak.upgrade() {
                    if let Ok(mut g) = arc.lock() {
                        if !g.closed {
                            g.closed = true;
                            let _ = g.child.kill();
                            let _ = g.child.wait();
                        }
                    }
                }
            });
        }

        Ok(Self { inner })
    }

    pub fn initialize(&self, name: &str) -> Result<(), String> {
        self.call(
            "initialize",
            serde_json::json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": name, "version": "1.0.0" }
            }),
        )?;
        self.notify("notifications/initialized")
    }

    pub fn list_tools(&self) -> Result<Vec<Tool>, String> {
        let res = self.call("tools/list", serde_json::json!({}))?;
        #[derive(Deserialize)]
        struct Out {
            #[serde(default)]
            tools: Vec<Tool>,
        }
        let out: Out = serde_json::from_value(res).map_err(|e| e.to_string())?;
        Ok(out.tools)
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let mut g = self.inner.lock().map_err(|_| "client lock poisoned".to_string())?;
        if g.closed {
            return Err("client closed".to_string());
        }
        let id = g.next_id;
        g.next_id += 1;
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut bytes = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        g.stdin.write_all(&bytes).map_err(|e| e.to_string())?;
        g.stdin.flush().map_err(|e| e.to_string())?;

        let mut line = String::new();
        loop {
            line.clear();
            let n = g.stdout.read_line(&mut line).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("server closed stream".to_string());
            }
            let Ok(msg) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let Some(got_id) = msg.get("id").and_then(|v| v.as_i64()) else {
                continue;
            };
            if got_id != id {
                continue;
            }
            if let Some(err_obj) = msg.get("error") {
                let code = err_obj.get("code").and_then(|v| v.as_i64()).unwrap_or(0);
                let message = err_obj
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                return Err(format!("rpc error {code}: {message}"));
            }
            return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    pub fn call_tool(&self, name: &str, args: Value) -> Result<Value, String> {
        self.call(
            "tools/call",
            serde_json::json!({
                "name": name,
                "arguments": args
            }),
        )
    }

    pub fn call_tool_text(&self, name: &str, args: Value) -> Result<String, String> {
        let res = self.call_tool(name, args)?;
        #[derive(Deserialize)]
        struct Item {
            #[serde(rename = "type", default)]
            kind: String,
            #[serde(default)]
            text: String,
        }
        #[derive(Deserialize)]
        struct Out {
            #[serde(default)]
            content: Vec<Item>,
            #[serde(rename = "isError", default)]
            is_error: bool,
        }
        let out: Out = serde_json::from_value(res).map_err(|e| e.to_string())?;
        if out.is_error {
            let msg = out
                .content
                .first()
                .map(|c| c.text.clone())
                .unwrap_or_else(|| "tool error".to_string());
            return Err(msg);
        }
        let mut sb = String::new();
        for c in out.content {
            if c.kind == "text" {
                sb.push_str(&c.text);
                sb.push('\n');
            }
        }
        Ok(sb)
    }

    pub fn notify(&self, method: &str) -> Result<(), String> {
        let mut g = self.inner.lock().map_err(|_| "client lock poisoned".to_string())?;
        if g.closed {
            return Err("client closed".to_string());
        }
        let msg = serde_json::json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": {}
        });
        let mut bytes = serde_json::to_vec(&msg).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        g.stdin.write_all(&bytes).map_err(|e| e.to_string())?;
        g.stdin.flush().map_err(|e| e.to_string())
    }

    pub fn close(&self) {
        if let Ok(mut g) = self.inner.lock() {
            if g.closed {
                return;
            }
            g.closed = true;
            let _ = g.child.kill();
            let _ = g.child.wait();
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}
