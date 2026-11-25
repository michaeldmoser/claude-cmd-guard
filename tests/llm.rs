use claude_cmd_guard::config::{Action, Config};
use claude_cmd_guard::llm::{Review, review};
use claude_cmd_guard::scan::scan;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

fn fake_ollama(label: &str) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let content = serde_json::json!({"reason": "test", "label": label}).to_string();
    let body = serde_json::json!({"message": {"content": content}}).to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut buf = vec![0u8; 65536];
            let mut req = String::new();
            loop {
                let n = stream.read(&mut buf).unwrap();
                req.push_str(&String::from_utf8_lossy(&buf[..n]));
                if let Some((head, rest)) = req.split_once("\r\n\r\n") {
                    let len = head
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").map(|v| v.trim().parse::<usize>().unwrap()))
                        .unwrap_or(0);
                    if rest.len() >= len {
                        break;
                    }
                }
            }
            log.lock().unwrap().push(req);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (addr, seen)
}

fn cfg(endpoint: &str, enabled: bool) -> Config {
    Config::parse(&format!(
        r#"
[[guarded]]
name = "kubectl"
[llm]
enabled = {enabled}
endpoint = "{endpoint}"
timeout_ms = 2000
context = "- prod markers: -production"
"#
    ))
    .unwrap()
}

const UNRESOLVED: &str = r#"T=$(command -v tmux); $T list-sessions"#;

fn reviewed(command: &str, c: &Config) -> claude_cmd_guard::scan::Report {
    let mut r = scan(command, c);
    review(&mut r, c, command);
    r
}

#[test]
fn a_safe_verdict_hands_an_unresolved_command_back_to_the_normal_flow() {
    let (url, seen) = fake_ollama("safe");
    let r = reviewed(UNRESOLVED, &cfg(&url, true));
    assert_eq!(r.action(), None);
    assert!(matches!(r.llm, Some(Review::Verdict { ref label, .. }) if label == "safe"));
    let req = seen.lock().unwrap().join("");
    assert!(req.contains("command name is built at runtime"), "{req}");
    assert!(req.contains("prod markers"), "{req}");
}

#[test]
fn any_other_verdict_keeps_the_prompt() {
    for label in ["risky", "dangerous"] {
        let (url, _) = fake_ollama(label);
        assert_eq!(reviewed(UNRESOLVED, &cfg(&url, true)).action(), Some(Action::Ask), "{label}");
    }
}

#[test]
fn an_unreachable_model_fails_closed() {
    let r = reviewed(UNRESOLVED, &cfg("http://127.0.0.1:9", true));
    assert_eq!(r.action(), Some(Action::Ask));
    assert!(matches!(r.llm, Some(Review::Failed(_))));
}

#[test]
fn a_guarded_ask_is_never_sent_to_the_model() {
    let (url, seen) = fake_ollama("safe");
    for cmd in ["kubectl delete pod x", r#"kubectl delete pod x; $T ls"#] {
        let r = reviewed(cmd, &cfg(&url, true));
        assert_eq!(r.action(), Some(Action::Ask), "{cmd}");
        assert_eq!(r.llm, None, "{cmd}");
    }
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn the_model_is_only_consulted_when_enabled() {
    let (url, seen) = fake_ollama("safe");
    assert_eq!(reviewed(UNRESOLVED, &cfg(&url, false)).action(), Some(Action::Ask));
    assert_eq!(reviewed("ls", &cfg(&url, true)).llm, None);
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn a_project_config_cannot_enable_the_model() {
    let (url, seen) = fake_ollama("safe");
    let mut c = Config::parse("[[guarded]]\nname = \"kubectl\"\n").unwrap();
    c.merge_project_for_test(cfg(&url, true));
    assert_eq!(reviewed(UNRESOLVED, &c).action(), Some(Action::Ask));
    assert!(seen.lock().unwrap().is_empty());
}
