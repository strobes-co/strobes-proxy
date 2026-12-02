//! Fuzzer: customised attacks that place payloads at `§`-marked positions of a
//! request template and record each response.

use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{
    sync::{watch, Semaphore},
    task::JoinSet,
};

use crate::{
    proxy::send_upstream,
    state::{now_ms, parse_raw_request, AppState},
};

pub const MAX_REQUESTS: usize = 100_000;
const MARK: char = '§';

#[derive(Deserialize)]
pub struct AttackSpec {
    #[serde(default)]
    pub name: String,
    /// `scheme://host[:port]` that relative request targets resolve against.
    pub base: String,
    /// Raw request with `§`-delimited positions.
    pub template: String,
    /// sniper | battering_ram | pitchfork | cluster_bomb
    pub attack_type: String,
    pub payload_sets: Vec<Vec<String>>,
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    #[serde(default)]
    pub delay_ms: u64,
    #[serde(default)]
    pub grep_match: Vec<String>,
    #[serde(default)]
    pub grep_extract: Vec<String>,
    #[serde(default)]
    pub grep_payloads: bool,
}

fn default_concurrency() -> usize {
    10
}

#[derive(Clone, Serialize)]
pub struct AttackResult {
    pub n: usize,
    pub position: Option<usize>,
    pub payloads: Vec<String>,
    pub status: Option<u16>,
    pub length: Option<usize>,
    pub time_ms: u64,
    pub error: Option<String>,
    pub grep: Vec<bool>,
    pub extract: Vec<String>,
    pub reflected: bool,
    pub flow_id: Option<u64>,
}

pub struct Attack {
    pub id: u64,
    pub name: String,
    pub created: u64,
    pub attack_type: String,
    pub base: String,
    pub grep_match: Vec<String>,
    pub grep_extract: Vec<String>,
    pub total: usize,
    pub done: AtomicUsize,
    pub errors: AtomicUsize,
    pub results: Mutex<Vec<AttackResult>>,
    control: watch::Sender<String>,
}

impl Attack {
    pub fn status(&self) -> String {
        self.control.borrow().clone()
    }

    pub fn summary(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "created": self.created,
            "attack_type": self.attack_type,
            "base": self.base,
            "grep_match": self.grep_match,
            "grep_extract": self.grep_extract,
            "total": self.total,
            "done": self.done.load(Ordering::Relaxed),
            "errors": self.errors.load(Ordering::Relaxed),
            "state": self.status(),
        })
    }

    /// running | paused | stopped. Finished attacks can't be changed.
    pub fn control(&self, to: &str) -> bool {
        let cur = self.status();
        if cur == "finished" || cur == "stopped" {
            return false;
        }
        self.control.send_replace(to.to_string());
        true
    }
}

enum Seg {
    Lit(String),
    Pos(String),
}

fn segments(t: &str) -> Result<Vec<Seg>, String> {
    let parts: Vec<&str> = t.split(MARK).collect();
    if parts.len() % 2 == 0 {
        return Err("unbalanced § markers: every position needs an opening and a closing §".into());
    }
    Ok(parts
        .into_iter()
        .enumerate()
        .map(|(i, p)| if i % 2 == 0 { Seg::Lit(p.to_string()) } else { Seg::Pos(p.to_string()) })
        .collect())
}

struct Item {
    position: Option<usize>,
    values: Vec<Option<String>>,
    payloads: Vec<String>,
}

fn plan(n: usize, kind: &str, sets: &[Vec<String>]) -> Result<Vec<Item>, String> {
    let set = |i: usize| sets.get(i).ok_or_else(|| format!("payload set {} is missing", i + 1));
    let too_many = |total: usize| {
        if total > MAX_REQUESTS {
            Err(format!("attack would send {total} requests; the limit is {MAX_REQUESTS}"))
        } else {
            Ok(())
        }
    };
    let mut items = Vec::new();
    if n == 0 {
        // No positions: send the base request once per payload (e.g. null payloads).
        let s = set(0)?;
        too_many(s.len())?;
        for p in s {
            items.push(Item { position: None, values: vec![], payloads: vec![p.clone()] });
        }
        return Ok(items);
    }
    match kind {
        "sniper" => {
            let s = set(0)?;
            too_many(n * s.len())?;
            for pos in 0..n {
                for p in s {
                    let mut values = vec![None; n];
                    values[pos] = Some(p.clone());
                    items.push(Item { position: Some(pos), values, payloads: vec![p.clone()] });
                }
            }
        }
        "battering_ram" => {
            let s = set(0)?;
            too_many(s.len())?;
            for p in s {
                items.push(Item { position: None, values: vec![Some(p.clone()); n], payloads: vec![p.clone()] });
            }
        }
        "pitchfork" => {
            let sets: Vec<&Vec<String>> = (0..n).map(set).collect::<Result<_, _>>()?;
            let len = sets.iter().map(|s| s.len()).min().unwrap_or(0);
            too_many(len)?;
            for i in 0..len {
                let payloads: Vec<String> = sets.iter().map(|s| s[i].clone()).collect();
                items.push(Item { position: None, values: payloads.iter().cloned().map(Some).collect(), payloads });
            }
        }
        "cluster_bomb" => {
            let sets: Vec<&Vec<String>> = (0..n).map(set).collect::<Result<_, _>>()?;
            let total = sets.iter().try_fold(1usize, |acc, s| acc.checked_mul(s.len())).unwrap_or(usize::MAX);
            too_many(total)?;
            if total == 0 {
                return Ok(items);
            }
            // Odometer: the first position changes fastest.
            let mut idx = vec![0usize; n];
            for _ in 0..total {
                let payloads: Vec<String> = (0..n).map(|k| sets[k][idx[k]].clone()).collect();
                items.push(Item { position: None, values: payloads.iter().cloned().map(Some).collect(), payloads });
                for k in 0..n {
                    idx[k] += 1;
                    if idx[k] < sets[k].len() {
                        break;
                    }
                    idx[k] = 0;
                }
            }
        }
        other => return Err(format!("unknown attack type {other:?}")),
    }
    Ok(items)
}

fn build(segs: &[Seg], values: &[Option<String>]) -> String {
    let mut out = String::new();
    let mut k = 0;
    for s in segs {
        match s {
            Seg::Lit(t) => out.push_str(t),
            Seg::Pos(orig) => {
                out.push_str(values.get(k).and_then(|v| v.as_deref()).unwrap_or(orig));
                k += 1;
            }
        }
    }
    out
}

pub fn start(state: Arc<AppState>, spec: AttackSpec) -> Result<u64, String> {
    let segs = segments(&spec.template)?;
    let n = segs.iter().filter(|s| matches!(s, Seg::Pos(_))).count();
    let items = plan(n, &spec.attack_type, &spec.payload_sets)?;
    if items.is_empty() {
        return Err("the attack has no requests to send (are the payload sets empty?)".into());
    }
    // Validate the template parses before starting.
    parse_raw_request(&build(&segs, &[]), &spec.base)?;
    let extract: Vec<Regex> = spec
        .grep_extract
        .iter()
        .map(|r| Regex::new(r).map_err(|e| format!("extract regex {r:?}: {e}")))
        .collect::<Result<_, _>>()?;

    let id = state.next_attack.fetch_add(1, Ordering::Relaxed);
    let (control, _) = watch::channel("running".to_string());
    let attack = Arc::new(Attack {
        id,
        name: if spec.name.is_empty() { format!("Attack {id}") } else { spec.name.clone() },
        created: now_ms(),
        attack_type: spec.attack_type.clone(),
        base: spec.base.clone(),
        grep_match: spec.grep_match.clone(),
        grep_extract: spec.grep_extract.clone(),
        total: items.len(),
        done: AtomicUsize::new(0),
        errors: AtomicUsize::new(0),
        results: Mutex::new(Vec::new()),
        control,
    });
    state.attacks.lock().unwrap().insert(id, attack.clone());
    state.emit_volatile(json!({"type": "attack", "attack": attack.summary()}));
    state.log("info", "Fuzzer", format!("{} started: {} requests to {}", attack.name, attack.total, spec.base));
    tokio::spawn(run(state, attack, segs, items, spec, extract));
    Ok(id)
}

async fn run(
    state: Arc<AppState>,
    attack: Arc<Attack>,
    segs: Vec<Seg>,
    items: Vec<Item>,
    spec: AttackSpec,
    extract: Vec<Regex>,
) {
    let sem = Arc::new(Semaphore::new(spec.concurrency.clamp(1, 200)));
    let grep: Arc<Vec<String>> = Arc::new(spec.grep_match.iter().map(|g| g.to_lowercase()).collect());
    let extract = Arc::new(extract);
    let mut rx = attack.control.subscribe();
    let mut set = JoinSet::new();
    let mut last_progress = Instant::now();

    'outer: for (i, item) in items.into_iter().enumerate() {
        loop {
            let st = rx.borrow_and_update().clone();
            match st.as_str() {
                "stopped" => break 'outer,
                "paused" => {
                    if rx.changed().await.is_err() {
                        break 'outer;
                    }
                }
                _ => break,
            }
        }
        let permit = sem.clone().acquire_owned().await.unwrap();
        if spec.delay_ms > 0 && i > 0 {
            tokio::time::sleep(Duration::from_millis(spec.delay_ms)).await;
        }
        let text = build(&segs, &item.values);
        let (st, at, grep, extract) = (state.clone(), attack.clone(), grep.clone(), extract.clone());
        let base = spec.base.clone();
        let grep_payloads = spec.grep_payloads;
        set.spawn(async move {
            let _permit = permit;
            let r = exec(&st, i + 1, item, &text, &base, &grep, &extract, grep_payloads).await;
            if r.error.is_some() {
                at.errors.fetch_add(1, Ordering::Relaxed);
            }
            at.done.fetch_add(1, Ordering::Relaxed);
            at.results.lock().unwrap().push(r.clone());
            st.emit_volatile(json!({"type": "attack_result", "attack": at.id, "result": r}));
        });
        // Drain finished tasks so the set doesn't grow without bound.
        while set.try_join_next().is_some() {}
        if last_progress.elapsed() > Duration::from_millis(500) {
            last_progress = Instant::now();
            state.emit_volatile(json!({"type": "attack", "attack": attack.summary()}));
        }
    }
    while set.join_next().await.is_some() {}
    if attack.status() != "stopped" {
        attack.control.send_replace("finished".into());
    }
    state.emit_volatile(json!({"type": "attack", "attack": attack.summary()}));
    state.log(
        "info",
        "Fuzzer",
        format!(
            "{} {}: {} of {} requests sent, {} errors",
            attack.name,
            attack.status(),
            attack.done.load(Ordering::Relaxed),
            attack.total,
            attack.errors.load(Ordering::Relaxed)
        ),
    );
}

#[allow(clippy::too_many_arguments)]
async fn exec(
    state: &Arc<AppState>,
    n: usize,
    item: Item,
    text: &str,
    base: &str,
    grep: &[String],
    extract: &[Regex],
    grep_payloads: bool,
) -> AttackResult {
    let mut r = AttackResult {
        n,
        position: item.position.map(|p| p + 1),
        payloads: item.payloads,
        status: None,
        length: None,
        time_ms: 0,
        error: None,
        grep: vec![false; grep.len()],
        extract: vec![String::new(); extract.len()],
        reflected: false,
        flow_id: None,
    };
    let req = match parse_raw_request(text, base) {
        Ok(mut q) => {
            if state.settings().jar_fuzzer {
                state.jar_apply(&mut q);
            }
            crate::sessions::apply(state, "fuzzer", &mut q).await;
            q
        }
        Err(e) => {
            r.error = Some(e);
            return r;
        }
    };
    let flow_id = state.new_flow(req.clone(), "fuzzer");
    r.flow_id = Some(flow_id);
    let started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(30), send_upstream(state, &req)).await;
    r.time_ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(Ok((resp, ip))) => {
            let mut hay = String::new();
            for (k, v) in &resp.headers {
                hay.push_str(&format!("{k}: {v}\r\n"));
            }
            hay.push_str("\r\n");
            hay.push_str(&String::from_utf8_lossy(&resp.body));
            let lower = hay.to_lowercase();
            for (i, g) in grep.iter().enumerate() {
                r.grep[i] = !g.is_empty() && lower.contains(g.as_str());
            }
            for (i, re) in extract.iter().enumerate() {
                if let Some(c) = re.captures(&hay) {
                    let m = c.get(1).or_else(|| c.get(0)).map(|m| m.as_str()).unwrap_or("");
                    r.extract[i] = m.chars().take(200).collect();
                }
            }
            r.reflected = grep_payloads && r.payloads.iter().any(|p| !p.is_empty() && hay.contains(p.as_str()));
            r.status = Some(resp.status);
            r.length = Some(resp.body.len());
            let ms = r.time_ms;
            state.update_flow(flow_id, |f| {
                f.resp = Some(resp);
                f.ip = ip;
                f.duration_ms = Some(ms);
                f.state = "done".into();
            });
        }
        Ok(Err(e)) => r.error = Some(format!("{e:#}")),
        Err(_) => r.error = Some("timed out after 30 s".into()),
    }
    if let Some(e) = &r.error {
        let (e, ms) = (e.clone(), r.time_ms);
        state.update_flow(flow_id, |f| {
            f.error = Some(e);
            f.duration_ms = Some(ms);
            f.state = "error".into();
        });
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn attack_modes() {
        let sets = vec![s(&["a", "b"]), s(&["1", "2", "3"])];
        assert_eq!(plan(2, "sniper", &sets).unwrap().len(), 4);
        assert_eq!(plan(2, "battering_ram", &sets).unwrap().len(), 2);
        assert_eq!(plan(2, "pitchfork", &sets).unwrap().len(), 2);
        let cb = plan(2, "cluster_bomb", &sets).unwrap();
        assert_eq!(cb.len(), 6);
        assert_eq!(cb[0].payloads, s(&["a", "1"]));
        assert_eq!(cb[1].payloads, s(&["b", "1"]));
        assert_eq!(cb[5].payloads, s(&["b", "3"]));
    }

    #[test]
    fn build_fills_positions() {
        let segs = segments("GET /?a=§x§&b=§y§ HTTP/1.1").unwrap();
        let sn = plan(2, "sniper", &[s(&["P"])]).unwrap();
        assert_eq!(build(&segs, &sn[0].values), "GET /?a=P&b=y HTTP/1.1");
        assert_eq!(build(&segs, &sn[1].values), "GET /?a=x&b=P HTTP/1.1");
        assert!(segments("a§b").is_err());
    }
}
