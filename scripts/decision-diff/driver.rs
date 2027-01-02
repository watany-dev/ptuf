//! Judges every line of a JSONL file of hook inputs, one `KIND<TAB>RULE`
//! line per input. `compare.py` builds it once per version of ptuf.
//!
//! Usage: driver REPO INPUT OUTPUT THREADS, run inside REPO.
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let text = std::fs::read_to_string(&args[2]).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let next = AtomicUsize::new(0);
    let results = Mutex::new(vec![String::new(); lines.len()]);
    std::panic::set_hook(Box::new(|_| {}));
    std::thread::scope(|scope| {
        for _ in 0..args[4].parse::<usize>().unwrap() {
            scope.spawn(|| {
                let engine = ptuf::Engine::new(Some(Path::new(&args[1]))).unwrap();
                loop {
                    let at = next.fetch_add(1, Ordering::Relaxed);
                    let Some(line) = lines.get(at) else { break };
                    let input: ptuf::HookInput = serde_json::from_str(line).unwrap();
                    // A panic is a result to report, not a reason to stop.
                    let judge = std::panic::AssertUnwindSafe(|| engine.decide(&input).decision);
                    let result = std::panic::catch_unwind(judge).map_or_else(
                        |_| "Panic\t-".to_owned(),
                        |d| format!("{:?}\t{}", d.kind(), d.rule_id().unwrap_or("-")),
                    );
                    results.lock().unwrap()[at] = result;
                }
            });
        }
    });
    let out: String = results.into_inner().unwrap().iter().map(|r| format!("{r}\n")).collect();
    std::fs::write(&args[3], out).unwrap();
}
