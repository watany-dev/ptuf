#![allow(warnings)]
use std::io::{BufRead, Write};
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}, Mutex};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    // drv REPO IN OUT THREADS ; cwd must be REPO
    let lines: Arc<Vec<String>> = Arc::new(std::fs::read_to_string(&a[2]).unwrap().lines().map(String::from).collect());
    let n = lines.len();
    let next = Arc::new(AtomicUsize::new(0));
    let res: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![String::new(); n]));
    std::panic::set_hook(Box::new(|_| {}));
    let hs: Vec<_> = (0..a[4].parse::<usize>().unwrap()).map(|_| {
        let (lines, next, res, repo) = (lines.clone(), next.clone(), res.clone(), a[1].clone());
        std::thread::Builder::new().stack_size(8<<20).spawn(move || {
            let eng = ptuf::Engine::new(Some(std::path::Path::new(&repo))).unwrap();
            loop {
                let i = next.fetch_add(64, Ordering::SeqCst);
                if i >= n { break; }
                let mut out = vec![];
                for j in i..(i+64).min(n) {
                    let input: ptuf::HookInput = serde_json::from_str(&lines[j]).unwrap();
                    let t = std::time::Instant::now();
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| eng.decide(&input).decision));
                    let us = t.elapsed().as_micros();
                    out.push(match r { Ok(d) => format!("{:?}\t{}\t{}", d.kind(), d.rule_id().unwrap_or("-"), us), Err(_) => format!("PANIC\t-\t{us}") });
                }
                let mut g = res.lock().unwrap();
                for (k, o) in out.into_iter().enumerate() { g[i+k] = o; }
            }
        }).unwrap()
    }).collect();
    for h in hs { h.join().unwrap(); }
    std::fs::write(&a[3], res.lock().unwrap().join("\n") + "\n").unwrap();
}
