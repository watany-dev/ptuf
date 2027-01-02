// stdin: JSONL {"dir":D,"agent":A,"body":{..}}; stdout: JSONL {"rc":n,"out":..,"err":..}. In-process `ptuf hook A`.
use std::io::{BufRead, Write};
fn main() {
    let o = std::io::stdout(); let mut o = std::io::BufWriter::new(o.lock());
    for l in std::io::stdin().lock().lines() {
        let v: serde_json::Value = serde_json::from_str(&l.unwrap()).unwrap();
        std::env::set_current_dir(v["dir"].as_str().unwrap()).unwrap();
        let (g, c) = ptuf::cli::parse(&["hook".to_string(), v["agent"].as_str().unwrap().to_string()]).unwrap_or_else(|_| panic!("args"));
        let (mut a, mut b) = (Vec::new(), Vec::new());
        let rc = ptuf::cli::run(g, c, v["body"].to_string().as_bytes(), &mut a, &mut b);
        writeln!(o, "{}", serde_json::json!({"rc":rc,"out":String::from_utf8_lossy(&a),"err":String::from_utf8_lossy(&b)})).unwrap();
    }
}
