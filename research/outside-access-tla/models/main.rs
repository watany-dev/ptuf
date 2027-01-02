// stdin: JSONL {"dir":D,"tool":T,"input":{..}}; stdout: "decision\trule\tjudged path"
use std::{collections::HashMap, io::{BufRead, Write}};
fn main() {
    let mut engines: HashMap<String, ptuf::Engine> = HashMap::new();
    let out = std::io::stdout(); let mut out = std::io::BufWriter::new(out.lock());
    for line in std::io::stdin().lock().lines() {
        let v: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
        let dir = v["dir"].as_str().unwrap().to_string();
        std::env::set_current_dir(&dir).unwrap();
        let e = engines.entry(dir).or_insert_with(|| ptuf::Engine::for_cwd().unwrap());
        let o = e.decide(&ptuf::HookInput { tool_name: v["tool"].as_str().unwrap().into(), tool_input: v["input"].clone() });
        let d = o.decision;
        let k = match &d { ptuf::Decision::Allow => "allow", ptuf::Decision::Monitor{..} => "monitor", ptuf::Decision::Ask{..} => "ask", ptuf::Decision::Deny{..} => "deny" };
        let j = d.reason().and_then(|r| r.split("(resolved ").nth(1)).and_then(|r| r.split(") falls").next()).unwrap_or("");
        writeln!(out, "{k}\t{}\t{}", d.rule_id().unwrap_or(""), j.replace('\n', "?")).unwrap();
    }
}
