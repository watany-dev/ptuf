// stdin: {"tool":..,"input":..} per line -> "decision\trule"
use std::io::{BufRead,Write};
use ptuf::{HookInput,engine::Engine,config::Config};
fn main(){
 let e=Engine::with_config(Config::default()).unwrap();
 let o=std::io::stdout();let mut o=std::io::BufWriter::new(o.lock());
 for l in std::io::stdin().lock().lines(){
  let v:serde_json::Value=serde_json::from_str(&l.unwrap()).unwrap();
  let i:HookInput=serde_json::from_value(serde_json::json!({"tool_name":v["tool"],"tool_input":v["input"]})).unwrap();
  let d=e.decide(&i).decision;
  let s=format!("{d:?}");
  writeln!(o,"{}\t{}",s.split([' ','{']).next().unwrap(),d.rule_id().unwrap_or("")).unwrap();
 }}
