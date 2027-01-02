use std::io::BufRead;
use ptuf::{HookInput,engine::Engine,config::Config};
fn main(){let p=std::env::args().nth(1).unwrap();let mut c=Config::default();c.audit.include_allowed=true;c.audit.path=Some(p.into());
 let e=Engine::with_config(c).unwrap();
 for l in std::io::stdin().lock().lines(){let s:String=serde_json::from_str(&l.unwrap()).unwrap();
  let i:HookInput=serde_json::from_value(serde_json::json!({"tool_name":"Bash","tool_input":{"command":s}})).unwrap();e.decide(&i);}}
