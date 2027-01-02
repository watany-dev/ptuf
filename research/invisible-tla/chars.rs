// every scalar value x {first, later} in a file -> is the Read asked about?
use ptuf::{HookInput,engine::Engine,config::Config};
fn main(){
 let ts:Vec<_>=(0..8u32).map(|t| std::thread::spawn(move||{
  let e=Engine::with_config(Config::default()).unwrap();
  let p=format!("/dev/shm/inv/c{t}.txt"); let mut out=vec![];
  let i:HookInput=serde_json::from_value(serde_json::json!({"tool_name":"Read","tool_input":{"file_path":p}})).unwrap();
  for c in (0..0x110000u32).filter(|c|c%8==t){ let Some(ch)=char::from_u32(c) else{continue};
   for first in [true,false]{
    std::fs::write(&p,if first{format!("{ch}x")}else{format!("a{ch}x")}).unwrap();
    if e.decide(&i).decision.rule_id()==Some("core.injection.invisible-chars"){out.push((first,c));}
   }} out})).collect();
 for t in ts{for (f,c) in t.join().unwrap(){println!("{} {c}",if f{"F"}else{"R"});}}
}
