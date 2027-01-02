// stdin: JSON string per line -> JSON host that ptuf reads from WebFetch url, or null
use std::io::BufRead;
fn main(){ for l in std::io::stdin().lock().lines(){ let u:String=serde_json::from_str(&l.unwrap()).unwrap();
 let i=ptuf::HookInput{tool_name:"WebFetch".into(),tool_input:serde_json::json!({"url":u})};
 println!("{}",serde_json::json!(ptuf::facts::extract(&i).url.map(|u|u.host))); } }
