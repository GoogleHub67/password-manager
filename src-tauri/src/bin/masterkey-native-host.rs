use masterkey_lib::vault;
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;
fn database_path() -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("APPDATA").map(PathBuf::from).ok_or_else(|| "APPDATA unavailable".to_string())?;
    #[cfg(target_os = "linux")]
    let base = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share"))).ok_or_else(|| "User data directory unavailable".to_string())?;
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    return Err("Browser host supports Windows and Linux only".into());
    Ok(base.join("com.googlehub67.masterkey").join("vault.sqlite3"))
}
fn origin(value: &str) -> Option<String> {
    let (scheme, rest) = value.trim().split_once("://").unwrap_or(("https", value.trim()));
    if scheme != "http" && scheme != "https" { return None; }
    let mut authority = rest.split(['/', '?', '#']).next()?.trim().to_ascii_lowercase();
    if scheme == "https" && authority.ends_with(":443") { authority.truncate(authority.len()-4); }
    if scheme == "http" && authority.ends_with(":80") { authority.truncate(authority.len()-3); }
    if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_control) { return None; }
    Some(format!("{scheme}://{authority}"))
}
fn read_message<R: Read>(r: &mut R) -> io::Result<Option<Value>> {
    let mut h=[0u8;4]; match r.read_exact(&mut h) { Ok(())=>{}, Err(e) if e.kind()==io::ErrorKind::UnexpectedEof=>return Ok(None), Err(e)=>return Err(e) }
    let n=u32::from_le_bytes(h) as usize; if n==0 || n>1_048_576{return Err(io::Error::new(io::ErrorKind::InvalidData,"bad message size"));}
    let mut b=vec![0;n]; r.read_exact(&mut b)?; serde_json::from_slice(&b).map(Some).map_err(|_|io::Error::new(io::ErrorKind::InvalidData,"bad JSON"))
}
fn write_message<W: Write>(w:&mut W,v:&Value)->io::Result<()> { let b=serde_json::to_vec(v).map_err(io::Error::other)?;let n=u32::try_from(b.len()).map_err(io::Error::other)?;w.write_all(&n.to_le_bytes())?;w.write_all(&b)?;w.flush() }
fn handle(q:&Value,key:&mut Option<Zeroizing<[u8;32]>>,failures:&mut u32,blocked_until:&mut Option<Instant>)->Value {
 match q.get("action").and_then(Value::as_str).unwrap_or("") {
 "unlock"=>{let p=match q.get("masterPassword").and_then(Value::as_str){Some(v) if v.chars().count()>=12=>Zeroizing::new(v.to_owned()),_=>return json!({"ok":false,"error":"Enter your MasterKey master password."})};let path=match database_path(){Ok(v)=>v,Err(e)=>return json!({"ok":false,"error":e})};if let Some(until)=*blocked_until{if until>Instant::now(){let remaining=until.duration_since(Instant::now()).as_secs()+1;return json!({"ok":false,"error":format!("Too many attempts. Try again in {remaining} seconds.")});}*blocked_until=None;}match vault::unlock(&path,&p){Ok(k)=>{*failures=0;*blocked_until=None;*key=Some(Zeroizing::new(k));json!({"ok":true})},Err(_)=>{*failures=(*failures).saturating_add(1);let delay=match *failures{0|1=>0,2=>1,3=>2,4=>4,5=>8,6=>16,_=>30};if delay>0{*blocked_until=Some(Instant::now()+Duration::from_secs(delay));}json!({"ok":false,"error":if delay>0{format!("Could not unlock MasterKey. Try again in {delay} seconds.")}else{"Could not unlock MasterKey. Check the password and vault location.".to_string()}})}}},
 "list_matches"=>{let k=match key.as_ref(){Some(v)=>v,None=>return json!({"ok":false,"error":"Unlock MasterKey first."})};let o=match q.get("origin").and_then(Value::as_str).and_then(origin){Some(v)=>v,None=>return json!({"ok":false,"error":"Unsupported page origin."})};let p=match database_path(){Ok(v)=>v,Err(e)=>return json!({"ok":false,"error":e})};match vault::get_records(&p,k){Ok(rs)=>{let matches:Vec<Value>=rs.into_iter().filter(|r|r.category=="Login"&&origin(&r.website).as_deref()==Some(o.as_str())).map(|r|json!({"id":r.id,"title":r.title,"username":r.username,"website":r.website})).collect();json!({"ok":true,"matches":matches})},Err(_)=>json!({"ok":false,"error":"Could not read the unlocked vault."})}},
 "get_credentials"=>{let k=match key.as_ref(){Some(v)=>v,None=>return json!({"ok":false,"error":"Unlock MasterKey first."})};let id=match q.get("recordId").and_then(Value::as_str){Some(v)=>v,None=>return json!({"ok":false,"error":"Select a saved login."})};let o=match q.get("origin").and_then(Value::as_str).and_then(origin){Some(v)=>v,None=>return json!({"ok":false,"error":"Unsupported page origin."})};let p=match database_path(){Ok(v)=>v,Err(e)=>return json!({"ok":false,"error":e})};match vault::get_record(&p,k,id){Ok(r) if r.category=="Login"&&origin(&r.website).as_deref()==Some(o.as_str())=>json!({"ok":true,"username":r.username,"password":r.password.as_str()}),_=>json!({"ok":false,"error":"Selected login does not match this exact origin."})}},
 _=>json!({"ok":false,"error":"Unsupported browser request."})
 }
}
fn main(){let stdin=io::stdin();let stdout=io::stdout();let mut input=stdin.lock();let mut output=stdout.lock();let mut key=None;let mut failures=0u32;let mut blocked_until=None;loop{let q=match read_message(&mut input){Ok(Some(v))=>v,Ok(None)=>break,Err(e)=>{eprintln!("MasterKey host input error: {e}");break}};let r=handle(&q,&mut key,&mut failures,&mut blocked_until);if let Err(e)=write_message(&mut output,&r){eprintln!("MasterKey host output error: {e}");break;}}}

#[cfg(test)]
mod tests {
    use super::origin;

    #[test]
    fn origin_matching_uses_exact_scheme_host_and_port() {
        assert_eq!(origin("https://example.com/login"), Some("https://example.com".into()));
        assert_eq!(origin("https://example.com:443/path"), Some("https://example.com".into()));
        assert_eq!(origin("http://example.com:80"), Some("http://example.com".into()));
        assert_ne!(origin("https://example.com.evil.test"), origin("https://example.com"));
        assert_ne!(origin("http://example.com"), origin("https://example.com"));
        assert_ne!(origin("https://sub.example.com"), origin("https://example.com"));
        assert_eq!(origin("javascript:alert(1)"), None);
    }
}
