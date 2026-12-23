//! A machine that a group has made joins by itself: it signs a call to its cloud about its own keys, and the core has
//! the cloud say whose signature that is. `core/spec4.md`, section 21.
use crate::{joining, log};
use kermanich_proto::{
    join::{Accepted, JoinAnswer, JoinRequest},
    proof::{CloudProof, GroupToken, RoleKeys},
    secrets::Hidden,
    tls::{Dialer, SecretKey},
};
use std::{
    path::Path,
    time::{Duration, SystemTime},
};
use tokio::time::sleep;

/// Written by setup, from what the group says in its launch template. Nothing in it is secret.
const FILE: &str = "group";
/// Only reachable from the machine itself. The rules of the agent keep copies away (`traffic.rs`).
const METADATA: &str = "http://169.254.169.254";
const ROLES: &str = "/latest/meta-data/iam/security-credentials/";
/// Between two questions while something is missing, and after a no. A no can come from a core that is not there yet
/// where the rest is, so it does not end here either.
const AGAIN: Duration = Duration::from_secs(15);
const AFTER_NO: Duration = Duration::from_secs(300);

/// The group that this machine is to join, if it has not yet.
pub fn wanted(data: &Path) -> Result<Option<GroupToken>, String> {
    let at = data.join(FILE);
    if joining::joined(data)?.is_some() {
        return Ok(None);
    }
    let text = match std::fs::read_to_string(&at) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", at.display())),
    };
    match GroupToken::read(&text) {
        Some(t) if !t.cores.is_empty() => Ok(Some(t)),
        Some(_) => Err(format!("{}: it names no machine to talk to", at.display())),
        None => Err(format!("{}: this is no token of a group", at.display())),
    }
}

fn now() -> u64 {
    SystemTime::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_millis() as u64)
}
struct Keys {
    id: String,
    secret: Hidden,
    session: String,
}
/// The second version of the service, which wants a token first.
async fn role_keys(at: &str) -> Result<Keys, String> {
    // Never through a proxy, and nowhere else than asked.
    let b = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none());
    let c = b.timeout(Duration::from_secs(5)).build().map_err(|e| e.to_string())?;
    let ask = async |r: reqwest::RequestBuilder, what: &str| -> Result<Hidden, String> {
        let a = r.send().await.map_err(|e| format!("{what}: {}", e.without_url()))?;
        match a.status().as_u16() {
            200 => {
                Ok(Hidden::new(a.bytes().await.map_err(|e| format!("{what}: {}", e.without_url()))?.to_vec()))
            }
            404 => Err(format!("{what}: this machine has no role")),
            s => Err(format!("{what}: status {s}")),
        }
    };
    let text = |h: &Hidden| String::from_utf8_lossy(h.reveal()).trim().to_owned();
    let ttl = ("x-aws-ec2-metadata-token-ttl-seconds", "60");
    let token = text(&ask(c.put(format!("{at}/latest/api/token")).header(ttl.0, ttl.1), "the token").await?);
    let get = |path: String| c.get(format!("{at}{path}")).header("x-aws-ec2-metadata-token", &token);
    let role = text(&ask(get(ROLES.into()), "the role").await?);
    let role = role.lines().next().unwrap_or_default();
    if role.is_empty() || !role.chars().all(|c| c.is_ascii_alphanumeric() || "+=,.@_-".contains(c)) {
        return Err("the role: this is no name of one".into());
    }
    let keys = ask(get(format!("{ROLES}{role}")), "the keys of the role").await?;
    let keys: serde_json::Value = serde_json::from_slice(keys.reveal())
        .map_err(|_| "the keys of the role cannot be read".to_owned())?;
    let one = |k: &str| {
        let t = keys[k].as_str().filter(|t| !t.is_empty());
        t.map(str::to_owned).ok_or_else(|| format!("the keys of the role: {k} is missing"))
    };
    Ok(Keys {
        id: one("AccessKeyId")?,
        secret: Hidden::new(one("SecretAccessKey")?.into_bytes()),
        session: one("Token")?,
    })
}

/// Asks until it is taken in. Every question has a new signature.
pub async fn join(data: &Path, t: GroupToken) -> Result<Accepted, String> {
    let (key, facts) = joining::facts(data, "", t.cores.first().map(|c| c.address))?;
    let routes = joining::routes_or_why()?;
    let q = JoinRequest { secret: String::new(), name: String::new(), facts, routes, proof: None };
    ask_until(&key, q, t, METADATA).await
}
async fn ask_until(
    key: &SecretKey,
    mut q: JoinRequest,
    t: GroupToken,
    metadata: &str,
) -> Result<Accepted, String> {
    let tunnel = q.facts.tunnel_key.clone();
    let dialer = Dialer::new(key).map_err(|e| e.to_string())?;
    let (mut ahead, mut said) = (0i64, String::new());
    let mut say = |m: String| {
        if m != said {
            log!("{m}");
            said = m;
        }
    };
    say(format!("this machine asks to join a group of `{}`", t.installation));
    loop {
        let mut wait = AGAIN;
        for c in &t.cores {
            let k = match role_keys(metadata).await {
                Ok(k) => k,
                Err(e) => {
                    say(format!("the cloud does not give this machine the keys of its role: {e}"));
                    break;
                }
            };
            let k = RoleKeys { id: &k.id, secret: &k.secret, session: &k.session };
            // The clock of the core counts, once it has said what it is.
            let at = now().saturating_add_signed(ahead);
            let Some(p) = CloudProof::sign(&t, &k, &key.public(), &tunnel, at) else {
                return Err(format!("`{}` is no region", t.region));
            };
            q.proof = Some(p);
            match joining::ask(&dialer, &key.public(), c, &q).await {
                Ok(JoinAnswer::Accepted(a)) => return Ok(*a),
                Ok(JoinAnswer::Refused { why }) => {
                    say(format!("{} says no: {why}. It is asked again in 5 minutes", c.address));
                    wait = AFTER_NO;
                    break;
                }
                Ok(JoinAnswer::Pending { why, now: theirs, .. }) => {
                    say(format!("not yet: {why}"));
                    let off = if theirs == 0 { ahead } else { theirs.wrapping_sub(now()) as i64 };
                    if off.abs_diff(ahead) > 60_000 {
                        say(format!(
                            "the clock of this machine and that of the core are {} s apart",
                            off / 1000
                        ));
                        // This was the reason. The next signature has the time of the core.
                        wait = Duration::from_secs(1);
                    }
                    ahead = off;
                    break;
                }
                Err(e) => say(format!("{}: {e}", c.address)),
            }
        }
        sleep(wait).await;
    }
}
/// Before the agent begins its work, on a machine that setup has told of a group.
pub fn join_if_wanted(data: &Path) -> Result<(), String> {
    let Some(t) = wanted(data)? else { return Ok(()) };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let a = rt.block_on(join(data, t))?;
    joining::accept(data, a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kermanich_model::Id;
    use kermanich_proto::{
        join::CoreAt,
        node::{FromNode, ToNode},
        tls::{Answerer, Purpose},
        wire::Link,
    };
    use std::sync::{Arc, Mutex};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    /// A metadata service that wants its token, as the second version does.
    async fn metadata(role: &'static str) -> String {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut b = vec![];
                while !b.ends_with(b"\r\n\r\n") {
                    let mut one = [0; 512];
                    match s.read(&mut one).await {
                        Ok(n) if n > 0 => b.extend_from_slice(&one[..n]),
                        _ => break,
                    }
                }
                let q = String::from_utf8_lossy(&b).to_lowercase();
                let token = q.contains("x-aws-ec2-metadata-token: t0");
                let keys =
                    r#"{"Code":"Success","AccessKeyId":"EXAMPLE","SecretAccessKey":"no secret","Token":"s"}"#;
                let (status, body) = match q.lines().next().unwrap_or_default() {
                    l if l.starts_with("put /latest/api/token ") => (200, "t0"),
                    l if token && l.contains(&format!("{ROLES}{role} ")) && !role.is_empty() => (200, keys),
                    l if token && l.contains(&format!("{ROLES} ")) && !role.is_empty() => (200, role),
                    _ if token => (404, ""),
                    _ => (401, ""),
                };
                let n = body.len();
                let a =
                    format!("HTTP/1.1 {status} x\r\ncontent-length: {n}\r\nconnection: close\r\n\r\n{body}");
                let _ = s.write_all(a.as_bytes()).await;
            }
        });
        at
    }
    #[tokio::test]
    async fn the_keys_of_the_role() {
        crate::tls();
        let k = role_keys(&metadata("web").await).await.unwrap();
        assert_eq!((k.id.as_str(), k.session.as_str()), ("EXAMPLE", "s"));
        let why = role_keys(&metadata("").await).await.err().unwrap();
        assert!(why.contains("no role"), "{why}");
    }

    /// The clock of this machine is a month behind that of the core. It learns that and gets in with its second
    /// question. A core that does not answer is passed over.
    #[tokio::test]
    async fn it_learns_the_time_and_joins() {
        crate::tls();
        let data = std::env::temp_dir().join(format!("kerm-group-{}", std::process::id()));
        std::fs::create_dir_all(&data).unwrap();
        let me = SecretKey::fresh();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let here = CoreAt { address: l.local_addr().unwrap(), key: me.public() };
        let nobody = CoreAt { address: "127.0.0.1:9".parse().unwrap(), key: me.public() };
        const MONTH: u64 = 30 * 86_400_000;
        let seen: Arc<Mutex<Vec<CloudProof>>> = Arc::default();
        let (all, cores) = (seen.clone(), vec![here.clone()]);
        tokio::spawn(async move {
            let a = Answerer::new(&me, &[Purpose::Node]).unwrap();
            while let Ok((s, _)) = l.accept().await {
                let (s, key, _) = a.accept(s).await.unwrap();
                let mut link: Link<ToNode, FromNode> = Link::new(s);
                let Some(FromNode::Join(q)) = link.inn.recv().await else { panic!("no question") };
                let p = q.proof.clone().unwrap();
                p.check(&key, &q.facts.tunnel_key).unwrap();
                assert!(q.secret.is_empty() && q.name.is_empty());
                let theirs = now() + MONTH;
                let fresh = p.signed_at().unwrap().abs_diff(theirs) < 60_000;
                all.lock().unwrap().push(p);
                let answer = match fresh {
                    true => JoinAnswer::Accepted(Box::new(Accepted {
                        node: Id::from_parts(1, 1),
                        name: "web-1".into(),
                        installation: "test".into(),
                        cores: cores.clone(),
                        address: "100.64.3.1".parse().unwrap(),
                        packet_size: 0,
                        mode: String::new(),
                    })),
                    false => JoinAnswer::Pending {
                        fingerprint: key.fingerprint(),
                        why: "clocks".into(),
                        now: theirs,
                    },
                };
                let _ = link.out.send(ToNode::Joining(answer)).await;
                let _ = tokio::time::timeout(Duration::from_secs(2), link.inn.recv()).await;
            }
        });
        let t = GroupToken {
            cores: vec![nobody, here],
            installation: "test".into(),
            group: "g".into(),
            cloud: "aws".into(),
            region: "eu-north-1".into(),
        };
        std::fs::write(data.join(FILE), t.write().unwrap()).unwrap();
        assert_eq!(wanted(&data).unwrap().as_ref(), Some(&t));
        let at = metadata("web").await;
        let facts = serde_json::json!({
            "node": Id::from_parts(0, 0), "name": "", "boot": "1", "agent_version": "0", "protocol_min": 1,
            "protocol_max": 1, "platform": "linux/arm64", "kernel": "6", "cpu_milli": 1000,
            "memory_bytes": 1u64 << 30, "slots": 10, "address": "0.0.0.0", "tunnel_key": "tunnel",
        });
        let facts = serde_json::from_value(facts).unwrap();
        let q =
            JoinRequest { secret: String::new(), name: String::new(), facts, routes: vec![], proof: None };
        let a = tokio::time::timeout(Duration::from_secs(12), ask_until(&SecretKey::fresh(), q, t, &at))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((a.name.as_str(), seen.lock().unwrap().len()), ("web-1", 2));
        joining::accept(&data, a).unwrap();
        assert_eq!(wanted(&data).unwrap(), None, "it joins once");
        std::fs::remove_dir_all(data).unwrap();
    }
}
