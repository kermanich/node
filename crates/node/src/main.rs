//! `kermanich-node`: the agent on every machine.
mod backups;
mod bgp;
mod bundle;
mod changes;
mod checks;
mod closed;
mod cloud;
mod copy;
mod dns;
mod ebs;
mod edge;
mod halt;
mod hardware;
mod identity;
mod images;
mod joining;
mod leaving;
mod link;
mod luks;
mod mesh;
mod moving;
mod neighbours;
mod net;
mod node;
mod numbers;
mod public;
mod pulse;
mod rbd;
mod reserve;
mod same;
mod sandbox;
mod seccomp;
mod secrets;
mod sessions;
mod settings;
mod shared;
mod soft;
mod space;
mod sys;
mod traffic;
mod trial;
mod trim;
mod tunnel;
mod unknown;
mod unpack;
mod updates;
mod ups;
mod usage;
mod vault;
mod volumes;
mod vrrp;
mod ways;

use std::{path::Path, time::Duration};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let r = match args.iter().map(String::as_str).collect::<Vec<_>>()[1..] {
        [] => agent(),
        ["unpack", target, digest] => unpack::process(Path::new(target), digest).map_err(|e| e.to_string()),
        ["namespaces"] => sys::namespaces_process().map_err(|e| e.to_string()),
        ["mount-shared", ref more @ ..] => shared::mount_process(more),
        ["flush-shared", at] => shared::flush_process(Path::new(at)),
        ["leave-shared", at] => shared::leave_process(Path::new(at)),
        ["guard", ref more @ ..] => bgp::guard(more),
        ["halt"] => settings::Settings::load().and_then(|s| {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build();
            rt.map_err(|e| e.to_string())?.block_on(halt::halt(&s));
            Ok(())
        }),
        // For setup: the public half of who this node is. Makes the key if there is none.
        ["key"] => {
            let data = settings::Settings::data();
            std::fs::create_dir_all(&data)
                .map_err(|e| format!("{}: {e}", data.display()))
                .and_then(|()| joining::identity_key(&data).map(|k| println!("{}", k.public().hex())))
        }
        ["join", token] => {
            tls();
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build();
            rt.map_err(|e| e.to_string()).and_then(|rt| rt.block_on(joining::join(token)))
        }
        ["new-core", ref more @ ..] if let Some((Some(token), gone)) = joining::words(more) => {
            tls();
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build();
            rt.map_err(|e| e.to_string()).and_then(|rt| rt.block_on(joining::new_core(token, gone)))
        }
        ["new-keys", ref more @ ..] if let Some((token, gone)) = joining::words(more) => {
            tls();
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build();
            rt.map_err(|e| e.to_string()).and_then(|rt| rt.block_on(joining::new_keys(token, gone)))
        }
        ["name"] => settings::Settings::load().map(|s| println!("{} {}", s.installation, s.name)),
        ["known", ref core @ ..] if core.len() < 2 => {
            tls();
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build();
            settings::Settings::load()
                .and_then(|s| {
                    let rt = rt.map_err(|e| e.to_string())?;
                    rt.block_on(leaving::known(&s.data, &s.node, core.first().map(Path::new)))
                })
                .map(|k| println!("{}", k.map_or("unknown".into(), |n| format!("known {n}"))))
        }
        ["copies"] => {
            unknown::list(&settings::Settings::data()).map(|all| all.iter().for_each(|c| println!("{c}")))
        }
        ["stop-copy", id] => {
            settings::Settings::load().and_then(|s| unknown::stop(&s, id)).map(|t| println!("{t}"))
        }
        ["volumes"] => settings::Settings::load()
            .and_then(|s| leaving::volumes(&s))
            .map(|all| all.iter().for_each(|v| println!("{v}"))),
        ["leave", ref more @ ..] if matches!(more, [] | ["with-volumes"]) => settings::Settings::load()
            .and_then(|s| {
                net::set_installation(&s.installation);
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build();
                rt.map_err(|e| e.to_string())?.block_on(leaving::leave(&s, !more.is_empty()))
            }),
        // For the test of a backup.
        ["same", a, b] => same::same(Path::new(a), Path::new(b)).map(|n| println!("{n}")),
        // For the member that leads, which looks after the backups of volumes: the courier gives out the password only in
        // an envelope for this machine.
        ["backup-key", space, secret, version] => settings::Settings::load().and_then(|s| {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build();
            rt.map_err(|e| e.to_string())?.block_on(backups::print_key(&s, space, secret, version))
        }),
        ["--version"] => {
            println!("kermanich-node {}", kermanich_proto::version::shown());
            Ok(())
        }
        _ => Err("usage: kermanich-node [join <token> | new-keys [<token>] | new-core <token> [--old-core-is-gone] | copies | stop-copy <id> | key | halt]"
            .into()),
    };
    if let Err(e) = r {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
/// `ring` and not `aws-lc-rs`, which contains code under the old OpenSSL licence. It has no
/// post-quantum key exchange, which only matters for secrets, and image pulls carry none.
#[allow(deprecated)]
pub fn tls() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
fn agent() -> Result<(), String> {
    tls();
    cloud::join_if_wanted(&settings::Settings::data())?;
    let s = settings::Settings::load()?;
    for name in &s.unknown {
        log!("ALERT settings: {name}. It does nothing");
    }
    net::set_installation(&s.installation);
    if let Some(j) = &s.joined {
        net::set_node_address(j.address);
    }
    std::fs::create_dir_all(&s.data).map_err(|e| format!("{}: {e}", s.data.display()))?;
    let lock = std::fs::File::create(s.data.join("lock")).map_err(|e| e.to_string())?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "another kermanich-node is running on this machine")?;
    if let Err(e) = joining::finish_new_keys(&s.data) {
        log!("ALERT {e}");
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(1 << 20)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        reserve::room(&s);
        let n = node::Node::new(s).map_err(|e| e.to_string())?;
        reserve::prepare_group().map_err(|e| format!("control groups (version 2 is needed): {e}"))?;
        reserve::weigh_disks(&n.s.data);
        // Copies go on without it, as they did before there was one.
        if let Err(e) = space::Space::new(&n.s.data).prepare(n.s.scratch) {
            log!("ALERT scratch space of copies has no limit and can fill the disk: {e}");
        }
        if let Err(e) = net::prepare_host() {
            log!("network: {e}");
        }
        n.edge.recover(&n).await;
        n.recover().await;
        tokio::spawn(dns::keep_serving(
            n.names.clone(),
            format!("{}.internal", n.s.installation),
            n.doors.clone(),
        ));
        tokio::spawn(ways::keep_noting(n.clone()));
        tokio::spawn(backups::clean(n.clone()));
        tokio::spawn(node::look_after(n.clone()));
        tokio::spawn(joining::wait_for_keys(n.s.data.clone(), n.locked.clone()));
        tokio::spawn(node::look_at_disks(n.clone()));
        if rbd::can_use()
            && let Err(e) = ebs::hide_from_udev()
        {
            log!("LVM of this machine will try to open the pools of Ceph images, and fail: {e}");
        }
        tokio::spawn(node::look_at_clouds(n.clone()));
        tokio::spawn(trim::keep_trimming(n.clone()));
        tokio::spawn(soft::keep_looking());
        tokio::spawn(hardware::keep_looking(n.clone()));
        tokio::spawn(updates::keep_looking(n.clone()));
        tokio::spawn(ups::keep_asking(n.clone()));
        tokio::spawn(neighbours::serve(n.clone()));
        tokio::spawn(neighbours::ask_all(n.clone()));
        tokio::spawn(pulse::beat(n.clone()));
        tokio::spawn(moving::look_after(n.clone()));
        if n.s.joined.is_some() {
            let m = n.clone();
            tokio::spawn(async move {
                while let Err(e) = joining::lead_to_courier(m.clone()).await {
                    log!("the way to the courier: {e}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            });
        }
        let m = n.clone();
        tokio::spawn(async move { m.edge.watch(m.clone()).await });
        tokio::spawn(identity::keep_renewing(n.clone()));
        tokio::spawn(numbers::keep_counting(n.clone()));
        tokio::spawn(node::register_and_seal(n.clone()));
        let mut end = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| e.to_string())?;
        tokio::select! {
            () = link::keep_connected(n.clone()) => {}
            // Copies, their addresses and rules stay as they are.
            _ = end.recv() => log!("the agent ends, the copies go on"),
        }
        // What moves between machines goes to another one at once, and not after seconds of silence.
        sys::blocking(move || n.moves.leave()).await;
        Ok(())
    })
}
