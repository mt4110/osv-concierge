use super::*;

impl Demo {
    fn put(&self, seq: u64, i: u64, code: i32) -> Value {
        let file = self.base.join(format!("input/ecs-{i}.json"));
        run(
            &[
                "watch-put",
                s(&self.config),
                s(&self.anchor),
                &seq.to_string(),
                s(&file),
                &(self.start + 90).to_string(),
            ],
            code,
        )
    }
    pub(super) fn project(&self, id: &str) -> Value {
        json!({"id":id,"anchor":self.anchor,"config":self.config})
    }
}
pub(super) fn manifest(path: &Path, projects: Value, timeout: u64) {
    fs::write(
        path,
        serde_json::to_vec(
            &json!({"schema":1,"timeout_seconds":timeout,"poll_seconds":1,"projects":projects}),
        )
        .unwrap(),
    )
    .unwrap();
}
fn fleet(path: &Path, now: u64, code: i32) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
        .args(["fleet-once", s(path), &now.to_string()])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["failed"], u64::from(code != 0), "{result}");
    result["projects"].clone()
}

#[test]
#[ignore = "signed Next and Rust fixtures with offline scanner"]
fn gap_repair_and_independent_commits() {
    let web = Demo::init("next", false, true);
    let api = Demo::init("rust", false, true);
    let at = web.start.max(api.start) + 51;
    let file = web.base.join("fleet.json");
    let projects = [(&web, "web"), (&api, "api")];
    manifest(&file, json!([web.project("web"), api.project("api")]), 120);
    for (d, _) in projects {
        let lock = fs::File::open(&d.anchor).unwrap();
        lock.try_lock().unwrap();
        assert_eq!(d.put(1, 1, 0)["action"], "queued");
        d.put(3, 4, 0);
        d.put(1, 2, 2);
        d.put(2, 1, 2);
        d.put(2, 5, 2);
    }
    let first = fleet(&file, at, 0);
    for (d, id) in projects {
        let r = &first[id]["result"];
        assert_eq!(r["queue"]["through"], 1);
        assert_eq!(r["queue"]["missing"], 2);
        assert_eq!(r["health"], "queue_gap");
        assert_eq!(d.notice(r)["events"][0]["current"]["state"], "new");
        assert_eq!(d.put(1, 1, 0)["action"], "duplicate");
        let wait = d.tick(at + 2 - d.start, 0);
        assert!(wait["notification"].is_null());
        assert_eq!(wait["journal_head"], r["journal_head"]);
        let suffix = d.anchor.join("inbox/000000000002");
        let held = d.base.join("held");
        fs::rename(&suffix, &held).unwrap();
        d.status(2);
        fs::rename(&held, suffix).unwrap();
        d.put(4, 5, 0);
        d.put(2, 2, 0);
    }
    let bad = web.base.join("misconfigured.json");
    manifest(
        &bad,
        json!([{"id":"bad","config":true},api.project("api")]),
        120,
    );
    let outcomes = fleet(&bad, at + 3, 2);
    assert_eq!(outcomes["bad"]["ok"], false);
    assert_eq!(outcomes["api"]["result"]["queue"]["through"], 1);
    let broken = web.anchor.join("inbox/000000000004/capture.json");
    let held = web.base.join("held");
    fs::rename(&broken, &held).unwrap();
    let partial = fleet(&file, at + 4, 2);
    assert_eq!(partial["web"]["ok"], false);
    assert_eq!(partial["api"]["result"]["queue"]["through"], 4);
    fs::rename(&held, &broken).unwrap();
    assert_eq!(web.status(0)["queue"]["through"], 1);
    let ok = fleet(&file, at + 6, 0);
    assert!(ok["api"]["result"]["notification"].is_null());
    for (d, id) in projects {
        let r = if id == "api" {
            &partial[id]["result"]
        } else {
            &ok[id]["result"]
        };
        let notice = d.notice(r);
        let mut edges = std::collections::BTreeMap::new();
        for e in notice["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| v["type"] == "issue")
        {
            let advisory = e["current"]["advisory"].as_str().unwrap();
            edges.entry(advisory).or_insert_with(Vec::new).push((
                e["sequence"].as_u64().unwrap(),
                e["current"]["state"].as_str().unwrap(),
            ));
        }
        assert_eq!(edges.len(), if id == "web" { 3 } else { 2 });
        assert!(edges.contains_key("DEMO-rescan"));
        for states in edges.values() {
            assert_eq!(states, &[(3, "resolved"), (4, "reopened")]);
        }
        assert_eq!(r["queue"]["through"], 4);
        assert_eq!(r["queue"]["received"], 4);
        assert!(r["queue"]["missing"].is_null());
        // Only rewind the latest receipt of a disposable fixture.
        if id == "web" {
            d.recover(r, true);
        }
        assert_eq!(d.put(4, 5, 0)["action"], "duplicate");
        assert!(d.tick(at + 8 - d.start, 0)["notification"].is_null());
        assert_eq!(fs::read_dir(d.base.join("journal")).unwrap().count(), 2);
        assert_eq!(d.status(0)["queue"]["through"], 4);
        fs::write(
            d.anchor.join("inbox/000000000001/capture.json"),
            b"tampered",
        )
        .unwrap();
        d.status(2);
    }
}

#[test]
#[ignore = "local signed fixtures and scanner"]
fn batch_boundary_survives_restart() {
    for kind in ["rust", "next"] {
        let d = Demo::init(kind, false, true);
        for n in 1..=65 {
            let index = match n {
                64 => 4,
                65 => 5,
                _ => 1,
            };
            let mut cap = read(d.base.join(format!("input/ecs-{index}.json")));
            cap["snapshots"][0]["at"] = json!(d.start + 5 + n);
            fs::write(
                d.base.join("input/ecs-9.json"),
                serde_json::to_vec(&cap).unwrap(),
            )
            .unwrap();
            d.put(n, 9, 0);
        }
        let a = d.tick(73, 0);
        assert_eq!(a["health"], "backlog");
        assert_eq!(a["queue"]["through"], 64);
        d.recover(&a, false);
        let b = d.tick(75, 0);
        let event = &d.notice(&b)["events"][0];
        assert_eq!(event["sequence"], 65);
        assert_eq!(event["current"]["state"], "reopened");
        assert_eq!(b["queue"]["through"], 65);
        assert!(d.tick(77, 0)["notification"].is_null());
    }
}

#[test]
#[ignore = "signed fixtures, local Docker client, deliberately unresponsive Unix socket"]
fn supervisor_deadline_and_overlap() {
    use std::os::unix::net::UnixListener;
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("stall");
    let stall = UnixListener::bind(&socket).unwrap();
    let file = tmp.path().join("fleet.json");
    let web = Demo::with_socket("next", true, true, s(&socket));
    let api = Demo::init("rust", true, true);
    web.put(1, 1, 0);
    manifest(&file, json!([web.project("web"), api.project("api")]), 2);
    use std::{
        process::Stdio,
        time::{Duration, Instant},
    };
    stall.set_nonblocking(true).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
        .args(["fleet-watch", s(&file), "3"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut connections = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(22);
    while child.try_wait().unwrap().is_none() {
        while let Ok((conn, _)) = stall.accept() {
            conn.set_nonblocking(true).unwrap();
            connections.push(conn);
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("supervisor did not exit within its deadline");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let events = serde_json::Deserializer::from_slice(&out.stdout)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0]["project"], "api", "{events:?}");
    assert_eq!(events[0]["outcome"]["result"]["health"], "capture_missing");
    assert_eq!(events[1]["outcome"]["error"], "project timeout");
    // Every retry must close even its nested Docker client.
    assert!(connections.len() >= 3);
    for mut socket in connections {
        use std::io::Read;
        if let Err(e) = socket.read_to_end(&mut Vec::new()) {
            assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
        }
    }
    assert_eq!(web.status(0)["queue"]["through"], 0);
    assert!(api.status(0)["number"].as_u64().unwrap() >= 3);
    manifest(
        &file,
        json!([web.project("web"), web.project("alias"), api.project("api")]),
        10,
    );
    let result = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
        .args(["fleet-status", s(&file)])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    let status: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(status["failed"], 2);
    assert_eq!(status["projects"]["api"]["ok"], true);
    for id in ["alias", "web"] {
        assert_eq!(
            status["projects"][id]["error"],
            "overlapping project stores"
        );
    }
}
