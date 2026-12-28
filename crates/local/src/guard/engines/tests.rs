use super::*;
use serde_json::json;
use std::os::unix::process::ExitStatusExt;

fn output(code: i32, report: &Value, log: &str) -> Output {
    Output {
        status: std::process::ExitStatus::from_raw(code << 8),
        stdout: serde_json::to_vec(report).unwrap(),
        stderr: log.as_bytes().to_vec(),
    }
}

const CLEAN: &str = "1:45PM INF scanned ~4 bytes (4 bytes) in 122µs\n1:45PM INF no leaks found\n";
const FOUND: &str = "1:45PM INF scanned ~4 bytes (4 bytes) in 1ms\n1:45PM WRN leaks found: 1\n";

fn secret_output(output: Output) -> Result<Vec<Hit>, Failure> {
    verify(Tool::Secret, "subject.txt", "", false, b"abc\n", output)
}

#[test]
fn empty_json_alone_is_not_completion() {
    assert_eq!(secret_output(output(0, &json!([]), CLEAN)), Ok(vec![]));
    for log in [
        "",
        "0",
        FOUND,
        &format!("1:45PM WRN skipped\n{CLEAN}"),
        &format!("\x1b[31m{CLEAN}"),
        &CLEAN.replace("~4", "~0"),
        &CLEAN.replace("~4", "~3"),
    ] {
        assert!(secret_output(output(0, &json!([]), log)).is_err());
    }
    for code in [1, 2, 31, 127] {
        assert_eq!(secret_output(output(code, &json!([]), CLEAN)), Err(Error));
    }
    for malformed in ["", "[", "{}", "[{\"a\":{\"x\":1,\"x\":1}}]", "[] []"] {
        let mut out = output(0, &json!([]), CLEAN);
        out.stdout = malformed.as_bytes().to_vec();
        assert_eq!(secret_output(out), Err(Error));
    }
}

#[test]
fn finding_must_bind_to_the_subject_range_and_count() {
    let finding = json!({
        "RuleID":"private-key", "File":"subject.txt", "SymlinkFile":"", "Commit":"",
        "StartLine":1, "EndLine":1, "StartColumn":1, "EndColumn":3,
        "Secret":"REDACTED", "Fingerprint":"subject.txt:private-key:1",
        "Match":"must stay private"
    });
    let hits = secret_output(output(31, &json!([finding]), FOUND)).unwrap();
    assert_eq!(
        hits,
        vec![Hit {
            rule: "private-key".into(),
            line: 1
        }]
    );
    for (key, value) in [
        ("File", json!("other.txt")),
        ("SymlinkFile", json!("other.txt")),
        ("Commit", json!("unexpected")),
        ("Secret", json!("not redacted")),
        ("StartLine", json!(0)),
        ("EndLine", json!(2)),
        ("EndColumn", json!(99)),
        ("RuleID", json!("oops\n")),
        ("Fingerprint", json!("unknown")),
    ] {
        let mut invalid = finding.clone();
        invalid[key] = value;
        assert_eq!(
            secret_output(output(31, &json!([invalid]), FOUND)),
            Err(Error)
        );
    }
    assert_eq!(
        secret_output(output(0, &json!([finding]), FOUND)),
        Err(Error)
    );
    assert_eq!(
        secret_output(output(31, &json!([finding]), CLEAN)),
        Err(Error)
    );
    let two = FOUND.replace("found: 1", "found: 2");
    assert_eq!(
        secret_output(output(31, &json!([finding, finding]), &two)),
        Err(Error)
    );

    let mut other = finding;
    other["RuleID"] = json!("opaque-secret-string");
    other["Fingerprint"] = json!("subject.txt:opaque-secret-string:1");
    let hits = secret_output(output(31, &json!([other]), FOUND)).unwrap();
    assert_eq!(hits[0].rule, "gitleaks-default");
    other["RuleID"] = json!("concierge-test-secret");
    other["Fingerprint"] = json!("subject.txt:concierge-test-secret:1");
    assert_eq!(
        secret_output(output(31, &json!([other]), FOUND)),
        Err(Error)
    );
    let fixture = verify(
        Tool::Secret,
        "subject.txt",
        "",
        true,
        b"abc\n",
        output(31, &json!([other]), FOUND),
    )
    .unwrap();
    assert_eq!(fixture[0].rule, "concierge-test-secret");
}

const CONFIG_LOG: &str = "time\tINFO\t[misconfig] Misconfiguration scanning is enabled\n\
time\tINFO\t[checks-client] No downloadable checks were loaded as --skip-check-update is enabled, loading from existing cache...\n\
time\tERROR\t[misconfig] Falling back to embedded checks\terr=\"failed to check cache: cache does not exist at \\\"cache/policy/content\\\"\"\n\
time\tINFO\tDetected config files\tnum=1\n";

fn docker_report() -> Value {
    let rules: Vec<_> = (1..=31)
        .filter(|id| !matches!(id, 3 | 18 | 24 | 28))
        .map(|id| {
            json!({
                "ID": format!("DS-{id:04}"), "Type":"Dockerfile Security Check",
                "Namespace":format!("builtin.dockerfile.DS{id:03}"),
                "Query":format!("data.builtin.dockerfile.DS{id:03}.deny"),
                "Status":"PASS", "CauseMetadata":{"Provider":"Dockerfile"}
            })
        })
        .collect();
    json!({
        "SchemaVersion":2, "Trivy":{"Version":"0.77.0"},
        "ArtifactName":"Dockerfile","ArtifactType":"filesystem",
        "Results":[{"Target":"Dockerfile", "Class":"config", "Type":"dockerfile",
            "MisconfSummary":{"Successes":27,"Failures":0}, "Misconfigurations": rules}]
    })
}

fn docker_output(code: i32, report: &Value, log: &str) -> Result<Vec<Hit>, Failure> {
    verify(
        Tool::Docker,
        "Dockerfile",
        "cache",
        false,
        b"FROM scratch\nUSER root\n",
        output(code, report, log),
    )
}

#[test]
fn docker_checks_the_complete_rule_set_and_single_target() {
    let clean = docker_report();
    assert_eq!(docker_output(0, &clean, CONFIG_LOG), Ok(vec![]));
    for key in [
        "/ArtifactName",
        "/Trivy/Version",
        "/Results/0/Type",
        "/Results/0/Target",
        "/Results/0/Misconfigurations/0/ID",
        "/Results/0/Misconfigurations/0/Namespace",
        "/Results/0/Misconfigurations/0/Query",
        "/Results/0/Misconfigurations/0/Status",
        "/Results/0/MisconfSummary/Successes",
    ] {
        let mut wrong = clean.clone();
        *wrong.pointer_mut(key).unwrap() = json!("other");
        assert_eq!(docker_output(0, &wrong, CONFIG_LOG), Err(Error));
    }
    for log in [
        "",
        &CONFIG_LOG.replace("num=1", "num=0"),
        &CONFIG_LOG.replace("cache/", "other/"),
        &format!("{CONFIG_LOG}time\tWARN\tskipped\n"),
    ] {
        assert!(docker_output(0, &clean, log).is_err());
    }
    for results in [json!([]), json!([clean["Results"][0], clean["Results"][0]])] {
        let mut wrong = clean.clone();
        wrong["Results"] = results;
        assert_eq!(docker_output(0, &wrong, CONFIG_LOG), Err(Error));
    }
    let mut partial = clean.clone();
    let result = &mut partial["Results"][0];
    result["Misconfigurations"].as_array_mut().unwrap().pop();
    result["MisconfSummary"]["Successes"] = json!(26);
    assert_eq!(docker_output(0, &partial, CONFIG_LOG), Err(Incomplete));
    let mut duplicate = clean;
    let checks = &mut duplicate["Results"][0]["Misconfigurations"];
    checks[0] = checks[1].clone();
    assert_eq!(docker_output(0, &duplicate, CONFIG_LOG), Err(Error));
    assert!(docker::inline_exclusion(
        b"# trivy:ignore:DS-0002\nUSER root"
    ));
    assert!(docker::inline_exclusion(
        b"# TfSeC:ignore:DS-0002\nUSER root"
    ));
    assert!(!docker::inline_exclusion(b"FROM scratch\nUSER nobody"));
}

#[test]
fn docker_maps_failures_and_rejects_duplicate_ranges() {
    let mut fail = docker_report();
    let result = &mut fail["Results"][0];
    result["MisconfSummary"] = json!({"Successes":25,"Failures":2});
    let checks = &mut result["Misconfigurations"];
    checks[1]["Status"] = json!("FAIL");
    checks[1]["CauseMetadata"] = json!({"Provider":"Dockerfile","StartLine":2,"EndLine":2,
        "Code":{"Lines":[{"Content":"keep private"}]}});
    checks[22]["Status"] = json!("FAIL");
    let hits = docker_output(31, &fail, CONFIG_LOG).unwrap();
    assert_eq!(
        hits,
        vec![
            Hit {
                rule: "DS-0002".into(),
                line: 2
            },
            Hit {
                rule: "DS-0026".into(),
                line: 0
            }
        ]
    );
    assert_eq!(docker_output(0, &fail, CONFIG_LOG), Err(Error));
    let result = &mut fail["Results"][0];
    result["MisconfSummary"]["Failures"] = json!(3);
    let checks = result["Misconfigurations"].as_array_mut().unwrap();
    checks.push(checks[1].clone());
    assert_eq!(docker_output(31, &fail, CONFIG_LOG), Err(Error));
}
