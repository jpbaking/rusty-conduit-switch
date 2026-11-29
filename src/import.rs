//! `import-airswitch` subcommand: [`run_import`] reads an AirSwitch / ZeroOmega /
//! SwitchyOmega `.bak` backup, converts it with the engine's importer
//! ([`rusty_conduit_engine::import`], re-exported here), and writes the commented TOML to
//! stdout by default, or to `-o <path>`, refusing to overwrite unless `--force`.

pub use rusty_conduit_engine::import::*;

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;

/// Exit code for a failed import.
const EXIT_FAILED: u8 = 1;

/// `import-airswitch <BAK_PATH> [-o OUT] [--profile NAME] [--force]`. TOML goes to `out`
/// (or `output`); warnings and errors go to `err`. Returns the process exit code.
pub fn run_import(
    bak_path: &Path,
    output: Option<&Path>,
    profile: Option<&str>,
    force: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let fail = |err: &mut dyn Write, msg: String| {
        let _ = writeln!(err, "import-airswitch: {msg}");
        EXIT_FAILED
    };
    let text = match std::fs::read(bak_path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) => return fail(err, format!("cannot read {}: {e}", bak_path.display())),
    };
    let opts = {
        let mut import_options = ImportOptions::default();
        import_options.profile = profile.map(str::to_string);
        import_options
    };
    let imp = match convert(&text, &opts) {
        Ok(i) => i,
        Err(e) => return fail(err, e.to_string()),
    };
    let source_name = bak_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| bak_path.display().to_string());
    let toml = render_toml(&imp, &source_name);

    for w in &imp.warnings {
        let _ = writeln!(err, "warning: {w}");
    }
    match output {
        None => {
            if let Err(e) = out.write_all(toml.as_bytes()).and_then(|_| out.flush()) {
                return fail(err, format!("cannot write output: {e}"));
            }
        }
        Some(path) => {
            let mut o = OpenOptions::new();
            o.write(true);
            if force {
                o.create(true).truncate(true);
            } else {
                o.create_new(true);
            }
            let written = o
                .open(path)
                .and_then(|mut f| f.write_all(toml.as_bytes()).and_then(|_| f.flush()));
            match written {
                Ok(()) => {
                    let _ = writeln!(err, "import-airswitch: wrote {} ({imp})", path.display());
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    return fail(
                        err,
                        format!(
                            "refusing to overwrite existing file {} (pass --force to replace it)",
                            path.display()
                        ),
                    )
                }
                Err(e) => return fail(err, format!("cannot write {}: {e}", path.display())),
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, FileConfig};

    const BAK: &str = r#"{
      "-startupProfileName": "auto switch",
      "schemaVersion": 2,
      "+Work Proxy": {"name": "Work Proxy", "profileType": "FixedProfile",
        "fallbackProxy": {"scheme": "http", "host": "10.0.0.2", "port": 3128},
        "auth": {"fallbackProxy": {"username": "alice", "password": "pa\"ss"}},
        "bypassList": [{"conditionType": "BypassCondition", "pattern": "<local>"},
                       {"conditionType": "BypassCondition", "pattern": "[::1]"}]},
      "+auto switch": {"name": "auto switch", "profileType": "SwitchProfile",
        "defaultProfileName": "direct",
        "rules": [
          {"condition": {"conditionType": "HostWildcardCondition", "pattern": "*.corp.example"},
           "profileName": "Work Proxy", "note": "corp \"hosts\""},
          {"condition": {"conditionType": "HostLevelsCondition", "minValue": 0, "maxValue": 0},
           "profileName": "Work Proxy"},
          {"condition": {"conditionType": "HostRegexCondition", "pattern": "(?<=a)b"},
           "profileName": "Work Proxy"}
        ]}
    }"#;

    fn tmp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("rcs-import-unit-{}-{name}", std::process::id()))
    }

    #[test]
    fn rendered_toml_parses_and_validates() {
        let imp = convert(BAK, &ImportOptions::default()).unwrap();
        let text = render_toml(&imp, "Options.bak");
        assert!(text.contains("# Imported from AirSwitch profile \"Work Proxy\""));
        assert!(text.contains("# SKIPPED:"), "{text}");
        let file = FileConfig::from_toml_str(&text, Path::new("x.toml")).unwrap();
        let cfg = Config {
            profiles: file.profiles,
            routing: file.routing,
            ..Config::default()
        };
        cfg.validate().unwrap();
        crate::router::Router::from_input(&cfg.routing_input()).unwrap();
        assert_eq!(cfg.routing.rules.len(), 2);
        assert_eq!(
            cfg.profiles["work_proxy"].password.as_deref(),
            Some("pa\"ss")
        );
        assert_eq!(cfg.routing.rules[0].name.as_deref(), Some("corp \"hosts\""));
    }

    #[test]
    fn run_import_refuses_overwrite_without_force() {
        let bak = tmp("in.bak");
        let out_path = tmp("out.toml");
        std::fs::write(&bak, BAK).unwrap();
        std::fs::write(&out_path, "keep").unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_import(&bak, Some(&out_path), None, false, &mut out, &mut err),
            EXIT_FAILED
        );
        assert!(String::from_utf8_lossy(&err).contains("--force"));
        assert_eq!(std::fs::read_to_string(&out_path).unwrap(), "keep");

        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_import(&bak, Some(&out_path), None, true, &mut out, &mut err),
            0
        );
        assert!(std::fs::read_to_string(&out_path)
            .unwrap()
            .contains("[profiles.work_proxy]"));
        let err = String::from_utf8_lossy(&err);
        assert!(err.contains("warning:") && err.contains("wrote"), "{err}");
        assert!(!err.contains("pa\"ss"));
        std::fs::remove_file(bak).ok();
        std::fs::remove_file(out_path).ok();
    }

    #[test]
    fn run_import_reports_errors() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_import(
                Path::new("/nonexistent/x.bak"),
                None,
                None,
                false,
                &mut out,
                &mut err
            ),
            EXIT_FAILED
        );
        assert!(String::from_utf8_lossy(&err).contains("cannot read"));
    }
}
