//! The `@inspectFile` operator: checks the value with a script or an
//! external program.
//!
//! The parameter is either a Lua script (run through `lua::Lua`) or
//! an external program, the approver, that receives the value as its only
//! argument. The first byte of what the approver prints is its verdict: `1`
//! approves the value, and anything else is a match. A value the approver
//! gave no verdict on is not approved: that is a match too.

use crate::lua::Lua;
use crate::operators::operator::Param;
use crate::transaction::Transaction;
use crate::utils::system::find_resource;

#[derive(Debug)]
pub struct InspectFile {
    param: Param,
    check: Check,
}

/// What is asked about a value.
#[derive(Debug)]
enum Check {
    /// A Lua script (a `.lua` file).
    Script(Lua),
    /// The path of a program.
    Program(String),
}

impl InspectFile {
    /// Finds the program or script `param` names; `config_file` is the
    /// configuration file of the rule.
    pub fn new(param: Param, config_file: &str) -> Result<Self, String> {
        let name = param.literal_lossy();

        let lookup = find_resource(&name, config_file);
        let file = lookup.path.unwrap_or_default();
        if std::fs::File::open(&file).is_err() {
            return Err(format!("Failed to open file: {}. {}", name, lookup.looked_at));
        }

        // A `.lua` file is a script: one that does not load (it does not
        // compile, or Lua support is not built in) is an error, not a
        // program to run.
        let check = if file.ends_with(".lua") { Check::Script(Lua::from_script(&file)?) } else { Check::Program(file) };
        Ok(InspectFile { param, check })
    }

    pub fn param(&self) -> &Param {
        &self.param
    }

    /// Whether the script or program reports a match for `input` (a file
    /// name).
    pub fn evaluate(&self, t: &mut Transaction<'_>, input: &[u8]) -> bool {
        match &self.check {
            // An empty value is no argument for `main`.
            Check::Script(script) => script.run(t, Some(input).filter(|input| !input.is_empty())),
            Check::Program(program) => {
                // A program argument ends at its first NUL byte: the
                // approver would judge only the part before it.
                if input.contains(&0) {
                    crate::ms_dbg!(
                        t,
                        4,
                        "InspectFile: the value contains a NUL byte and cannot be passed whole to the approver; \
                         treating it as rejected."
                    );
                    return true;
                }
                let no_verdict = match run_program(program, input, &t.variable_envs) {
                    Ok(output) => match output.first() {
                        Some(verdict) => return *verdict != b'1',
                        None => "no output".to_string(),
                    },
                    Err(e) => e.to_string(),
                };
                crate::ms_dbg!(
                    t,
                    4,
                    "InspectFile: the approver gave no verdict ({}); treating the value as rejected.",
                    no_verdict
                );
                true
            }
        }
    }
}

/// Runs `file` with `arg`, as `posix_spawn` would: the path is
/// not searched in `PATH`, stdin and stderr are inherited and stdout
/// is captured. The program gets the environment of the process plus
/// `envs`, what `setenv` actions set in the transaction. Returns what
/// the program printed, whatever its exit status (a program that prints
/// its verdict and is then killed has given it).
#[cfg(unix)]
fn run_program(
    file: &str,
    arg: &[u8],
    envs: &std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
) -> std::io::Result<Vec<u8>> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    // The path is used as it is; `std::process` would search PATH
    // for a bare name, so make such a path explicitly relative.
    let program = if file.contains('/') { file.to_string() } else { format!("./{}", file) };
    // What the system cannot take as an environment entry is left out.
    let passable = |(name, value): &(&Vec<u8>, &Vec<u8>)| {
        !name.is_empty() && !name.contains(&b'=') && !name.contains(&0) && !value.contains(&0)
    };
    let envs = envs.iter().filter(passable).map(|(n, v)| (OsStr::from_bytes(n), OsStr::from_bytes(v)));

    let output = Command::new(program)
        .arg0(file)
        .arg(OsStr::from_bytes(arg))
        .envs(envs)
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .stdout(Stdio::piped())
        .output()?;
    Ok(output.stdout)
}

#[cfg(not(unix))]
fn run_program(
    file: &str,
    arg: &[u8],
    envs: &std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
) -> std::io::Result<Vec<u8>> {
    use std::process::{Command, Stdio};

    let passable = |(name, value): &(&Vec<u8>, &Vec<u8>)| {
        !name.is_empty() && !name.contains(&b'=') && !name.contains(&0) && !value.contains(&0)
    };
    let envs = envs
        .iter()
        .filter(passable)
        .map(|(name, value)| (String::from_utf8_lossy(name).into_owned(), String::from_utf8_lossy(value).into_owned()));
    let output = Command::new(file)
        .arg(String::from_utf8_lossy(arg).into_owned())
        .envs(envs)
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .stdout(Stdio::piped())
        .output()?;
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operators::operator::Operator;
    use crate::operators::operator::test_support::eval;

    /// The operator of the program `file`, without asking the Lua engine
    /// whether the file is a script.
    fn op(file: &str) -> Operator {
        Operator::InspectFile(InspectFile { param: Param::from_text(file), check: Check::Program(file.to_string()) })
    }

    #[test]
    fn external_program() {
        // /bin/echo prints its argument: "1\n" does not match, "0\n" does.
        let echo = op("/bin/echo");
        assert!(!eval(&echo, b"1"));
        assert!(eval(&echo, b"0"));
        assert!(eval(&echo, b"whee"));

        let helper = format!("{}/../../test/test-cases/data/inspectfile-posix-helper.sh", env!("CARGO_MANIFEST_DIR"));
        let helper = op(&helper);
        assert!(eval(&helper, b"match"));
        assert!(!eval(&helper, b"nomatch"));
        // Spaces and shell characters are passed as a single argument:
        // the helper does not know it, prints nothing, and that is no
        // approval.
        assert!(eval(&helper, b"nomatch; echo 1"));
    }

    /// The verdict is the first byte printed, whatever the exit status;
    /// only `1` approves.
    #[test]
    fn the_verdict_of_the_approver() {
        let data = format!("{}/../../test/test-cases/data", env!("CARGO_MANIFEST_DIR"));
        let helper = op(&format!("{data}/inspectfile-verdict-helper.sh"));
        assert!(!eval(&helper, b"approve"));
        assert!(!eval(&helper, b"approve-exit-1"));
        assert!(eval(&helper, b"reject-exit-1"));
        assert!(eval(&helper, b"reject-killed"));
        assert!(eval(&helper, b"reject-one-byte"));
    }

    /// Without a verdict the value is not approved: an approver that
    /// prints nothing (or only to stderr), one that cannot be started,
    /// and a value that cannot be handed over whole.
    #[test]
    fn no_verdict_is_a_match() {
        let data = format!("{}/../../test/test-cases/data", env!("CARGO_MANIFEST_DIR"));
        assert!(eval(&op(&format!("{data}/inspectfile-verdict-helper.sh")), b"no-output"));
        let helper = op(&format!("{data}/inspectfile-posix-helper.sh"));
        assert!(eval(&helper, b"stderr-only"));
        assert!(eval(&helper, b"other"));
        assert!(eval(&op(&format!("{data}/inspectfile-not-executable.txt")), b"approve"));
        // The part before the NUL byte alone would be approved.
        assert!(!eval(&helper, b"nomatch"));
        assert!(eval(&helper, b"nomatch\0x"));
    }

    /// A `.lua` file that does not load refuses the rule. (It used to be
    /// run as a program.)
    #[test]
    fn a_lua_script_that_does_not_load_is_an_error() {
        let dir = std::env::temp_dir().join(format!("msrs-inspectfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("broken.lua");
        std::fs::write(&script, "function main( return 1 end\n").unwrap();
        let e = InspectFile::new(Param::from_text(script.to_str().unwrap()), "/etc/x.conf").unwrap_err();
        if cfg!(feature = "lua") {
            assert!(e.starts_with("Problems load script: Failed to compile script '"), "{}", e);
        } else {
            assert_eq!(e, "Lua support was not enabled.");
        }
        let mut rules = crate::RulesBuilder::new();
        let conf = format!("SecRule FILES_TMPNAMES \"@inspectFile {}\" \"id:1,phase:2,deny\"", script.display());
        assert!(rules.load(&conf).unwrap_err().message().contains(&e));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_file() {
        let e = InspectFile::new(Param::from_text("/nonexistent/prog"), "/etc/x.conf").unwrap_err();
        assert!(e.starts_with("Failed to open file: /nonexistent/prog. Looking at: "), "{}", e);
    }
}
