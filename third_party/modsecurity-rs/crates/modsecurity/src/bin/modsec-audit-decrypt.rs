//! `modsec-audit-decrypt`: the JSON audit log with its encrypted parts
//! restored (`SecAuditLogEncryptedParts`).
//!
//! Reads the entries of a serial log, of Concurrent entry files, or of the
//! standard input (one entry per line), and writes each entry as it would
//! have been written without encryption. Lines that have nothing encrypted
//! are written as they are; a line that cannot be decrypted is written as
//! it is too, and reported on the standard error (the exit status is then
//! 1).

use std::io::{BufRead, BufReader, Read, Write};

use modsecurity::internal::audit_log_encryption::{PrivateKey, decrypt_entry};

const USAGE: &str = "Use: modsec-audit-decrypt -k <private key file> [<audit log file>...]

Writes the JSON audit log entries of the files (or of the standard input)
with their encrypted parts restored. The key is the PEM private key (PKCS #8)
of the public key of SecAuditLogEncryptionKey, e.g. as made by:
    openssl genpkey -algorithm X25519 -out private.pem
    openssl pkey -in private.pem -pubout -out public.pem";

fn main() {
    let mut args = std::env::args().skip(1);
    let mut key_file = None;
    let mut files = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-k" | "--key" => key_file = args.next(),
            "-h" | "--help" => {
                println!("{USAGE}");
                return;
            }
            _ => files.push(arg),
        }
    }
    let Some(key_file) = key_file else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    let key = match std::fs::read(&key_file).map_err(|e| e.to_string()).and_then(|pem| PrivateKey::from_pem(&pem)) {
        Ok(key) => key,
        Err(error) => {
            eprintln!("{key_file}: {error}");
            std::process::exit(2);
        }
    };
    if files.is_empty() {
        files.push("-".to_string());
    }

    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let mut failed = false;
    for file in &files {
        let input: Box<dyn Read> = if file == "-" {
            Box::new(std::io::stdin().lock())
        } else {
            match std::fs::File::open(file) {
                Ok(f) => Box::new(f),
                Err(error) => {
                    eprintln!("{file}: {error}");
                    failed = true;
                    continue;
                }
            }
        };
        for (number, line) in BufReader::new(input).split(b'\n').enumerate() {
            let line = match line {
                Ok(line) => line,
                Err(error) => {
                    eprintln!("{file}: {error}");
                    failed = true;
                    break;
                }
            };
            let entry = if line.trim_ascii().is_empty() { Ok(None) } else { decrypt_entry(&line, &key) };
            let written = match entry {
                Ok(Some(entry)) => out.write_all(&entry),
                Ok(None) => out.write_all(&line),
                Err(error) => {
                    eprintln!("{file}:{}: {error}", number + 1);
                    failed = true;
                    out.write_all(&line)
                }
            };
            if written.and_then(|()| out.write_all(b"\n")).is_err() {
                std::process::exit(1);
            }
        }
    }
    if out.flush().is_err() || failed {
        std::process::exit(1);
    }
}
