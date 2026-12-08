use serde_json::json;
use std::{env, fs, process::ExitCode};
use yx2ursa_core::{translate, Options, NEAR_SPAN};

fn run() -> Result<(), String> {
    let mut options = Options::default();
    let mut files = Vec::new();
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--relaxed-re") => options.relaxed_re = true,
            Some("--explain") => options.explain = true,
            Some("--no-filesize") => options.filesize = false,
            Some("--near") => options.near = Some(NEAR_SPAN),
            Some("--near-span") => {
                let n = args
                    .next()
                    .and_then(|a| a.to_str()?.parse().ok())
                    .ok_or("--near-span requires a nonnegative integer")?;
                options.near = Some(n);
            }
            Some("--max-exp") => {
                let n = args
                    .next()
                    .and_then(|a| a.to_str()?.parse().ok())
                    .ok_or("--max-exp requires a nonnegative integer")?;
                options.limits.max_alt = n;
                options.limits.max_set = n;
                options.limits.max_exp = n;
            }
            Some("--") => {
                files.extend(args);
                break;
            }
            Some(flag) if flag.starts_with('-') => return Err(format!("unknown option {flag}")),
            _ => files.push(arg),
        }
    }
    if files.is_empty() {
        return Err(
            "usage: yx2ursa [--relaxed-re] [--explain] [--no-filesize] [--near] \
             [--near-span N] [--max-exp N] FILE..."
                .into(),
        );
    }
    let mut failed = false;
    for f in files {
        let mut result = match fs::read(&f) {
            Ok(src) => std::panic::catch_unwind(|| translate(&src, &options))
                .map_err(|_| "translator panicked".to_string()),
            Err(e) => Err(e.to_string()),
        }
        .unwrap_or_else(|err| {
            failed = true;
            json!({"error": err, "combined": "{}", "combined_ir": "all"})
        });
        result["file"] = json!(f.to_string_lossy());
        println!("{result}");
    }
    if failed {
        Err("one or more inputs failed".into())
    } else {
        Ok(())
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
