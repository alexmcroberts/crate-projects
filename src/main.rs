mod backup_job;
mod dev_cli;
mod hosted;
mod hosted_signin;
mod mcp;
mod mcp_account;
mod mcp_http;
mod oauth_scopes;
mod project_board;
mod shared_cli;

use std::{env, ffi::OsStr, path::Path, process::ExitCode};

use crate_projects::{TemplateManifest, TemplatePackage};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if let [command, rest @ ..] = args.as_slice()
        && command == OsStr::new("csp-backend")
    {
        return match crate_projects::csp::cli::run(rest).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if args.as_slice() == [OsStr::new("project-board-hosted")] {
        return match hosted_signin::projects::run().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if let [command, rest @ ..] = args.as_slice()
        && command == OsStr::new("project-board")
    {
        return match project_board::run(rest).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error:#}");
                ExitCode::FAILURE
            }
        };
    }
    if let [command, rest @ ..] = args.as_slice()
        && command == OsStr::new("planner-backup")
    {
        return match backup_job::run(rest).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if let [command, rest @ ..] = args.as_slice()
        && (command == OsStr::new("dev") || command == OsStr::new("dev-shared"))
    {
        let Some(args) = rest
            .iter()
            .map(|value| value.to_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
        else {
            eprintln!("dev arguments must be UTF-8");
            return ExitCode::FAILURE;
        };
        let result = if command == OsStr::new("dev") {
            dev_cli::run(&args).await
        } else {
            shared_cli::run(&args).await
        };
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if let [command, rest @ ..] = args.as_slice()
        && command == OsStr::new("planner-weekly-preview-scope")
    {
        let [package, did, key] = rest else {
            eprintln!(
                "usage: planner-weekly-preview-scope <planner-package> <test-did> <pilot-space-key>"
            );
            return ExitCode::FAILURE;
        };
        let (Some(did), Some(key)) = (did.to_str(), key.to_str()) else {
            eprintln!("test DID and pilot Space key must be UTF-8");
            return ExitCode::FAILURE;
        };
        return match hosted_signin::weekly_preview_scope(Path::new(package), did, key) {
            Ok(scope) => {
                println!("{scope:#}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if let [command, first, rest @ ..] = args.as_slice()
        && command == OsStr::new("mcp")
    {
        let roots: Vec<_> = std::iter::once(first).chain(rest).map(Path::new).collect();
        return match mcp::run(&roots).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if let [command, first, rest @ ..] = args.as_slice()
        && (command == OsStr::new("mcp-hosted-signin")
            || command == OsStr::new("mcp-hosted-private")
            || command == OsStr::new("mcp-hosted-weekly")
            || command == OsStr::new("mcp-hosted-weekly-release")
            || command == OsStr::new("mcp-hosted-rhythms-release"))
    {
        let roots: Vec<_> = std::iter::once(first).chain(rest).map(Path::new).collect();
        return match hosted_signin::run(&roots, command).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if let [command, first, rest @ ..] = args.as_slice()
        && command == OsStr::new("mcp-hosted-preview")
    {
        let roots: Vec<_> = std::iter::once(first).chain(rest).map(Path::new).collect();
        return match hosted::run(&roots).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if let [command, rest @ ..] = args.as_slice()
        && (command == OsStr::new("mcp-account") || command == OsStr::new("mcp-http"))
    {
        let Some(args) = rest
            .iter()
            .map(|value| value.to_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
        else {
            eprintln!("account MCP arguments must be UTF-8");
            return ExitCode::FAILURE;
        };
        return match mcp_account::run(&args, command == OsStr::new("mcp-http")).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    let [command, manifest] = args.as_slice() else {
        return usage();
    };
    if command != OsStr::new("validate") {
        return usage();
    }

    let path = Path::new(manifest);
    let result = if path.is_dir() {
        TemplatePackage::load(path).map(|_| "package")
    } else {
        TemplateManifest::load_file(path).map(|_| "manifest")
    };
    match result {
        Ok(kind) => {
            println!("Valid template {kind}: {}", path.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            ExitCode::FAILURE
        }
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: space-templates planner-backup [--space-key PILOT_KEY] <metadata|enroll|run|restore|revoke|reset> <planner-package> [encrypted-artifact]\n       space-templates planner-backup --space-key PILOT_KEY delete-backed-up-goal <planner-package> <encrypted-artifact> <rkey>\n       space-templates dev-shared [--space-key KEY] [--allow-writer-pds ORIGIN]... <package> <actor-pds> <actor-did> <authority-pds> <authority-did> <operation>...\n       space-templates validate <package-directory|template.json>\n       space-templates project-board <init|init-daily|web|mcp> <data-dir> [snapshot|port]\n       space-templates mcp <package-directory>...\n       space-templates mcp-hosted-signin <package-directory>...\n       space-templates mcp-hosted-private <planner-package>\n       space-templates mcp-hosted-weekly <planner-package>\n       space-templates mcp-hosted-weekly-release <planner-package>\n       space-templates mcp-hosted-rhythms-release <planner-package>\n       space-templates planner-weekly-preview-scope <planner-package> <test-did> <pilot-space-key>\n       space-templates mcp-hosted-preview <package-directory>...\n       space-templates mcp-account --read-only <package> <https-dev-pds> <account-did>\n       space-templates mcp-account [--fresh-space] <package> <https-dev-pds> <account-did> <write-collection>...\n       space-templates mcp-http [--fresh-space] <package> <https-dev-pds> <account-did> <write-collection>..."
    );
    ExitCode::from(2)
}
