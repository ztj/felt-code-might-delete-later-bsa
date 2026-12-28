//! DEVELOPMENT ONLY: stands in for the external identity provider.
//!
//! Usage: mint-token <username> [--team T]... [--perm P]... [--ttl SECONDS]
//!                   [--key PATH] [--iss ISSUER] [--aud AUDIENCE]

use anyhow::{Context, Result, bail};
use notes_service::{
    auth::{IdentityClaims, dev_issuer},
    config::{DEFAULT_AUDIENCE, DEFAULT_ISSUER},
};

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut sub = None;
    let mut teams = Vec::new();
    let mut perms = Vec::new();
    let mut ttl: i64 = 3600;
    let mut key_path = "dev/keys/jwt-dev-private.pem".to_owned();
    let mut iss = DEFAULT_ISSUER.to_owned();
    let mut aud = DEFAULT_AUDIENCE.to_owned();

    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().with_context(|| format!("{name} needs a value"));
        match arg.as_str() {
            "--team" => teams.push(value("--team")?),
            "--perm" => perms.push(value("--perm")?),
            "--ttl" => {
                ttl = value("--ttl")?
                    .parse()
                    .context("--ttl must be an integer")?;
            }
            "--key" => key_path = value("--key")?,
            "--iss" => iss = value("--iss")?,
            "--aud" => aud = value("--aud")?,
            "-h" | "--help" => {
                eprintln!(
                    "usage: mint-token <username> [--team T]... [--perm P]... [--ttl SECONDS] [--key PATH] [--iss ISSUER] [--aud AUDIENCE]"
                );
                return Ok(());
            }
            other if other.starts_with('-') => bail!("unknown flag {other}"),
            other if sub.is_none() => sub = Some(other.to_owned()),
            other => bail!("unexpected argument {other}"),
        }
    }

    let sub = sub.context("username is required (see --help)")?;
    let pem = std::fs::read(&key_path).with_context(|| format!("reading {key_path}"))?;
    let identity = IdentityClaims { sub, teams, perms };
    println!("{}", dev_issuer::mint(&pem, &identity, &iss, &aud, ttl)?);
    Ok(())
}
