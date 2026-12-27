use std::{
    env, fs,
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
};

use crate::config::Config;

const SERVICE_NAME: &str = "shellgate.service";
const SYSTEM_USER: &str = "shellgate";
const SYSTEM_BINARY: &str = "/usr/local/bin/shellgate";
const SYSTEM_STATE_DIR: &str = "/var/lib/shellgate";
const SYSTEM_STATE_FILE: &str = "/var/lib/shellgate/state.json";
const SYSTEM_UNIT_PATH: &str = "/etc/systemd/system/shellgate.service";

pub fn install_service(config: &Config) -> io::Result<()> {
    if unsafe { libc::geteuid() } == 0 {
        let mut system_config = config.clone();
        if !system_config.state_file_explicit {
            system_config.state_file = PathBuf::from(SYSTEM_STATE_FILE);
        }
        install_system_service(&system_config)
    } else {
        install_user_service(config)
    }
}

pub fn install_user_service(config: &Config) -> io::Result<()> {
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("HOME is unset; cannot install a user service"))?;
    if !home.is_absolute() {
        return Err(io::Error::other("HOME must be an absolute path"));
    }
    let config_home = match env::var_os("XDG_CONFIG_HOME") {
        Some(path) => {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err(io::Error::other("XDG_CONFIG_HOME must be an absolute path"));
            }
            path
        }
        None => home.join(".config"),
    };

    // Check for a working user manager before changing files.
    check_manager(true)?;

    let executable = env::current_exe()?.canonicalize()?;
    let installed_dir = home.join(".local/bin");
    fs::create_dir_all(&installed_dir)?;
    let installed_executable = installed_dir.join("shellgate");
    if installed_executable.canonicalize().ok().as_deref() != Some(executable.as_path()) {
        copy_executable(&executable, &installed_executable)?;
    }

    let unit_dir = config_home.join("systemd/user");
    fs::create_dir_all(&unit_dir)?;
    let unit_path = unit_dir.join(SERVICE_NAME);
    let unit = service_unit(&installed_executable, config)?;
    write_atomic(&unit_path, unit.as_bytes(), 0o644)?;

    run_systemctl(&["daemon-reload"], true)?;
    run_systemctl(&["enable", SERVICE_NAME], true)?;
    if systemctl_status(&["is-active", "--quiet", SERVICE_NAME], true)?.success() {
        run_systemctl(&["restart", SERVICE_NAME], true)?;
    } else {
        run_systemctl(&["start", SERVICE_NAME], true)?;
    }

    println!(
        "Installed and started the per-user systemd service {SERVICE_NAME}.\nBinary: {}\nUnit:   {}",
        installed_executable.display(),
        unit_path.display()
    );
    Ok(())
}

fn check_manager(user_scope: bool) -> io::Result<()> {
    let mut command = Command::new("systemctl");
    if user_scope {
        command.arg("--user");
    }
    let output = command.args(["show", "--property=Version"]).output()?;
    if !output.status.success() {
        let scope = if user_scope { "user" } else { "system" };
        return Err(io::Error::other(format!(
            "systemd {scope} manager is unavailable: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

fn install_system_service(config: &Config) -> io::Result<()> {
    check_manager(false)?;
    ensure_shellgate_account()?;

    let executable = env::current_exe()?.canonicalize()?;
    let installed_executable = PathBuf::from(SYSTEM_BINARY);
    fs::create_dir_all(
        installed_executable
            .parent()
            .ok_or_else(|| io::Error::other("system binary path has no parent directory"))?,
    )?;
    if installed_executable.canonicalize().ok().as_deref() != Some(executable.as_path()) {
        copy_executable(&executable, &installed_executable)?;
    }

    let unit_path = PathBuf::from(SYSTEM_UNIT_PATH);
    let unit = system_service_unit(&installed_executable, config)?;
    write_atomic(&unit_path, unit.as_bytes(), 0o644)?;

    run_systemctl(&["daemon-reload"], false)?;
    run_systemctl(&["enable", SERVICE_NAME], false)?;
    if systemctl_status(&["is-active", "--quiet", SERVICE_NAME], false)?.success() {
        run_systemctl(&["restart", SERVICE_NAME], false)?;
    } else {
        run_systemctl(&["start", SERVICE_NAME], false)?;
    }

    println!(
        "Installed and started the system systemd service {SERVICE_NAME}.\nRuns as: {SYSTEM_USER}\nBinary:  {}\nUnit:    {}\nState:   {}",
        installed_executable.display(),
        unit_path.display(),
        config.state_file.display()
    );
    Ok(())
}

fn service_unit(executable: &Path, config: &Config) -> io::Result<String> {
    let exec_start = service_exec_start(executable, config)?;

    Ok(format!(
        "[Unit]\n\
         Description=Shellgate browser terminal hub\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec_start}\n\
         Restart=on-failure\n\
         RestartSec=5s\n\
         UMask=0077\n\n\
         [Install]\n\
         WantedBy=default.target\n"
    ))
}

fn system_service_unit(executable: &Path, config: &Config) -> io::Result<String> {
    let exec_start = service_exec_start(executable, config)?;

    Ok(format!(
        "[Unit]\n\
         Description=Shellgate browser terminal hub\n\n\
         [Service]\n\
         Type=simple\n\
         User={SYSTEM_USER}\n\
         Environment=HOME={SYSTEM_STATE_DIR}\n\
         Environment=SHELL=/bin/sh\n\
         WorkingDirectory={SYSTEM_STATE_DIR}\n\
         StateDirectory=shellgate\n\
         StateDirectoryMode=0700\n\
         ExecStart={exec_start}\n\
         Restart=on-failure\n\
         RestartSec=5s\n\
         UMask=0077\n\
         NoNewPrivileges=true\n\
         CapabilityBoundingSet=\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    ))
}

fn service_exec_start(executable: &Path, config: &Config) -> io::Result<String> {
    let mut args = vec![
        path_string(executable)?,
        "--listen".to_owned(),
        config.listen.to_string(),
        "--origin".to_owned(),
        config.origin.as_str().to_owned(),
        "--state".to_owned(),
        absolute_path(&config.state_file)?,
    ];
    if let Some(cert) = &config.tls_cert {
        args.extend(["--tls-cert".to_owned(), absolute_path(cert)?]);
    }
    if let Some(key) = &config.tls_key {
        args.extend(["--tls-key".to_owned(), absolute_path(key)?]);
    }
    args.extend([
        "--host-name".to_owned(),
        config.host_name.clone(),
        "--session-idle-secs".to_owned(),
        config.session_idle_secs.to_string(),
    ]);
    if !config.enable_local {
        args.push("--no-local".to_owned());
    }
    if config.evict_oldest_challenge {
        args.push("--evict-oldest-challenge".to_owned());
    }

    Ok(args
        .iter()
        .map(|arg| systemd_quote(arg))
        .collect::<io::Result<Vec<_>>>()?
        .join(" "))
}

fn ensure_shellgate_account() -> io::Result<()> {
    if let Some((uid, gid, groups)) = account_ids(SYSTEM_USER)? {
        if uid == 0 || gid == 0 || groups.as_slice() != [gid] {
            return Err(io::Error::other(format!(
                "existing account {SYSTEM_USER} is not an unprivileged dedicated account (uid={uid}, gid={gid}, groups={groups:?}); remove its extra group memberships or choose another account"
            )));
        }
        if !confirm(
            "Use the existing unprivileged 'shellgate' account for the system service? [Y/n] ",
            true,
        )? {
            return Err(io::Error::other(
                "system installation cancelled; the service must run as the unprivileged shellgate account",
            ));
        }
        return Ok(());
    }

    if !confirm(
        "Create a dedicated system user 'shellgate' to run the service without root access? [Y/n] ",
        true,
    )? {
        return Err(io::Error::other(
            "system installation cancelled; create an unprivileged 'shellgate' account and rerun install",
        ));
    }

    let nologin = ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false"]
        .into_iter()
        .find(|path| Path::new(path).exists())
        .ok_or_else(|| {
            io::Error::other("could not find nologin or false for the shellgate account")
        })?;
    let output = Command::new("useradd")
        .args([
            "--system",
            "--user-group",
            "--no-create-home",
            "--home-dir",
            SYSTEM_STATE_DIR,
            "--shell",
            nologin,
            SYSTEM_USER,
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|error| io::Error::other(format!("run useradd for {SYSTEM_USER}: {error}")))?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "could not create the {SYSTEM_USER} system account: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    match account_ids(SYSTEM_USER)? {
        Some((uid, gid, groups)) if uid != 0 && gid != 0 && groups.as_slice() == [gid] => Ok(()),
        Some((uid, gid, groups)) => Err(io::Error::other(format!(
            "created account {SYSTEM_USER} is not unprivileged (uid={uid}, gid={gid}, groups={groups:?})"
        ))),
        None => Err(io::Error::other(format!(
            "useradd succeeded but account {SYSTEM_USER} could not be found"
        ))),
    }
}

fn account_ids(name: &str) -> io::Result<Option<(u32, u32, Vec<u32>)>> {
    let Some(uid) = read_id_values(&["-u", name])? else {
        return Ok(None);
    };
    let gid = read_id_values(&["-g", name])?
        .and_then(|values| values.first().copied())
        .ok_or_else(|| io::Error::other(format!("could not read the primary group for {name}")))?;
    let groups = read_id_values(&["-G", name])
        .map_err(|error| io::Error::other(format!("could not read groups for {name}: {error}")))?
        .ok_or_else(|| io::Error::other(format!("could not read groups for {name}")))?;
    Ok(Some((uid[0], gid, groups)))
}

fn read_id_values(args: &[&str]) -> io::Result<Option<Vec<u32>>> {
    let output = Command::new("id")
        .args(args)
        .output()
        .map_err(|error| io::Error::other(format!("run id {}: {error}", args.join(" "))))?;
    if !output.status.success() {
        return Ok(None);
    }
    let values = String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .map(|value| {
            value.parse::<u32>().map_err(|_| {
                io::Error::other(format!(
                    "id {} returned an invalid numeric identifier",
                    args.join(" ")
                ))
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    if values.is_empty() {
        return Err(io::Error::other(format!(
            "id {} returned no numeric identifier",
            args.join(" ")
        )));
    }
    Ok(Some(values))
}

fn confirm(question: &str, default_yes: bool) -> io::Result<bool> {
    loop {
        print!("{question}");
        io::stdout().flush()?;
        let mut answer = String::new();
        if io::stdin().read_line(&mut answer)? == 0 {
            return Err(io::Error::other(
                "cannot read install confirmation; run the system install from an interactive terminal",
            ));
        }
        match answer.trim().to_ascii_lowercase().as_str() {
            "" => return Ok(default_yes),
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => println!("Please answer y or n."),
        }
    }
}

fn absolute_path(path: &Path) -> io::Result<String> {
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()?.join(path)
    };
    path_string(&path)
}

fn path_string(path: &Path) -> io::Result<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("systemd service paths must be valid UTF-8"))
}

fn systemd_quote(value: &str) -> io::Result<String> {
    if value.chars().any(|character| character.is_control()) {
        return Err(io::Error::other(
            "systemd service arguments cannot contain control characters",
        ));
    }

    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('"');
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '$' => escaped.push_str("$$"),
            '%' => escaped.push_str("%%"),
            _ => escaped.push(character),
        }
    }
    escaped.push('"');
    Ok(escaped)
}

fn copy_executable(source: &Path, destination: &Path) -> io::Result<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| io::Error::other("installed binary path has no parent directory"))?;
    let temporary = parent.join(format!(".shellgate.{}.tmp", std::process::id()));

    let result = (|| {
        let mut input = File::open(source)?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        io::copy(&mut input, &mut output)?;
        output.set_permissions(fs::Permissions::from_mode(0o755))?;
        output.sync_all()?;
        drop(output);
        fs::rename(&temporary, destination)
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn write_atomic(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("systemd unit path has no parent directory"))?;
    let temporary = parent.join(format!(".shellgate.{}.tmp", std::process::id()));

    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(contents)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn run_systemctl(args: &[&str], user_scope: bool) -> io::Result<ExitStatus> {
    let status = systemctl_status(args, user_scope)?;
    if !status.success() {
        let scope = if user_scope { "--user " } else { "" };
        return Err(io::Error::other(format!(
            "systemctl {scope}{} failed with status {status}",
            args.join(" ")
        )));
    }
    Ok(status)
}

fn systemctl_status(args: &[&str], user_scope: bool) -> io::Result<ExitStatus> {
    let mut command = Command::new("systemctl");
    if user_scope {
        command.arg("--user");
    }
    command.args(args).status().map_err(|error| {
        let scope = if user_scope { "--user " } else { "" };
        io::Error::other(format!("run systemctl {scope}{}: {error}", args.join(" ")))
    })
}
