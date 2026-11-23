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
    let manager = Command::new("systemctl")
        .args(["--user", "show-environment"])
        .output()
        .map_err(|error| io::Error::other(format!("run systemctl --user: {error}")))?;
    if !manager.status.success() {
        return Err(io::Error::other(format!(
            "systemd user manager is unavailable: {}",
            String::from_utf8_lossy(&manager.stderr).trim()
        )));
    }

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

    run_systemctl(&["daemon-reload"])?;
    run_systemctl(&["enable", SERVICE_NAME])?;
    if systemctl_status(&["is-active", "--quiet", SERVICE_NAME])?.success() {
        run_systemctl(&["restart", SERVICE_NAME])?;
    } else {
        run_systemctl(&["start", SERVICE_NAME])?;
    }

    println!(
        "Installed and started the per-user systemd service {SERVICE_NAME}.\nBinary: {}\nUnit:   {}",
        installed_executable.display(),
        unit_path.display()
    );
    Ok(())
}

fn service_unit(executable: &Path, config: &Config) -> io::Result<String> {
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

    let exec_start = args
        .iter()
        .map(|arg| systemd_quote(arg))
        .collect::<io::Result<Vec<_>>>()?
        .join(" ");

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

fn run_systemctl(args: &[&str]) -> io::Result<ExitStatus> {
    let status = systemctl_status(args)?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "systemctl --user {} failed with status {status}",
            args.join(" ")
        )));
    }
    Ok(status)
}

fn systemctl_status(args: &[&str]) -> io::Result<ExitStatus> {
    Command::new("systemctl")
        .arg("--user")
        .args(args)
        .status()
        .map_err(|error| io::Error::other(format!("run systemctl --user: {error}")))
}
