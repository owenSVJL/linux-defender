use crate::engine::util::{command_exists, format_bytes};
use rand::RngCore;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct SandboxConfig {
    pub timeout_secs: u64,
    pub memory_mb: u64,
    pub network: bool,
    pub trace: bool,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 15,
            memory_mb: 1536,
            network: false,
            trace: true,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SandboxResult {
    pub executed: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub backend: String,
    pub error: Option<String>,
    pub output: Vec<String>,
    pub artifacts: Vec<String>,
    pub command: String,
    pub network_isolated: bool,
}

pub fn available() -> bool {
    command_exists("bwrap")
}

fn choose_runner(path: &Path, copy: &Path) -> Result<Vec<String>, String> {
    let mut head = [0u8; 4096];
    let mut f = fs::File::open(path).map_err(|e| e.to_string())?;
    let n = f.read(&mut head).map_err(|e| e.to_string())?;
    let head = &head[..n];
    if head.starts_with(b"MZ") {
        return Err(
            "Windows executable: native detonation is not supported without an isolated Wine setup. Use static analysis."
                .into(),
        );
    }
    if head.starts_with(b"\x7fELF") {
        return Ok(vec!["/work/sample".into()]);
    }
    if head.starts_with(b"#!") {
        return Ok(vec!["/work/sample".into()]);
    }
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let interpreter = match ext.as_str() {
        "sh" | "bash" => "/bin/bash",
        "zsh" => "/usr/bin/zsh",
        "fish" => "/usr/bin/fish",
        "py" => "/usr/bin/python3",
        "pl" => "/usr/bin/perl",
        "rb" => "/usr/bin/ruby",
        "js" | "mjs" | "cjs" => "/usr/bin/node",
        "php" => "/usr/bin/php",
        "lua" => "/usr/bin/lua",
        "awk" => "/usr/bin/awk",
        _ => {
            return Err(format!(
                "Non-executable type ({}): no detonation possible, static analysis only.",
                path.extension()
                    .map(|e| e.to_string_lossy().to_string())
                    .unwrap_or_else(|| "unknown".into())
            ))
        }
    };
    if !Path::new(interpreter).exists() {
        return Err(format!("Interpreter missing: {interpreter}"));
    }
    let _ = copy;
    Ok(vec![interpreter.into(), "/work/sample".into()])
}

fn push_ro_bind(args: &mut Vec<String>, path: &str) {
    if Path::new(path).exists() && !args.iter().any(|a| a == path) {
        args.push("--ro-bind".into());
        args.push(path.into());
        args.push(path.into());
    }
}

pub fn run_sample(
    path: &Path,
    cfg: &SandboxConfig,
    log: &(dyn Fn(String) + Send + Sync),
) -> SandboxResult {
    let started = Instant::now();
    let mut result = SandboxResult {
        backend: "bubblewrap (namespaces) + rlimits".into(),
        network_isolated: !cfg.network,
        ..Default::default()
    };
    let emit = |line: String| log(line);

    emit("Preparing the disposable isolated space…".into());
    if !available() {
        result.error = Some(
            "bubblewrap not found. Install it: sudo apt install bubblewrap".into(),
        );
        emit("ERROR: bubblewrap (bwrap) is not installed.".into());
        return result;
    }
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            result.error = Some(format!("File inaccessible: {e}"));
            return result;
        }
    };
    if meta.len() > 512 * 1024 * 1024 {
        result.error = Some("File too large for detonation (max 512 MB).".into());
        return result;
    }
    let base = PathBuf::from("/var/tmp/linux-defender-sandbox");
    if fs::create_dir_all(&base).is_err() {
        return {
            result.error = Some("Cannot create /var/tmp/linux-defender-sandbox".into());
            result
        };
    }
    let run_dir = base.join(format!("run_{}", random_id()));
    if let Err(e) = fs::create_dir_all(&run_dir) {
        result.error = Some(format!("Cannot create the sandbox: {e}"));
        return result;
    }
    let copy = run_dir.join("sample");
    if let Err(e) = fs::copy(path, &copy) {
        result.error = Some(format!("Copy failed: {e}"));
        let _ = fs::remove_dir_all(&run_dir);
        return result;
    }
    let _ = fs::set_permissions(&copy, fs::Permissions::from_mode(0o700));

    let runner = match choose_runner(path, &copy) {
        Ok(r) => r,
        Err(e) => {
            result.error = Some(e.clone());
            emit(format!("Detonation failed: {e}"));
            let _ = fs::remove_dir_all(&run_dir);
            return result;
        }
    };
    let use_strace = cfg.trace && command_exists("strace");
    let mut command = Command::new("bwrap");
    let mut args: Vec<String> = vec![
        "--die-with-parent".into(),
        "--new-session".into(),
        "--clearenv".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--hostname".into(),
        "sandbox".into(),
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--tmpfs".into(),
        "/home".into(),
        "--tmpfs".into(),
        "/root".into(),
        "--tmpfs".into(),
        "/run".into(),
    ];
    if cfg.network {
        for flag in [
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup-try",
        ] {
            args.push(flag.into());
        }
    } else {
        args.push("--unshare-all".into());
    }
    for p in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/etc", "/opt"] {
        push_ro_bind(&mut args, p);
    }
    if cfg.network {
        push_ro_bind(&mut args, "/etc/resolv.conf");
    }
    args.extend([
        "--dir".into(),
        "/work".into(),
        "--bind".into(),
        run_dir.display().to_string(),
        "/work".into(),
        "--chdir".into(),
        "/work".into(),
        "--setenv".into(),
        "HOME".into(),
        "/work".into(),
        "--setenv".into(),
        "PATH".into(),
        "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".into(),
        "--setenv".into(),
        "LANG".into(),
        "C.UTF-8".into(),
        "--setenv".into(),
        "TMPDIR".into(),
        "/tmp".into(),
        "--".into(),
    ]);
    if use_strace {
        args.extend([
            "strace".into(),
            "-f".into(),
            "-e".into(),
            "trace=%network,execve".into(),
            "-o".into(),
            "/work/.trace".into(),
            "--".into(),
        ]);
    }
    args.extend(runner.clone());
    command.args(&args);
    command.stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(Stdio::null());
    let memory = cfg.memory_mb.max(128) * 1024 * 1024;
    let cpu = cfg.timeout_secs + 3;
    unsafe {
        command.pre_exec(move || {
            let lim = |res: u32, cur: u64| {
                let rl = libc::rlimit {
                    rlim_cur: cur as libc::rlim_t,
                    rlim_max: cur as libc::rlim_t,
                };
                libc::setrlimit(res, &rl);
            };
            lim(libc::RLIMIT_AS, memory);
            lim(libc::RLIMIT_CPU, cpu.max(1));
            lim(libc::RLIMIT_FSIZE, 256 * 1024 * 1024);
            lim(libc::RLIMIT_NOFILE, 256);
            lim(libc::RLIMIT_NPROC, 4096);
            lim(libc::RLIMIT_CORE, 0);
            Ok(())
        });
    }
    result.command = runner.join(" ");
    emit(format!("Command: {}", result.command));
    emit(format!(
        "Isolation: network {}, /home hidden, read-only system, RAM {} MB, CPU {} s.",
        if cfg.network { "ENABLED" } else { "disabled" },
        cfg.memory_mb,
        cfg.timeout_secs
    ));
    if use_strace {
        emit("Network/execve syscall tracing enabled (strace).".into());
    }
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            result.error = Some(format!("Cannot launch bwrap: {e}"));
            let _ = fs::remove_dir_all(&run_dir);
            return result;
        }
    };
    result.executed = true;
    let output = Arc::new(Mutex::new(Vec::<String>::new()));
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let mut readers = Vec::new();
    if let Some(stream) = stdout {
        readers.push(spawn_reader(stream, "stdout", output.clone()));
    }
    if let Some(stream) = stderr {
        readers.push(spawn_reader(stream, "stderr", output.clone()));
    }
    let mut timed_out = false;
    let mut emitted = 0usize;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(e) => {
                result.error = Some(format!("Cannot wait for process: {e}"));
                let _ = child.kill();
                break None;
            }
        }
        {
            let lines = output.lock().unwrap();
            while emitted < lines.len() {
                log(lines[emitted].clone());
                emitted += 1;
            }
        }
        if started.elapsed() > Duration::from_secs(cfg.timeout_secs) {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(40));
    };
    for r in readers {
        let _ = r.join();
    }
    {
        let lines = output.lock().unwrap();
        while emitted < lines.len() {
            log(lines[emitted].clone());
            emitted += 1;
        }
    }
    result.exit_code = status.and_then(|s| s.code());
    result.timed_out = timed_out;
    if timed_out {
        emit(format!(
            "Time limit of {} s reached: process killed.",
            cfg.timeout_secs
        ));
    } else if let Some(code) = result.exit_code {
        emit(format!("Process exited with code {code}."));
    }
    if let Ok(trace) = fs::read_to_string(run_dir.join(".trace")) {
        emit("— System call trace (excerpt) —".into());
        let lines: Vec<&str> = trace.lines().collect();
        for line in lines.iter().rev().take(50).collect::<Vec<_>>().into_iter().rev() {
            emit(line.chars().take(400).collect());
        }
    }
    // Collect dropped files before deleting the disposable directory.
    if let Ok(entries) = fs::read_dir(&run_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "sample" || name == ".trace" {
                continue;
            }
            if let Ok(m) = entry.metadata() {
                result
                    .artifacts
                    .push(format!("{} ({})", name, format_bytes(m.len())));
            }
        }
    }
    let _ = fs::remove_dir_all(&run_dir);
    result.output = output.lock().unwrap().clone();
    result.duration_ms = started.elapsed().as_millis() as u64;
    emit(format!(
        "Sandbox destroyed. Duration: {:.1} s.",
        result.duration_ms as f64 / 1000.0
    ));
    result
}

fn spawn_reader<R: Read + Send + 'static>(
    stream: R,
    label: &'static str,
    output: Arc<Mutex<Vec<String>>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.lines().take(2000).map_while(Result::ok) {
            let line: String = line.chars().take(500).collect();
            let mut o = output.lock().unwrap();
            if o.len() < 800 {
                o.push(format!("[{label}] {line}"));
            }
        }
    })
}

fn random_id() -> String {
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}
