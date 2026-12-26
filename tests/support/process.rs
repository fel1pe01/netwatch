//! A netwatch that runs as a process of its own, and how its system asks it to end.

use std::process::{Child, Command};

/// Starts it so that [`stop`] reaches it, and it alone.
pub fn spawn(command: &mut Command) -> Child {
    #[cfg(windows)]
    {
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
        std::os::windows::process::CommandExt::creation_flags(command, CREATE_NEW_PROCESS_GROUP);
    }
    command.spawn().unwrap()
}

/// SIGTERM, which systemd, launchd and `docker stop` send. On Windows, Ctrl+Break.
pub fn stop(child: &Child) {
    let id = child.id().to_string();
    let mut command;
    if cfg!(windows) {
        let kernel = "[DllImport(\"kernel32.dll\")] public static extern bool \
                      GenerateConsoleCtrlEvent(uint key, uint group);";
        let line = format!(
            "$kernel = Add-Type -PassThru -Namespace Netwatch -Name Kernel \
             -MemberDefinition '{kernel}'; \
             if (-not $kernel::GenerateConsoleCtrlEvent(1, {id})) {{ exit 1 }}"
        );
        command = Command::new("powershell");
        command.args(["-NoProfile", "-NonInteractive", "-Command", &line]);
    } else {
        command = Command::new("kill");
        command.arg(id);
    }
    assert!(command.status().unwrap().success());
}
