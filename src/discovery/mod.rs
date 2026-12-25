//! The network of this host as its system knows it. Each system is asked in its own way: Linux
//! through `/sys`, `/proc` and netlink, macOS and Windows through their own commands. Nothing is
//! sent to the network, and an ordinary user can do it.

pub mod interfaces;
pub mod neighbors;
pub mod routing;
pub mod source;
pub mod vlans;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as system;

// What the commands of the others write is read in the tests of every system
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(target_os = "macos")]
use macos as system;

#[cfg(any(windows, test))]
mod windows;
#[cfg(windows)]
use windows as system;
#[cfg(windows)]
pub(crate) use windows::with_interface_number;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
compile_error!("netwatch only knows how to ask Linux, macOS and Windows about their network");
