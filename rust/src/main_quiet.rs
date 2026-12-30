//! The same program without a console window, for Task Scheduler.
#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    std::process::exit(appglue::cli::main(true));
}
