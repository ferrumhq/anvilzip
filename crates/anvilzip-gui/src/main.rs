#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod clipboard;
mod dialogs;
mod file_ops;
mod folder_size;
mod fonts;
mod fs_model;
mod icons;
mod jobs;
mod launch;
mod mutate;
mod pack;
mod settings;
mod shell_coalesce;
mod system_icons;
mod theme;
mod ui;
mod update;
mod viewer;

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

use egui::ViewportBuilder;
use tracing::warn;

use crate::app::AnvilZipApp;
use crate::launch::StartupMode;

fn export_linux_files(prefix: &std::path::Path) -> ExitCode {
    match anvilzip_sandbox::write_package_files(prefix, "/usr/bin/anvilzip") {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            warn!(error = %err, "failed to write the Linux integration files");
            eprintln!("failed to write the Linux integration files: {err}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let launch_action = match launch::parse_startup_mode(&args) {
        Ok(StartupMode::SandboxWorker) => {
            return match anvilzip_sandbox::run_worker_stdio() {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("anvilzip worker error: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        Ok(StartupMode::ViewerWatch) => {
            return match viewer::run_viewer_watch_stdio() {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("anvilzip viewer watch error: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        Ok(StartupMode::ListUnownedTypes { formats, output }) => {
            return match write_unowned_types(&formats, &output) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    warn!(error = %err, "failed to list default apps");
                    eprintln!("failed to list default apps: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        Ok(StartupMode::ApplyIntegration {
            mut config,
            keep_foreign,
        }) => {
            if keep_foreign {
                config.kept_extensions =
                    anvilzip_sandbox::unowned_extensions(&config.associated_formats)
                        .into_iter()
                        .filter(|found| found.holder.is_some())
                        .map(|found| found.extension)
                        .collect();
            }
            return match std::env::current_exe() {
                Ok(exe) => match anvilzip_sandbox::apply_integration(&exe, &config) {
                    Ok(_report) => ExitCode::SUCCESS,
                    Err(err) => {
                        warn!(error = %err, "failed to apply system integration");
                        eprintln!("failed to apply system integration: {err}");
                        ExitCode::FAILURE
                    }
                },
                Err(err) => {
                    warn!(error = %err, "failed to resolve current executable path");
                    eprintln!("failed to resolve current executable path: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        Ok(StartupMode::RemoveIntegration) => {
            return match std::env::current_exe() {
                Ok(exe) => match anvilzip_sandbox::remove_all_integration(&exe) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(err) => {
                        warn!(error = %err, "failed to remove system integration");
                        eprintln!("failed to remove system integration: {err}");
                        ExitCode::FAILURE
                    }
                },
                Err(err) => {
                    warn!(error = %err, "failed to resolve current executable path");
                    eprintln!("failed to resolve current executable path: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        Ok(StartupMode::ExportLinuxFiles { prefix }) => return export_linux_files(&prefix),
        Ok(StartupMode::Cli) => return anvilzip_cli::run_from_args(args),
        Ok(StartupMode::Gui(action)) => action,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let from_args_file = args.get(1).is_some_and(|arg| arg == "--args-file");
    let launch_action = if from_args_file {
        launch_action
    } else {
        match shell_coalesce::coalesce_launch_action(launch_action) {
            shell_coalesce::CoalesceOutcome::Proceed(action) => action,
            shell_coalesce::CoalesceOutcome::DelegatedToLeader => return ExitCode::SUCCESS,
        }
    };

    run_gui(launch_action)
}

fn run_gui(launch_action: launch::GuiLaunchAction) -> ExitCode {
    #[cfg(windows)]
    let wgpu_options = {
        let mut cfg = eframe::egui_wgpu::WgpuConfiguration::default();
        if let eframe::egui_wgpu::WgpuSetup::CreateNew(create_new) = &mut cfg.wgpu_setup {
            // Pin Windows rendering to native DX12 so wgpu never loads Vulkan/OpenGL ICDs
            // (avoids NVIDIA WGL/DWM stalls on high-refresh displays and halves driver RAM).
            create_new.instance_descriptor.backends = eframe::wgpu::Backends::DX12;
        }
        cfg
    };

    let mut viewport = ViewportBuilder::default()
        .with_title(launch_action.initial_window_title())
        .with_icon(icons::app_window_icon())
        .with_decorations(true)
        .with_inner_size(launch_action.initial_window_size())
        .with_min_inner_size(launch_action.min_window_size());
    if launch_action.is_standalone_shell() {
        // The content alone decides the size of a shell dialog.
        viewport = viewport.with_maximize_button(false).with_resizable(false);
    }

    let options = eframe::NativeOptions {
        viewport,
        #[cfg(windows)]
        wgpu_options,
        ..eframe::NativeOptions::default()
    };

    if let Err(err) = eframe::run_native(
        "AnvilZip",
        options,
        Box::new(move |cc| Ok(Box::new(AnvilZipApp::new(cc, launch_action)))),
    ) {
        warn!(error = %err, "failed to launch AnvilZip GUI");
        eprintln!("failed to launch AnvilZip GUI: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

/// Writes one `extension<TAB>holder` line per type `AnvilZip` does not open, for the installer.
/// The holder is empty when no other app is set up. The byte order mark makes the file UTF-8.
fn write_unowned_types(formats: &BTreeSet<String>, output: &Path) -> std::io::Result<()> {
    let mut report = String::from('\u{feff}');
    for found in anvilzip_sandbox::unowned_extensions(formats) {
        report.push_str(found.extension);
        report.push('\t');
        let holder = found.holder.unwrap_or_default();
        report.extend(holder.chars().filter(|c| !c.is_control()));
        report.push_str("\r\n");
    }
    std::fs::write(output, report)
}
