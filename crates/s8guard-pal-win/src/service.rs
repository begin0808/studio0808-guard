// SPDX-License-Identifier: MPL-2.0

//! Safe Windows Service Control Manager (SCM) dispatcher bridge wrapping
//! `windows-service` inside `s8guard-pal-win`, so `s8guard-daemon` stays 100%
//! `#![forbid(unsafe_code)]` (Red Line 1).

use std::ffi::OsString;
use std::sync::{mpsc, Mutex};
use std::time::Duration;

use s8guard_types::S8Error;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle as RawStatusHandle,
};
use windows_service::service_dispatcher;

/// Default Windows Service name registered with the Service Control Manager.
pub const DEFAULT_WINDOWS_SERVICE_NAME: &str = "S8GuardDaemon";

/// Stop/Shutdown signal delivered by the Windows Service Control Manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceLifecycleEvent {
    /// SCM requested a graceful service stop (`SERVICE_CONTROL_STOP`).
    Stop,
    /// Host OS is shutting down (`SERVICE_CONTROL_SHUTDOWN`).
    Shutdown,
}

/// Safe wrapper over the SCM status handle for reporting service lifecycle transitions.
#[derive(Clone)]
pub struct ServiceStatusReporter {
    inner: RawStatusHandle,
}

impl ServiceStatusReporter {
    /// Reports `SERVICE_START_PENDING` while the daemon initializes.
    pub fn set_start_pending(&self, wait_hint: Duration) -> Result<(), S8Error> {
        self.set_status(
            ServiceState::StartPending,
            ServiceControlAccept::empty(),
            0,
            wait_hint,
        )
    }

    /// Reports `SERVICE_RUNNING` accepting `STOP` and `SHUTDOWN` controls.
    pub fn set_running(&self) -> Result<(), S8Error> {
        self.set_status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            0,
            Duration::ZERO,
        )
    }

    /// Reports `SERVICE_STOP_PENDING` while active scans drain and shut down.
    pub fn set_stop_pending(&self, wait_hint: Duration) -> Result<(), S8Error> {
        self.set_status(
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            0,
            wait_hint,
        )
    }

    /// Reports final `SERVICE_STOPPED` state with an optional Win32 exit code.
    pub fn set_stopped(&self, exit_code: u32) -> Result<(), S8Error> {
        self.set_status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            exit_code,
            Duration::ZERO,
        )
    }

    fn set_status(
        &self,
        current_state: ServiceState,
        controls_accepted: ServiceControlAccept,
        exit_code: u32,
        wait_hint: Duration,
    ) -> Result<(), S8Error> {
        let status = ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state,
            controls_accepted,
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint,
            process_id: None,
        };
        self.inner
            .set_service_status(status)
            .map_err(|err| S8Error::Platform(format!("failed to update SCM status: {err}")))
    }
}

type ServiceMainCallback = Box<
    dyn FnOnce(Vec<OsString>, ServiceStatusReporter, mpsc::Receiver<ServiceLifecycleEvent>) -> u32
        + Send
        + 'static,
>;

struct PendingService {
    service_name: String,
    callback: ServiceMainCallback,
}

static PENDING_SERVICE: Mutex<Option<PendingService>> = Mutex::new(None);

/// Connects the current process to the Windows Service Control Manager (`SCM`),
/// dispatches `service_main` on the SCM worker thread, registers `STOP` /
/// `SHUTDOWN` / `INTERROGATE` handlers, and blocks until the service stops.
///
/// The `service_main` callback returns a Win32 exit code (`0` for clean exit).
pub fn run_windows_service<F>(service_name: &str, service_main: F) -> Result<(), S8Error>
where
    F: FnOnce(Vec<OsString>, ServiceStatusReporter, mpsc::Receiver<ServiceLifecycleEvent>) -> u32
        + Send
        + 'static,
{
    if service_name.trim().is_empty() || service_name.contains('\0') {
        return Err(S8Error::InvalidConfig(format!(
            "invalid Windows service name: '{service_name}'"
        )));
    }

    {
        let mut slot = PENDING_SERVICE
            .lock()
            .map_err(|_| S8Error::Platform("service dispatcher state lock poisoned".to_string()))?;
        if slot.is_some() {
            return Err(S8Error::Platform(
                "Windows service dispatcher is already active in this process".to_string(),
            ));
        }
        *slot = Some(PendingService {
            service_name: service_name.to_string(),
            callback: Box::new(service_main),
        });
    }

    let dispatch_res = service_dispatcher::start(service_name, ffi_service_main);

    // Clear any unused callback if `StartServiceCtrlDispatcherW` failed before
    // invoking `ffi_service_main` (for instance, when launched outside SCM).
    if let Ok(mut slot) = PENDING_SERVICE.lock() {
        let _ = slot.take();
    }

    dispatch_res.map_err(|err| {
        S8Error::Platform(format!(
            "Windows Service Control Manager dispatch failed for '{service_name}': {err}"
        ))
    })
}

/// FFI entry point registered with `StartServiceCtrlDispatcherW`.
extern "system" fn ffi_service_main(argc: u32, argv: *mut *mut u16) {
    // SAFETY: `ffi_service_main` is invoked exclusively by the Windows Service
    // Control Manager (`StartServiceCtrlDispatcherW`), which guarantees that
    // `argv` points to `argc` valid NUL-terminated UTF-16 service argument
    // strings for the duration of this call (or `argc == 0` / null).
    let args = unsafe { service_dispatcher::parse_service_arguments(argc, argv) };

    let pending = match PENDING_SERVICE.lock() {
        Ok(mut slot) => slot.take(),
        Err(_) => None,
    };
    let Some(pending) = pending else {
        return;
    };

    let (stop_tx, stop_rx) = mpsc::channel::<ServiceLifecycleEvent>();
    let control_handler = move |control_event: ServiceControl| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop => {
                let _ = stop_tx.send(ServiceLifecycleEvent::Stop);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Shutdown => {
                let _ = stop_tx.send(ServiceLifecycleEvent::Shutdown);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let Ok(raw_handle) = service_control_handler::register(&pending.service_name, control_handler)
    else {
        return;
    };
    let reporter = ServiceStatusReporter { inner: raw_handle };

    let _ = reporter.set_start_pending(Duration::from_secs(15));
    let exit_code = (pending.callback)(args, reporter.clone(), stop_rx);
    let _ = reporter.set_stopped(exit_code);
}
