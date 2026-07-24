use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpListener;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cadenza_chamber::{canonical_bytes, canonical_sha256};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    cell_host::CELL_HOST_CUSTODY_PENDING_CODE, unix_time_ms, validate_local_profile,
    validate_provider_authority, validate_supervisor_config, CellError, CellFailureCode,
    CellHostConfig, CellHostControl, CellHostStatus, CellSupplyObservation,
    CellSupplySigner, CellSupplySupervisorConfig, LocalCellSupplyProfile,
    LocalProfileMember, PostgresCellSupplyProvider, SupplyDirectiveProjection,
    SupplyLifecycleControlAuthority, SupplyProfileAuthority, SupplyProviderAuthority,
    SupplyProviderGenerationObservation, CELL_SUPPLY_OBSERVATION_TTL_MS,
    CELL_SUPPLY_SAFETY_CADENCE_MS, CELL_SUPPLY_VERSION, PROFILE_FILE_NAMES,
};

const MAXIMUM_CONFIG_BYTES: u64 = 1_048_576;
const MAXIMUM_PROFILE_BYTES: u64 = 1_048_576;
const MAXIMUM_CREDENTIAL_BYTES: u64 = 16_384;
const MAXIMUM_CONTROL_FRAME_BYTES: usize = 65_536;
const CELL_HOST_CONTROL_CONTRACT: &str = "cadenza.cell-host-control";
const CELL_HOST_VERSION: &str = "0.1.0";
const PROFILE_MANIFEST_NAME: &str = "profile.json";
const PROVIDER_EXPIRY_GRACE_MS: u64 = 50_000;
const PROVIDER_RENEWAL_CADENCE_MS: u64 = 35_000;
const CHILD_STOP_BOUND_MS: u64 = 30_000;
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellSupplyDescriptors {
    pub config: RawFd,
    pub profile_root: RawFd,
    pub signing_key: RawFd,
    pub database_credential: RawFd,
}

struct VerifiedProfile {
    authority: SupplyProfileAuthority,
    manifest: LocalCellSupplyProfile,
    directory: OwnedFd,
}

struct ManagedCell {
    child: Child,
    control: UnixStream,
    generation_key: String,
    directive_epoch: u64,
    draining: bool,
    reported_running: bool,
    stopped: bool,
}

struct ObservationSequence {
    committed_attempt: u64,
    pending: Option<CellSupplyObservation>,
}

impl Drop for ManagedCell {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn serve_cell_supply(descriptors: CellSupplyDescriptors) -> Result<(), CellError> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(denied("cell supply supervisor must not run as root"));
    }
    install_shutdown_handlers()?;
    let descriptor_values = [
        descriptors.config,
        descriptors.profile_root,
        descriptors.signing_key,
        descriptors.database_credential,
    ];
    if descriptor_values.iter().any(|fd| *fd < 0)
        || descriptor_values
            .iter()
            .enumerate()
            .any(|(index, fd)| descriptor_values[index + 1..].contains(fd))
    {
        return Err(denied(
            "cell supply descriptors must be valid and pairwise distinct",
        ));
    }
    let config: CellSupplySupervisorConfig = parse_canonical(
        &read_owned_fd(descriptors.config, MAXIMUM_CONFIG_BYTES, "supply config")?,
        "supply config",
    )?;
    validate_supervisor_config(&config)?;
    if unsafe { libc::geteuid() } != config.expected_owner_uid {
        return Err(denied("cell supply supervisor OS identity differs"));
    }
    let seed: [u8; 32] =
        read_owned_fd(descriptors.signing_key, 32, "provider signing key")?
            .try_into()
            .map_err(|_| denied("provider signing key must be exactly 32 bytes"))?;
    let signer = CellSupplySigner::from_seed(
        config.public_key_ref.clone(),
        config.public_key_digest.clone(),
        seed,
    )?;
    let database_credential = read_owned_fd(
        descriptors.database_credential,
        MAXIMUM_CREDENTIAL_BYTES,
        "provider database credential",
    )?;
    let database_credential = std::str::from_utf8(&database_credential)
        .map_err(|_| denied("provider database credential is not UTF-8"))?;
    let profile_root = unsafe { OwnedFd::from_raw_fd(descriptors.profile_root) };
    verify_metadata(
        profile_root.as_raw_fd(),
        config.expected_owner_uid,
        0o700,
        MetadataKind::Directory,
    )?;
    lock_profile_root(profile_root.as_raw_fd())?;

    let provider = PostgresCellSupplyProvider::connect(database_credential, &config)?;
    let mut authority = provider.read_authority(&config.provider_key)?;
    validate_provider_authority(&config, &authority)?;
    while let Some(current) = authority.current_generation.as_ref() {
        if current.lifecycle == "stopped" || current.expires_at_unix_ms <= unix_time_ms()?
        {
            break;
        }
        if SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(CELL_SUPPLY_SAFETY_CADENCE_MS));
        authority = provider.read_authority(&config.provider_key)?;
        validate_provider_authority(&config, &authority)?;
    }
    let profiles = verify_profile_catalog(profile_root.as_raw_fd(), &config, &authority)?;

    let epoch = authority.next_generation_epoch;
    let mut provider_observed_at = 0;
    publish_provider_generation(
        &provider,
        &signer,
        &config,
        &authority,
        epoch,
        "starting",
        ProviderGenerationOperation::Acquire,
        &mut provider_observed_at,
    )?;
    publish_provider_generation(
        &provider,
        &signer,
        &config,
        &authority,
        epoch,
        "ready",
        ProviderGenerationOperation::Renew,
        &mut provider_observed_at,
    )?;
    let mut provider_valid_until =
        unix_time_ms()?.saturating_add(PROVIDER_EXPIRY_GRACE_MS);
    let mut next_provider_renewal =
        unix_time_ms()?.saturating_add(PROVIDER_RENEWAL_CADENCE_MS);
    let mut managed = BTreeMap::<String, ManagedCell>::new();
    let mut attempts = BTreeMap::<(String, u64), ObservationSequence>::new();

    while !SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
        let cycle_started = Instant::now();
        let mut cycle = reconcile_supply(
            &provider,
            &signer,
            &config,
            epoch,
            &profiles,
            &mut managed,
            &mut attempts,
        );
        if cycle.is_ok() && unix_time_ms()? >= next_provider_renewal {
            cycle = publish_provider_generation(
                &provider,
                &signer,
                &config,
                &authority,
                epoch,
                "ready",
                ProviderGenerationOperation::Renew,
                &mut provider_observed_at,
            );
            if cycle.is_ok() {
                let renewed_at = unix_time_ms()?;
                provider_valid_until =
                    renewed_at.saturating_add(PROVIDER_EXPIRY_GRACE_MS);
                next_provider_renewal =
                    renewed_at.saturating_add(PROVIDER_RENEWAL_CADENCE_MS);
            }
        }
        match cycle {
            Ok(()) => {}
            Err(error) => {
                if error.code != CellFailureCode::ProviderUnavailable {
                    return Err(error);
                }
                if unix_time_ms()? >= provider_valid_until {
                    return Err(error);
                }
            }
        }
        let elapsed = cycle_started.elapsed();
        let cadence = Duration::from_millis(CELL_SUPPLY_SAFETY_CADENCE_MS);
        if elapsed < cadence {
            thread::sleep(cadence - elapsed);
        }
    }
    publish_provider_generation(
        &provider,
        &signer,
        &config,
        &authority,
        epoch,
        "draining",
        ProviderGenerationOperation::Renew,
        &mut provider_observed_at,
    )?;
    drop(managed);
    publish_provider_generation(
        &provider,
        &signer,
        &config,
        &authority,
        epoch,
        "stopped",
        ProviderGenerationOperation::Stop,
        &mut provider_observed_at,
    )
}

enum ProviderGenerationOperation {
    Acquire,
    Renew,
    Stop,
}

#[allow(clippy::too_many_arguments)]
fn publish_provider_generation(
    provider: &PostgresCellSupplyProvider,
    signer: &CellSupplySigner,
    config: &CellSupplySupervisorConfig,
    authority: &SupplyProviderAuthority,
    generation_epoch: u64,
    lifecycle: &str,
    operation: ProviderGenerationOperation,
    last_observed_at: &mut u64,
) -> Result<(), CellError> {
    let observed_at = unix_time_ms()?.max(last_observed_at.saturating_add(1));
    *last_observed_at = observed_at;
    let observation: SupplyProviderGenerationObservation = signer.seal(json!({
        "contract": "cadenza.cell-supply-provider-generation",
        "version": CELL_SUPPLY_VERSION,
        "environment_key": config.environment_key,
        "provider_key": config.provider_key,
        "provider_registration_revision": authority.registration_revision,
        "provider_generation_key": config.provider_generation_key,
        "generation_epoch": generation_epoch,
        "lifecycle": lifecycle,
        "observed_at_unix_ms": observed_at,
        "expires_at_unix_ms": observed_at.saturating_add(CELL_SUPPLY_OBSERVATION_TTL_MS),
        "profile_catalog_digest": authority.profile_catalog_digest
    }))?;
    match operation {
        ProviderGenerationOperation::Acquire => {
            provider.acquire_generation(&observation, signer.public_key_digest())?;
        }
        ProviderGenerationOperation::Renew => {
            provider.renew_generation(&observation, signer.public_key_digest())?;
        }
        ProviderGenerationOperation::Stop => {
            provider.stop_generation(&observation, signer.public_key_digest())?;
        }
    }
    Ok(())
}

extern "C" fn request_shutdown(_: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::Relaxed);
}

fn install_shutdown_handlers() -> Result<(), CellError> {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = request_shutdown as *const () as usize;
    if unsafe { libc::sigemptyset(&raw mut action.sa_mask) } != 0
        || unsafe {
            libc::sigaction(libc::SIGTERM, &raw const action, std::ptr::null_mut())
        } != 0
        || unsafe {
            libc::sigaction(libc::SIGINT, &raw const action, std::ptr::null_mut())
        } != 0
    {
        return Err(unavailable(
            "cell supply shutdown handlers cannot be installed",
        ));
    }
    Ok(())
}

fn verify_profile_catalog(
    root_fd: RawFd,
    config: &CellSupplySupervisorConfig,
    authority: &SupplyProviderAuthority,
) -> Result<BTreeMap<String, VerifiedProfile>, CellError> {
    let active = authority
        .profiles
        .iter()
        .filter(|profile| profile.status == "active")
        .collect::<Vec<_>>();
    let local_names = directory_entries(root_fd)?;
    let expected_names = active
        .iter()
        .map(|profile| profile.profile_key.clone())
        .collect::<BTreeSet<_>>();
    if local_names != expected_names {
        return Err(denied(
            "local profile catalog differs from active authority",
        ));
    }
    let catalog_value = Value::Array(
        active
            .iter()
            .map(|profile| {
                json!({
                    "profile_key": profile.profile_key,
                    "profile_revision": profile.profile_revision,
                    "cell_key": profile.cell_key,
                    "launch_profile_digest": profile.launch_profile_digest,
                    "release_policy": profile.release_policy
                })
            })
            .collect(),
    );
    if canonical_sha256(&catalog_value)
        .map_err(|_| denied("profile catalog is not canonical"))?
        != authority.profile_catalog_digest
    {
        return Err(denied("profile catalog digest differs from authority"));
    }
    let mut verified = BTreeMap::new();
    for profile_authority in active {
        let directory = open_beneath(root_fd, &profile_authority.profile_key, true)?;
        verify_metadata(
            directory.as_raw_fd(),
            config.expected_owner_uid,
            0o700,
            MetadataKind::Directory,
        )?;
        let manifest_file =
            open_beneath(directory.as_raw_fd(), PROFILE_MANIFEST_NAME, false)?;
        verify_metadata(
            manifest_file.as_raw_fd(),
            config.expected_owner_uid,
            0o400,
            MetadataKind::File,
        )?;
        let manifest: LocalCellSupplyProfile = parse_canonical(
            &read_file(manifest_file, MAXIMUM_PROFILE_BYTES, "local profile")?,
            "local profile",
        )?;
        validate_local_profile(&manifest)?;
        if manifest.environment_key != config.environment_key
            || manifest.provider_key != config.provider_key
            || manifest.profile_key != profile_authority.profile_key
            || manifest.cell_key != profile_authority.cell_key
            || canonical_sha256(
                &serde_json::to_value(&manifest)
                    .map_err(|_| denied("local profile cannot be serialized"))?,
            )
            .map_err(|_| denied("local profile is not canonical"))?
                != profile_authority.launch_profile_digest
        {
            return Err(denied("local profile identity or digest differs"));
        }
        verify_profile_members(
            directory.as_raw_fd(),
            config.expected_owner_uid,
            &manifest,
        )?;
        verified.insert(
            profile_authority.profile_key.clone(),
            VerifiedProfile {
                authority: profile_authority.clone(),
                manifest,
                directory,
            },
        );
    }
    Ok(verified)
}

fn verify_profile_members(
    directory_fd: RawFd,
    owner_uid: u32,
    profile: &LocalCellSupplyProfile,
) -> Result<(), CellError> {
    let expected_names = PROFILE_FILE_NAMES
        .into_iter()
        .map(str::to_owned)
        .chain(std::iter::once(PROFILE_MANIFEST_NAME.to_owned()))
        .collect::<BTreeSet<_>>();
    if directory_entries(directory_fd)? != expected_names {
        return Err(denied("local profile contains an unexpected member"));
    }
    for (name, expected) in &profile.members {
        let directory = matches!(expected, LocalProfileMember::Directory { .. });
        let member = open_beneath(directory_fd, name, directory)?;
        match expected {
            LocalProfileMember::Directory { mode } => verify_metadata(
                member.as_raw_fd(),
                owner_uid,
                *mode,
                MetadataKind::Directory,
            )?,
            LocalProfileMember::File { digest, size, mode } => {
                verify_metadata(
                    member.as_raw_fd(),
                    owner_uid,
                    *mode,
                    MetadataKind::File,
                )?;
                let metadata = File::from(member)
                    .metadata()
                    .map_err(|_| denied("profile member metadata is unavailable"))?;
                if metadata.len() != *size {
                    return Err(denied("profile member size differs"));
                }
                let member = open_beneath(directory_fd, name, false)?;
                let bytes = read_file(member, *size, "profile member")?;
                if format!("sha256:{}", hex::encode(Sha256::digest(bytes))) != *digest {
                    return Err(denied("profile member digest differs"));
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reconcile_supply(
    provider: &PostgresCellSupplyProvider,
    signer: &CellSupplySigner,
    config: &CellSupplySupervisorConfig,
    generation_epoch: u64,
    profiles: &BTreeMap<String, VerifiedProfile>,
    managed: &mut BTreeMap<String, ManagedCell>,
    attempts: &mut BTreeMap<(String, u64), ObservationSequence>,
) -> Result<(), CellError> {
    let projection = provider.read_projection(
        &config.provider_key,
        &config.provider_generation_key,
        generation_epoch,
    )?;
    if projection.environment_key != config.environment_key
        || projection.provider_key != config.provider_key
        || projection.provider_generation_key != config.provider_generation_key
        || projection.generation_epoch != generation_epoch
    {
        return Err(denied("provider projection identity differs"));
    }
    for directive in &projection.directives {
        let Some(directive_key) = directive.directive_key.as_deref() else {
            continue;
        };
        let directive_epoch = directive
            .directive_epoch
            .ok_or_else(|| denied("provider projection directive epoch is absent"))?;
        let target = directive
            .target_disposition
            .as_deref()
            .ok_or_else(|| denied("provider projection disposition is absent"))?;
        let profile = profiles.get(&directive.profile_key).ok_or_else(|| {
            denied("provider projection profile is not locally custodied")
        })?;
        if profile.authority.profile_revision != directive.profile_revision
            || profile.authority.cell_key != directive.cell_key
            || profile.authority.launch_profile_digest != directive.launch_profile_digest
        {
            return Err(denied("provider projection profile authority differs"));
        }
        let sequence = attempts
            .entry((directive.profile_key.clone(), directive_epoch))
            .or_insert_with(|| ObservationSequence {
                committed_attempt: directive
                    .observation
                    .as_ref()
                    .and_then(|value| value.get("attempt_sequence"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                pending: None,
            });
        if let Some(cell) = managed.get_mut(&directive.profile_key) {
            if let Some(status) = cell.child.try_wait().map_err(child_error)? {
                if !cell.stopped {
                    return Err(unavailable(format!(
                        "managed Cell exited without stopped authority: {status}"
                    )));
                }
            }
            if cell.directive_epoch > directive_epoch {
                return Err(denied("managed Cell directive epoch moved backwards"));
            }
            if cell.directive_epoch < directive_epoch {
                cell.directive_epoch = directive_epoch;
                cell.reported_running = false;
            }
            match target {
                "running" => {
                    if !cell.reported_running {
                        publish_supply_state(
                            provider,
                            signer,
                            config,
                            generation_epoch,
                            directive,
                            Some(&cell.generation_key),
                            "running",
                            None,
                            sequence,
                        )?;
                        cell.reported_running = true;
                    }
                }
                "draining" if !cell.draining => {
                    write_control_frame(
                        &mut cell.control,
                        &CellHostControl::Drain {
                            contract: CELL_HOST_CONTROL_CONTRACT.to_owned(),
                            version: CELL_HOST_VERSION.to_owned(),
                            cell_generation_key: cell.generation_key.clone(),
                            directive_key: directive_key.to_owned(),
                            directive_epoch,
                        },
                    )?;
                    match read_control_frame(&mut cell.control)? {
                        CellHostStatus::Draining {
                            cell_generation_key,
                            directive_key: acknowledged_key,
                            directive_epoch: acknowledged_epoch,
                            ..
                        } if cell_generation_key == cell.generation_key
                            && acknowledged_key == directive_key
                            && acknowledged_epoch == directive_epoch => {}
                        CellHostStatus::LifecycleRejected {
                            cell_generation_key,
                            directive_key: acknowledged_key,
                            directive_epoch: acknowledged_epoch,
                            code,
                            ..
                        } if retryable_custody_pending(
                            &cell_generation_key,
                            &acknowledged_key,
                            acknowledged_epoch,
                            &code,
                            &cell.generation_key,
                            directive_key,
                            directive_epoch,
                        ) =>
                        {
                            return Ok(());
                        }
                        CellHostStatus::LifecycleRejected { code, .. } => {
                            return Err(denied(format!(
                                "Cell drain was rejected by lifecycle authority: {code}"
                            )));
                        }
                        _ => return Err(denied("Cell drain acknowledgement differs")),
                    }
                    cell.directive_epoch = directive_epoch;
                    cell.draining = true;
                    publish_supply_state(
                        provider,
                        signer,
                        config,
                        generation_epoch,
                        directive,
                        Some(&cell.generation_key),
                        "draining",
                        None,
                        sequence,
                    )?;
                }
                "draining" => {
                    if sequence.pending.is_some()
                        || directive
                            .observation
                            .as_ref()
                            .and_then(|value| value.get("state"))
                            .and_then(Value::as_str)
                            != Some("draining")
                    {
                        publish_supply_state(
                            provider,
                            signer,
                            config,
                            generation_epoch,
                            directive,
                            Some(&cell.generation_key),
                            "draining",
                            None,
                            sequence,
                        )?;
                    }
                }
                "stopped" if cell.draining => {
                    if !cell.stopped {
                        publish_supply_state(
                            provider,
                            signer,
                            config,
                            generation_epoch,
                            directive,
                            Some(&cell.generation_key),
                            "stopping",
                            None,
                            sequence,
                        )?;
                        write_control_frame(
                            &mut cell.control,
                            &CellHostControl::Stop {
                                contract: CELL_HOST_CONTROL_CONTRACT.to_owned(),
                                version: CELL_HOST_VERSION.to_owned(),
                                cell_generation_key: cell.generation_key.clone(),
                                supply_directive: Some(SupplyLifecycleControlAuthority {
                                    directive_key: directive_key.to_owned(),
                                    directive_epoch,
                                }),
                            },
                        )?;
                        match read_control_frame(&mut cell.control) {
                            Ok(CellHostStatus::Stopped { .. }) => {
                                wait_for_child_exit(&mut cell.child)?;
                            }
                            Ok(_) => {
                                return Err(denied("Cell stop acknowledgement differs"));
                            }
                            Err(error) => {
                                if !wait_for_successful_child_exit(&mut cell.child)? {
                                    return Err(error);
                                }
                            }
                        }
                        cell.stopped = true;
                    }
                    publish_supply_state(
                        provider,
                        signer,
                        config,
                        generation_epoch,
                        directive,
                        None,
                        "dormant",
                        None,
                        sequence,
                    )?;
                    managed.remove(&directive.profile_key);
                    return Ok(());
                }
                "stopped" => {
                    return Err(denied("Cell stop requires acknowledged drain"));
                }
                _ => return Err(denied("provider projection disposition is invalid")),
            }
            continue;
        }
        match target {
            "running" => {
                if directive
                    .cell_generation
                    .as_ref()
                    .is_some_and(|generation| {
                        generation.lifecycle != "stopped"
                            && generation.expires_at_unix_ms > projection.read_at_unix_ms
                    })
                {
                    continue;
                }
                let generation_key = fresh_generation_key(&directive.cell_key)?;
                publish_supply_state(
                    provider,
                    signer,
                    config,
                    generation_epoch,
                    directive,
                    None,
                    "starting",
                    None,
                    sequence,
                )?;
                let mut cell = match launch_cell(profile, &generation_key) {
                    Ok(cell) => cell,
                    Err(error) => {
                        eprintln!("managed Cell launch failed: {error}");
                        publish_supply_state(
                            provider,
                            signer,
                            config,
                            generation_epoch,
                            directive,
                            Some(&generation_key),
                            "failed",
                            Some("cell_start_failed"),
                            sequence,
                        )?;
                        return Ok(());
                    }
                };
                let readiness = match read_control_frame(&mut cell.control) {
                    Ok(CellHostStatus::Ready {
                        cell_generation_key,
                        ..
                    }) if cell_generation_key == generation_key => Ok(()),
                    Ok(_) => Err(denied("Cell readiness acknowledgement differs")),
                    Err(error) => Err(error),
                };
                if let Err(error) = readiness {
                    log_cell_start_failure(&mut cell, &error);
                    publish_supply_state(
                        provider,
                        signer,
                        config,
                        generation_epoch,
                        directive,
                        Some(&generation_key),
                        "failed",
                        Some("cell_start_failed"),
                        sequence,
                    )?;
                    return Ok(());
                }
                cell.directive_epoch = directive_epoch;
                managed.insert(directive.profile_key.clone(), cell);
                let cell = managed
                    .get_mut(&directive.profile_key)
                    .expect("managed Cell was inserted");
                publish_supply_state(
                    provider,
                    signer,
                    config,
                    generation_epoch,
                    directive,
                    Some(&generation_key),
                    "running",
                    None,
                    sequence,
                )?;
                cell.reported_running = true;
                return Ok(());
            }
            "draining" => {
                return Err(denied("drain directive has no locally custodied Cell"));
            }
            "stopped" => {
                if directive
                    .observation
                    .as_ref()
                    .and_then(|value| value.get("state"))
                    .and_then(Value::as_str)
                    != Some("dormant")
                {
                    publish_supply_state(
                        provider,
                        signer,
                        config,
                        generation_epoch,
                        directive,
                        None,
                        "dormant",
                        None,
                        sequence,
                    )?;
                }
            }
            _ => return Err(denied("provider projection disposition is invalid")),
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn publish_supply_state(
    provider: &PostgresCellSupplyProvider,
    signer: &CellSupplySigner,
    config: &CellSupplySupervisorConfig,
    generation_epoch: u64,
    directive: &SupplyDirectiveProjection,
    cell_generation_key: Option<&str>,
    state: &str,
    failure_reason: Option<&str>,
    sequence: &mut ObservationSequence,
) -> Result<(), CellError> {
    if sequence.pending.is_none() {
        let attempt = sequence
            .committed_attempt
            .checked_add(1)
            .ok_or_else(|| denied("supply observation attempt overflow"))?;
        let observed_at = unix_time_ms()?;
        sequence.pending = Some(signer.seal(json!({
            "contract": "cadenza.cell-supply-observation",
            "version": CELL_SUPPLY_VERSION,
            "environment_key": config.environment_key,
            "provider_key": config.provider_key,
            "provider_generation_key": config.provider_generation_key,
            "provider_generation_epoch": generation_epoch,
            "profile_key": directive.profile_key,
            "profile_revision": directive.profile_revision,
            "launch_profile_digest": directive.launch_profile_digest,
            "directive_key": directive.directive_key,
            "directive_epoch": directive.directive_epoch,
            "cell_key": directive.cell_key,
            "cell_generation_key": cell_generation_key,
            "state": state,
            "attempt_sequence": attempt,
            "observed_at_unix_ms": observed_at,
            "expires_at_unix_ms": observed_at.saturating_add(CELL_SUPPLY_OBSERVATION_TTL_MS),
            "failure_reason": failure_reason
        }))?);
    }
    let observation = sequence
        .pending
        .as_ref()
        .expect("pending observation was established")
        .clone();
    match provider.publish_observation(&observation, signer.public_key_digest()) {
        Ok(_) => {
            sequence.committed_attempt = observation.attempt_sequence;
            sequence.pending = None;
            Ok(())
        }
        Err(error) => {
            if error.code != CellFailureCode::ProviderUnavailable {
                sequence.pending = None;
            }
            Err(error)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn retryable_custody_pending(
    response_generation_key: &str,
    response_directive_key: &str,
    response_directive_epoch: u64,
    response_code: &str,
    expected_generation_key: &str,
    expected_directive_key: &str,
    expected_directive_epoch: u64,
) -> bool {
    response_generation_key == expected_generation_key
        && response_directive_key == expected_directive_key
        && response_directive_epoch == expected_directive_epoch
        && response_code == CELL_HOST_CUSTODY_PENDING_CODE
}

fn launch_cell(
    profile: &VerifiedProfile,
    generation_key: &str,
) -> Result<ManagedCell, CellError> {
    verify_profile_members(
        profile.directory.as_raw_fd(),
        unsafe { libc::geteuid() },
        &profile.manifest,
    )?;
    let mut config: CellHostConfig = parse_canonical(
        &read_profile_file(profile, "host-config-template")?,
        "Cell host config template",
    )?;
    if config.generation.environment_key != profile.manifest.environment_key
        || config.generation.cell_key != profile.manifest.cell_key
    {
        return Err(denied("Cell host config template identity differs"));
    }
    config.generation.cell_generation_key = generation_key.to_owned();
    let config_bytes = canonical_bytes(
        &serde_json::to_value(&config)
            .map_err(|_| denied("Cell host config cannot be serialized"))?,
    )
    .map_err(|_| denied("Cell host config is not canonical"))?;
    let config_file = memory_file("cadenza-cell-config", &config_bytes)?;
    let listener_address = read_profile_text(profile, "listener-address")?;
    let listener = TcpListener::bind(&listener_address)
        .map_err(|_| unavailable("pinned Cell listener cannot be bound"))?;
    let launcher =
        connect_unix_seqpacket(&read_profile_text(profile, "launcher-address")?)?;
    let issuer =
        UnixStream::connect(read_profile_text(profile, "activation-issuer-address")?)
            .map_err(|_| unavailable("pinned activation issuer cannot be connected"))?;
    let (control_parent, control_child) = UnixStream::pair()
        .map_err(|_| unavailable("Cell control channel cannot be created"))?;
    let journal = create_journal_directory(profile, generation_key)?;
    let executable = open_profile_member(profile, "cadenza-cell", false)?;
    let files = [
        open_profile_member(profile, "certificate", false)?,
        open_profile_member(profile, "transport-key", false)?,
        open_profile_member(profile, "database-credential", false)?,
        open_profile_member(profile, "convergence-database-credential", false)?,
        open_profile_member(profile, "observation-database-credential", false)?,
        open_profile_member(profile, "evidence-signing-key", false)?,
        open_profile_member(profile, "control-signing-key", false)?,
        open_profile_member(profile, "ledger-database-credential", false)?,
        open_profile_member(profile, "authority-gateway-database-credential", false)?,
        open_profile_member(profile, "reconciliation-database-credential", false)?,
        open_profile_member(profile, "supply-lifecycle-database-credential", false)?,
        open_profile_member(profile, "stem-recovery-database-credential", false)?,
        open_profile_member(profile, "actor-assignment-database-credential", false)?,
        open_profile_member(profile, "actor-hydration-database-credential", false)?,
        open_profile_member(profile, "actor-commit-database-credential", false)?,
        open_profile_member(profile, "actor-outcome-database-credential", false)?,
    ];
    let source_descriptors = [
        config_file.as_raw_fd(),
        files[0].as_raw_fd(),
        files[1].as_raw_fd(),
        files[2].as_raw_fd(),
        files[3].as_raw_fd(),
        files[4].as_raw_fd(),
        listener.as_raw_fd(),
        control_child.as_raw_fd(),
        journal.as_raw_fd(),
        files[5].as_raw_fd(),
        files[6].as_raw_fd(),
        launcher.as_raw_fd(),
        files[7].as_raw_fd(),
        issuer.as_raw_fd(),
        files[8].as_raw_fd(),
        files[9].as_raw_fd(),
        files[10].as_raw_fd(),
        files[11].as_raw_fd(),
        files[12].as_raw_fd(),
        files[13].as_raw_fd(),
        files[14].as_raw_fd(),
        files[15].as_raw_fd(),
    ]
    .into_iter()
    .map(duplicate_high_fd)
    .collect::<Result<Vec<_>, _>>()?;
    let sources = source_descriptors
        .iter()
        .map(AsRawFd::as_raw_fd)
        .collect::<Vec<_>>();
    let executable_descriptor = duplicate_high_fd(executable.as_raw_fd())?;
    let executable_source = executable_descriptor.as_raw_fd();
    let targets = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
    ];
    let working_directory = profile.directory.as_raw_fd();
    let mut command = Command::new("/proc/self/fd/25");
    command
        .args(cell_host_arguments())
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    unsafe {
        command.pre_exec(move || {
            arm_parent_death()?;
            if libc::fchdir(working_directory) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::dup2(executable_source, 25) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            for (source, target) in sources.iter().zip(targets) {
                if libc::dup2(*source, target) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let child = command.spawn().map_err(child_error)?;
    drop(control_child);
    Ok(ManagedCell {
        child,
        control: control_parent,
        generation_key: generation_key.to_owned(),
        directive_epoch: 0,
        draining: false,
        reported_running: false,
        stopped: false,
    })
}

fn log_cell_start_failure(cell: &mut ManagedCell, error: &CellError) {
    let _ = cell.child.kill();
    let status = cell.child.wait().ok();
    eprintln!("managed Cell failed before readiness ({status:?}): {error}");
}

unsafe fn arm_parent_death() -> Result<(), std::io::Error> {
    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if libc::getppid() == 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "supply supervisor parent was already lost",
        ));
    }
    Ok(())
}

fn duplicate_high_fd(fd: RawFd) -> Result<OwnedFd, CellError> {
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 64) };
    if duplicate < 0 {
        return Err(unavailable("profile descriptor cannot be isolated"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

fn cell_host_arguments() -> [&'static str; 45] {
    [
        "serve",
        "--config-fd",
        "3",
        "--certificate-fd",
        "4",
        "--transport-key-fd",
        "5",
        "--database-credential-fd",
        "6",
        "--convergence-database-credential-fd",
        "7",
        "--observation-database-credential-fd",
        "8",
        "--listener-fd",
        "9",
        "--control-fd",
        "10",
        "--journal-directory-fd",
        "11",
        "--evidence-signing-key-fd",
        "12",
        "--control-signing-key-fd",
        "13",
        "--launcher-fd",
        "14",
        "--ledger-database-credential-fd",
        "15",
        "--activation-issuer-fd",
        "16",
        "--authority-gateway-database-credential-fd",
        "17",
        "--reconciliation-database-credential-fd",
        "18",
        "--supply-lifecycle-database-credential-fd",
        "19",
        "--stem-recovery-database-credential-fd",
        "20",
        "--actor-assignment-database-credential-fd",
        "21",
        "--actor-hydration-database-credential-fd",
        "22",
        "--actor-commit-database-credential-fd",
        "23",
        "--actor-outcome-database-credential-fd",
        "24",
    ]
}

fn open_profile_member(
    profile: &VerifiedProfile,
    name: &str,
    directory: bool,
) -> Result<OwnedFd, CellError> {
    let member = profile
        .manifest
        .members
        .get(name)
        .ok_or_else(|| denied("required profile member is absent"))?;
    let fd = open_beneath(profile.directory.as_raw_fd(), name, directory)?;
    let expected_mode = match member {
        LocalProfileMember::File { mode, .. }
        | LocalProfileMember::Directory { mode } => *mode,
    };
    verify_metadata(
        fd.as_raw_fd(),
        unsafe { libc::geteuid() },
        expected_mode,
        if directory {
            MetadataKind::Directory
        } else {
            MetadataKind::File
        },
    )?;
    Ok(fd)
}

fn read_profile_file(
    profile: &VerifiedProfile,
    name: &str,
) -> Result<Vec<u8>, CellError> {
    let expected_size = match profile.manifest.members.get(name) {
        Some(LocalProfileMember::File { size, .. }) => *size,
        _ => return Err(denied("profile file authority is absent")),
    };
    read_file(
        open_profile_member(profile, name, false)?,
        expected_size,
        "profile file",
    )
}

fn read_profile_text(profile: &VerifiedProfile, name: &str) -> Result<String, CellError> {
    let bytes = read_profile_file(profile, name)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| denied("profile text member is not UTF-8"))?;
    if text.is_empty() || text.contains('\0') || text.ends_with(['\n', '\r']) {
        return Err(denied("profile text member framing is invalid"));
    }
    Ok(text.to_owned())
}

fn create_journal_directory(
    profile: &VerifiedProfile,
    generation_key: &str,
) -> Result<OwnedFd, CellError> {
    let root = open_profile_member(profile, "journal-root", true)?;
    let name = CString::new(generation_key)
        .map_err(|_| denied("Cell generation key is not a directory name"))?;
    if unsafe { libc::mkdirat(root.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(unavailable(
            "fresh Cell journal directory cannot be created",
        ));
    }
    open_beneath(root.as_raw_fd(), generation_key, true)
}

fn fresh_generation_key(cell_key: &str) -> Result<String, CellError> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random)
        .map_err(|_| unavailable("Cell generation entropy is unavailable"))?;
    Ok(format!(
        "cell-generation.{cell_key}.{}",
        hex::encode(random)
    ))
}

fn memory_file(name: &str, bytes: &[u8]) -> Result<File, CellError> {
    let name = CString::new(name).map_err(|_| denied("memory file name is invalid"))?;
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(unavailable("Cell config memory file cannot be created"));
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(bytes)
        .and_then(|()| file.seek(SeekFrom::Start(0)).map(|_| ()))
        .map_err(|_| unavailable("Cell config memory file cannot be populated"))?;
    Ok(file)
}

fn connect_unix_seqpacket(path: &str) -> Result<OwnedFd, CellError> {
    let path = CString::new(path).map_err(|_| denied("launcher address is invalid"))?;
    if path.as_bytes().len() >= 108 {
        return Err(denied("launcher address exceeds Unix socket capacity"));
    }
    let fd = unsafe {
        libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0)
    };
    if fd < 0 {
        return Err(unavailable("launcher socket cannot be created"));
    }
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    unsafe {
        std::ptr::copy_nonoverlapping(
            path.as_ptr(),
            address.sun_path.as_mut_ptr(),
            path.as_bytes().len() + 1,
        );
    }
    let length = (std::mem::size_of::<libc::sa_family_t>() + path.as_bytes().len() + 1)
        as libc::socklen_t;
    if unsafe { libc::connect(fd, (&raw const address).cast::<libc::sockaddr>(), length) }
        != 0
    {
        unsafe { libc::close(fd) };
        return Err(unavailable("pinned launcher cannot be connected"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn wait_for_child_exit(child: &mut Child) -> Result<(), CellError> {
    let deadline = Instant::now() + Duration::from_millis(CHILD_STOP_BOUND_MS);
    loop {
        if let Some(status) = child.try_wait().map_err(child_error)? {
            if status.success() {
                return Ok(());
            }
            return Err(unavailable(
                "Cell exited unsuccessfully after stopped authority",
            ));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(unavailable("Cell did not exit within the fixed stop bound"));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_successful_child_exit(child: &mut Child) -> Result<bool, CellError> {
    match wait_for_child_exit(child) {
        Ok(()) => Ok(true),
        Err(error) if error.code == CellFailureCode::ProviderUnavailable => Ok(false),
        Err(error) => Err(error),
    }
}

fn write_control_frame<T: serde::Serialize>(
    stream: &mut UnixStream,
    value: &T,
) -> Result<(), CellError> {
    let payload = canonical_bytes(
        &serde_json::to_value(value)
            .map_err(|_| denied("Cell control frame cannot be serialized"))?,
    )
    .map_err(|_| denied("Cell control frame is not canonical"))?;
    if payload.len() > MAXIMUM_CONTROL_FRAME_BYTES {
        return Err(denied("Cell control frame exceeds its bound"));
    }
    let length = u32::try_from(payload.len())
        .map_err(|_| denied("Cell control frame length is invalid"))?;
    stream
        .write_all(&length.to_be_bytes())
        .and_then(|()| stream.write_all(&payload))
        .map_err(|_| unavailable("Cell control channel write failed"))
}

fn read_control_frame<T: DeserializeOwned>(
    stream: &mut UnixStream,
) -> Result<T, CellError> {
    let mut length = [0_u8; 4];
    stream
        .read_exact(&mut length)
        .map_err(|_| unavailable("Cell control channel closed"))?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAXIMUM_CONTROL_FRAME_BYTES {
        return Err(denied("Cell control frame length is invalid"));
    }
    let mut payload = vec![0_u8; length];
    stream
        .read_exact(&mut payload)
        .map_err(|_| unavailable("Cell control frame is incomplete"))?;
    let value: Value = serde_json::from_slice(&payload)
        .map_err(|_| denied("Cell control frame is invalid JSON"))?;
    if canonical_bytes(&value)
        .map_err(|_| denied("Cell control frame is not canonical"))?
        != payload
    {
        return Err(denied("Cell control frame is not canonical"));
    }
    serde_json::from_value(value)
        .map_err(|_| denied("Cell control frame shape is invalid"))
}

fn lock_profile_root(fd: RawFd) -> Result<(), CellError> {
    if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(denied("cell supply profile root already has an owner"));
    }
    Ok(())
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn open_beneath(
    parent_fd: RawFd,
    name: &str,
    directory: bool,
) -> Result<OwnedFd, CellError> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(denied("profile member name is invalid"));
    }
    let name =
        CString::new(name).map_err(|_| denied("profile member name is invalid"))?;
    let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    if directory {
        flags |= libc::O_DIRECTORY;
    }
    let how = OpenHow {
        flags: flags as u64,
        mode: 0,
        resolve: 0x02 | 0x04 | 0x08,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent_fd,
            name.as_ptr(),
            &raw const how,
            std::mem::size_of::<OpenHow>(),
        ) as RawFd
    };
    if fd < 0 {
        return Err(denied(
            "profile member cannot be opened beneath custody root",
        ));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[derive(Clone, Copy)]
enum MetadataKind {
    File,
    Directory,
}

fn verify_metadata(
    fd: RawFd,
    owner_uid: u32,
    expected_mode: u32,
    kind: MetadataKind,
) -> Result<(), CellError> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &raw mut stat) } != 0
        || stat.st_uid != owner_uid
        || (stat.st_mode & 0o7777) != expected_mode
        || match kind {
            MetadataKind::File => (stat.st_mode & libc::S_IFMT) != libc::S_IFREG,
            MetadataKind::Directory => (stat.st_mode & libc::S_IFMT) != libc::S_IFDIR,
        }
    {
        return Err(denied("profile member owner, mode, or type differs"));
    }
    Ok(())
}

fn directory_entries(fd: RawFd) -> Result<BTreeSet<String>, CellError> {
    let duplicate = unsafe {
        libc::openat(
            fd,
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if duplicate < 0 {
        return Err(unavailable("profile directory cannot be inspected"));
    }
    let directory = unsafe { libc::fdopendir(duplicate) };
    if directory.is_null() {
        unsafe { libc::close(duplicate) };
        return Err(unavailable("profile directory cannot be inspected"));
    }
    let mut entries = BTreeSet::new();
    loop {
        let entry = unsafe { libc::readdir(directory) };
        if entry.is_null() {
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
            .to_str()
            .map_err(|_| denied("profile directory entry is not UTF-8"))?;
        if name != "." && name != ".." {
            entries.insert(name.to_owned());
        }
    }
    unsafe { libc::closedir(directory) };
    Ok(entries)
}

fn read_owned_fd(fd: RawFd, maximum: u64, role: &str) -> Result<Vec<u8>, CellError> {
    read_file(unsafe { OwnedFd::from_raw_fd(fd) }, maximum, role)
}

fn read_file(fd: OwnedFd, maximum: u64, role: &str) -> Result<Vec<u8>, CellError> {
    let mut file = File::from(fd);
    let metadata = file
        .metadata()
        .map_err(|_| denied(format!("{role} metadata is unavailable")))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > maximum {
        return Err(denied(format!("{role} size or type is invalid")));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)
        .map_err(|_| denied(format!("{role} cannot be read")))?;
    Ok(bytes)
}

fn parse_canonical<T: DeserializeOwned>(
    bytes: &[u8],
    role: &str,
) -> Result<T, CellError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| denied(format!("{role} is invalid JSON")))?;
    if canonical_bytes(&value).map_err(|_| denied(format!("{role} is not canonical")))?
        != bytes
    {
        return Err(denied(format!("{role} is not canonical")));
    }
    serde_json::from_value(value).map_err(|_| denied(format!("{role} shape is invalid")))
}

fn child_error(error: std::io::Error) -> CellError {
    unavailable(format!("managed Cell process operation failed: {error}"))
}

fn unavailable(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ProviderUnavailable, message)
}

fn denied(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::HostAuthorityInvalid, message)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn profile_catalog_rejects_member_mode_drift_after_initial_verification() {
        let root = temporary_root();
        let profile_key = "profile.local.supply";
        let profile_path = root.join(profile_key);
        fs::create_dir(&profile_path).unwrap();
        fs::set_permissions(&profile_path, fs::Permissions::from_mode(0o700)).unwrap();
        let mut members = BTreeMap::new();
        for name in PROFILE_FILE_NAMES {
            if name == "journal-root" {
                let path = profile_path.join(name);
                fs::create_dir(&path).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
                members.insert(
                    name.to_owned(),
                    LocalProfileMember::Directory { mode: 0o700 },
                );
                continue;
            }
            let bytes = format!("pinned-{name}").into_bytes();
            let path = profile_path.join(name);
            fs::write(&path, &bytes).unwrap();
            let mode = if name == "cadenza-cell" { 0o500 } else { 0o400 };
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            members.insert(
                name.to_owned(),
                LocalProfileMember::File {
                    digest: format!("sha256:{}", hex::encode(Sha256::digest(&bytes))),
                    size: bytes.len() as u64,
                    mode,
                },
            );
        }
        let manifest = LocalCellSupplyProfile {
            contract: "cadenza.cell-supply-local-profile".to_owned(),
            version: CELL_SUPPLY_VERSION.to_owned(),
            environment_key: "environment.local".to_owned(),
            provider_key: "provider.local".to_owned(),
            profile_key: profile_key.to_owned(),
            cell_key: "cell.local.supply".to_owned(),
            members,
        };
        let manifest_value = serde_json::to_value(&manifest).unwrap();
        let profile_digest = canonical_sha256(&manifest_value).unwrap();
        let manifest_path = profile_path.join(PROFILE_MANIFEST_NAME);
        fs::write(&manifest_path, canonical_bytes(&manifest_value).unwrap()).unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o400)).unwrap();
        let catalog = json!([{
            "profile_key": profile_key,
            "profile_revision": 1,
            "cell_key": "cell.local.supply",
            "launch_profile_digest": profile_digest,
            "release_policy": "demand"
        }]);
        let authority = SupplyProviderAuthority {
            contract: "cadenza.cell-supply-provider-authority".to_owned(),
            version: CELL_SUPPLY_VERSION.to_owned(),
            environment_key: "environment.local".to_owned(),
            provider_key: "provider.local".to_owned(),
            registration_revision: 1,
            public_key_ref: "keyref://provider.local".to_owned(),
            public_key_digest: digest('a'),
            status: "active".to_owned(),
            maximum_profile_count: 1,
            protocol_key: crate::CELL_SUPPLY_PROTOCOL_KEY.to_owned(),
            protocol_version: CELL_SUPPLY_VERSION.to_owned(),
            current_generation: None,
            profile_catalog_digest: canonical_sha256(&catalog).unwrap(),
            next_generation_epoch: 1,
            profiles: vec![SupplyProfileAuthority {
                profile_key: profile_key.to_owned(),
                profile_revision: 1,
                cell_key: "cell.local.supply".to_owned(),
                launch_profile_digest: profile_digest,
                release_policy: "demand".to_owned(),
                status: "active".to_owned(),
            }],
        };
        let config = CellSupplySupervisorConfig {
            contract: "cadenza.cell-supply-supervisor-config".to_owned(),
            version: CELL_SUPPLY_VERSION.to_owned(),
            environment_key: "environment.local".to_owned(),
            provider_key: "provider.local".to_owned(),
            provider_generation_key: "provider-generation.local.1".to_owned(),
            public_key_ref: "keyref://provider.local".to_owned(),
            public_key_digest: digest('a'),
            expected_owner_uid: unsafe { libc::geteuid() },
        };
        let root_file = File::open(&root).unwrap();
        let verified = verify_profile_catalog(root_file.as_raw_fd(), &config, &authority)
            .expect("profile verifies");
        verify_profile_members(
            verified[profile_key].directory.as_raw_fd(),
            unsafe { libc::geteuid() },
            &verified[profile_key].manifest,
        )
        .expect("unchanged profile verifies repeatedly");
        let credential = profile_path.join("database-credential");
        fs::set_permissions(&credential, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(verify_profile_members(
            verified[profile_key].directory.as_raw_fd(),
            unsafe { libc::geteuid() },
            &verified[profile_key].manifest,
        )
        .is_err());
        drop(verified);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn child_command_surface_is_exact_and_contains_no_runtime_value_slot() {
        assert_eq!(cell_host_arguments()[0], "serve");
        assert_eq!(cell_host_arguments().len(), 45);
        assert!(!cell_host_arguments().contains(&"--cell-key"));
        assert!(!cell_host_arguments().contains(&"--executable"));
        assert!(!cell_host_arguments().contains(&"--environment"));
    }

    #[test]
    fn custody_pending_is_retryable_only_for_the_exact_managed_directive() {
        assert!(retryable_custody_pending(
            "cell-generation.local.1",
            "directive.local.1",
            7,
            CELL_HOST_CUSTODY_PENDING_CODE,
            "cell-generation.local.1",
            "directive.local.1",
            7,
        ));
        assert!(!retryable_custody_pending(
            "cell-generation.local.2",
            "directive.local.1",
            7,
            CELL_HOST_CUSTODY_PENDING_CODE,
            "cell-generation.local.1",
            "directive.local.1",
            7,
        ));
        assert!(!retryable_custody_pending(
            "cell-generation.local.1",
            "directive.local.1",
            7,
            "LifecycleInvalid",
            "cell-generation.local.1",
            "directive.local.1",
            7,
        ));
    }

    #[test]
    fn pinned_child_launch_has_bounded_custody_and_drop_cleanup() {
        let root = temporary_root();
        let profile_path = root.join("profile.local.launch");
        fs::create_dir(&profile_path).unwrap();
        fs::set_permissions(&profile_path, fs::Permissions::from_mode(0o700)).unwrap();
        let generation_key = "cell-generation.local.launch.0001";
        let ready = json!({
            "state": "ready",
            "contract": CELL_HOST_CONTROL_CONTRACT,
            "version": CELL_HOST_VERSION,
            "cell_generation_key": generation_key,
            "listener": "127.0.0.1:1"
        });
        let payload = canonical_bytes(&ready).unwrap();
        let frame = (payload.len() as u32)
            .to_be_bytes()
            .into_iter()
            .chain(payload)
            .map(|byte| byte.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let fixture_source = root.join("fixture.c");
        fs::write(
            &fixture_source,
            format!(
                "#include <unistd.h>\nint main(void) {{ unsigned char frame[] = {{{frame}}}; write(10, frame, sizeof(frame)); sleep(30); return 0; }}\n"
            ),
        )
        .unwrap();
        let fixture_status = Command::new("cc")
            .args(["-O2", "-o"])
            .arg(profile_path.join("cadenza-cell"))
            .arg(&fixture_source)
            .status()
            .unwrap();
        assert!(fixture_status.success());
        let launcher_path = root.join("launcher.sock");
        let issuer_path = root.join("issuer.sock");
        let _launcher = seqpacket_listener(&launcher_path);
        let _issuer = std::os::unix::net::UnixListener::bind(&issuer_path).unwrap();
        let temporary_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let listener_address = temporary_listener.local_addr().unwrap().to_string();
        drop(temporary_listener);
        let config = crate::CellHostConfig {
            contract: "cadenza.cell-host-config".to_owned(),
            version: CELL_HOST_VERSION.to_owned(),
            generation: cadenza_chamber::CellGenerationIdentity {
                environment_key: "environment.local".to_owned(),
                cell_key: "cell.local.launch".to_owned(),
                cell_generation_key: "cell-generation.template".to_owned(),
            },
            transport_public_key_ref: "keyref://transport".to_owned(),
            peers: Vec::new(),
            convergence: crate::CellHostConvergenceConfig {
                root_public_key: cadenza_chamber::BootstrapKeyResolution {
                    public_key_ref: "keyref://root".to_owned(),
                    algorithm: "ed25519".to_owned(),
                    public_key_spki_base64: "AA==".to_owned(),
                },
                runtime_components: cadenza_chamber::RuntimeComponentDigests {
                    chamber_artifact_digest: digest('1'),
                    node_artifact_digest: digest('2'),
                    core_artifact_digest: digest('3'),
                    adapter_artifact_digest: digest('4'),
                    dependency_lock_digest: digest('5'),
                },
                containment: crate::CellHostRuntimeContainment {
                    runsc_digest: digest('6'),
                    runsc_platform: "systrap".to_owned(),
                    rootfs_digest: digest('7'),
                    limits: crate::ContainmentLimits {
                        memory_limit_bytes: 1,
                        cpu_quota_micros: 1,
                        pids_limit: 1,
                        maximum_stderr_bytes: 1,
                        maximum_frame_bytes: 1,
                    },
                    maximum_lifetime_ms: 1,
                },
                capability_mounts: Vec::new(),
            },
        };
        let config_bytes =
            canonical_bytes(&serde_json::to_value(config).unwrap()).unwrap();
        let mut contents = BTreeMap::<&str, Vec<u8>>::new();
        contents.insert("host-config-template", config_bytes);
        contents.insert(
            "launcher-address",
            launcher_path.as_os_str().as_encoded_bytes().to_vec(),
        );
        contents.insert(
            "activation-issuer-address",
            issuer_path.as_os_str().as_encoded_bytes().to_vec(),
        );
        contents.insert("listener-address", listener_address.into_bytes());
        for name in PROFILE_FILE_NAMES {
            if name == "journal-root" {
                fs::create_dir(profile_path.join(name)).unwrap();
                fs::set_permissions(
                    profile_path.join(name),
                    fs::Permissions::from_mode(0o700),
                )
                .unwrap();
            } else {
                if name != "cadenza-cell" {
                    let bytes = contents
                        .remove(name)
                        .unwrap_or_else(|| vec![name.len() as u8]);
                    fs::write(profile_path.join(name), &bytes).unwrap();
                }
                fs::set_permissions(
                    profile_path.join(name),
                    fs::Permissions::from_mode(if name == "cadenza-cell" {
                        0o500
                    } else {
                        0o400
                    }),
                )
                .unwrap();
            }
        }
        let mut members = BTreeMap::new();
        for name in PROFILE_FILE_NAMES {
            if name == "journal-root" {
                members.insert(
                    name.to_owned(),
                    LocalProfileMember::Directory { mode: 0o700 },
                );
            } else {
                let bytes = fs::read(profile_path.join(name)).unwrap();
                members.insert(
                    name.to_owned(),
                    LocalProfileMember::File {
                        digest: format!("sha256:{}", hex::encode(Sha256::digest(&bytes))),
                        size: bytes.len() as u64,
                        mode: if name == "cadenza-cell" { 0o500 } else { 0o400 },
                    },
                );
            }
        }
        let manifest = LocalCellSupplyProfile {
            contract: "cadenza.cell-supply-local-profile".to_owned(),
            version: CELL_SUPPLY_VERSION.to_owned(),
            environment_key: "environment.local".to_owned(),
            provider_key: "provider.local".to_owned(),
            profile_key: "profile.local.launch".to_owned(),
            cell_key: "cell.local.launch".to_owned(),
            members,
        };
        fs::write(
            profile_path.join(PROFILE_MANIFEST_NAME),
            canonical_bytes(&serde_json::to_value(&manifest).unwrap()).unwrap(),
        )
        .unwrap();
        fs::set_permissions(
            profile_path.join(PROFILE_MANIFEST_NAME),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        let directory = open_beneath(
            File::open(&root).unwrap().as_raw_fd(),
            "profile.local.launch",
            true,
        )
        .unwrap();
        let profile = VerifiedProfile {
            authority: SupplyProfileAuthority {
                profile_key: "profile.local.launch".to_owned(),
                profile_revision: 1,
                cell_key: "cell.local.launch".to_owned(),
                launch_profile_digest: digest('a'),
                release_policy: "demand".to_owned(),
                status: "active".to_owned(),
            },
            manifest,
            directory,
        };
        let mut child = launch_cell(&profile, generation_key).unwrap();
        assert!(matches!(
            read_control_frame::<CellHostStatus>(&mut child.control).unwrap(),
            CellHostStatus::Ready { .. }
        ));
        let pid = child.child.id() as libc::pid_t;
        drop(child);
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn parent_death_protection_terminates_unowned_child() {
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) }, 0);
        let mut pipe = [0; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let supervisor = unsafe { libc::fork() };
        assert!(supervisor >= 0);
        if supervisor == 0 {
            unsafe { libc::close(pipe[0]) };
            let child = unsafe { libc::fork() };
            if child == 0 {
                if unsafe { arm_parent_death() }.is_err() {
                    unsafe { libc::_exit(2) };
                }
                let pid = unsafe { libc::getpid() };
                let bytes = pid.to_ne_bytes();
                unsafe {
                    libc::write(pipe[1], bytes.as_ptr().cast(), bytes.len());
                    loop {
                        libc::pause();
                    }
                }
            }
            unsafe {
                libc::close(pipe[1]);
                loop {
                    libc::pause();
                }
            }
        }
        unsafe { libc::close(pipe[1]) };
        let mut child_pid_bytes = [0_u8; std::mem::size_of::<libc::pid_t>()];
        assert_eq!(
            unsafe {
                libc::read(
                    pipe[0],
                    child_pid_bytes.as_mut_ptr().cast(),
                    child_pid_bytes.len(),
                )
            },
            child_pid_bytes.len() as isize
        );
        unsafe { libc::close(pipe[0]) };
        let child_pid = libc::pid_t::from_ne_bytes(child_pid_bytes);
        assert_eq!(unsafe { libc::kill(supervisor, libc::SIGKILL) }, 0);
        assert_eq!(
            unsafe { libc::waitpid(supervisor, std::ptr::null_mut(), 0) },
            supervisor
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut status = 0;
        while Instant::now() < deadline
            && unsafe { libc::waitpid(child_pid, &raw mut status, libc::WNOHANG) } == 0
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            unsafe { libc::waitpid(child_pid, &raw mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(unsafe { libc::kill(child_pid, 0) }, -1);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 0) }, 0);
    }

    fn temporary_root() -> std::path::PathBuf {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir()
            .join(format!("cadenza-cell-supply-test-{}", hex::encode(random)));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn digest(value: char) -> String {
        format!("sha256:{}", value.to_string().repeat(64))
    }

    fn seqpacket_listener(path: &std::path::Path) -> OwnedFd {
        let fd = unsafe {
            libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0)
        };
        assert!(fd >= 0);
        let bytes = path.as_os_str().as_encoded_bytes();
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr().cast(),
                address.sun_path.as_mut_ptr(),
                bytes.len(),
            );
        }
        assert_eq!(
            unsafe {
                libc::bind(
                    fd,
                    (&raw const address).cast(),
                    (std::mem::size_of::<libc::sa_family_t>() + bytes.len() + 1) as _,
                )
            },
            0
        );
        assert_eq!(unsafe { libc::listen(fd, 1) }, 0);
        unsafe { OwnedFd::from_raw_fd(fd) }
    }
}
