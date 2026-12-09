// SPDX-License-Identifier: MPL-2.0

//! Windows Authenticode verification (`WinVerifyTrust`) for embedded and
//! catalog-signed files.
//!
//! * Never touches the network: `WTD_CACHE_ONLY_URL_RETRIEVAL` restricts
//!   CRL/OCSP/AIA retrieval to the local cache, so scanning thousands of EXEs
//!   cannot stall on revocation servers. If revocation status is merely
//!   *unknown* offline the check is repeated without revocation; a certificate
//!   that the cache *knows* is revoked is still reported as revoked.
//! * Verification runs on the already opened, reparse-checked file handle,
//!   not on a path that could be swapped in the meantime.
//! * `TrustedOsVendor` requires both a chain that terminates in a Microsoft
//!   product root (`CERT_CHAIN_POLICY_MICROSOFT_ROOT`) **and** an exact
//!   Microsoft OS signer name. Microsoft-rooted signatures issued to third
//!   parties (e.g. WHQL "Hardware Compatibility Publisher" drivers) are only
//!   `TrustedThirdParty` and never get the Stage 1 fast-path whitelist.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Seek, SeekFrom};
use std::marker::PhantomData;
use std::mem::size_of;
use std::ptr;

use s8guard_pal::SignatureTrust;
use s8guard_types::S8Error;
use windows_sys::Win32::Foundation::{
    CERT_E_CHAINING, CERT_E_EXPIRED, CERT_E_REVOCATION_FAILURE, CERT_E_REVOKED,
    CERT_E_UNTRUSTEDROOT, CERT_E_UNTRUSTEDTESTROOT, CRYPT_E_NO_REVOCATION_CHECK,
    CRYPT_E_REVOCATION_OFFLINE, CRYPT_E_SECURITY_SETTINGS, INVALID_HANDLE_VALUE,
    TRUST_E_BAD_DIGEST, TRUST_E_CERT_SIGNATURE, TRUST_E_EXPLICIT_DISTRUST, TRUST_E_NOSIGNATURE,
    TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_SUBJECT_NOT_TRUSTED,
};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{
    CertGetNameStringW, CertVerifyCertificateChainPolicy, CERT_CHAIN_CONTEXT,
    CERT_CHAIN_POLICY_MICROSOFT_ROOT, CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_STATUS,
    CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOKE_NONE, WTD_REVOKE_WHOLECHAIN,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

use crate::win_util::{raw_handle, WidePath};

/// Leaf certificate subjects that Microsoft uses for operating system
/// components. Matched exactly (after a Microsoft-root chain check).
const OS_VENDOR_SIGNERS: &[&str] = &[
    "Microsoft Windows",
    "Microsoft Windows Publisher",
    "Microsoft Corporation",
];

const UNKNOWN_SIGNER: &str = "<unknown signer>";

/// Largest catalog member hash we accept (SHA-512 would be 64 bytes).
const MAX_CATALOG_HASH_LEN: u32 = 64;

/// Intermediate result of one `WinVerifyTrust` pass.
enum Outcome {
    Trusted(SignatureTrust),
    NoSignature,
    RevocationUnknown,
    Invalid(String),
}

/// Heap buffers that the `WINTRUST_DATA` union points into. They are owned by
/// the [`TrustSession`] so they remain valid until `WTD_STATEACTION_CLOSE`.
enum SubjectBuffers {
    File {
        info: Box<WINTRUST_FILE_INFO>,
        _path: WidePath,
    },
    Catalog {
        info: Box<WINTRUST_CATALOG_INFO>,
        _catalog_path: WidePath,
        _member_tag: WidePath,
        _member_path: WidePath,
        _hash: Vec<u8>,
    },
}

impl SubjectBuffers {
    fn file(file: &File, path: &WidePath) -> Self {
        let path = path.clone();
        let info = Box::new(WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: path.as_ptr(),
            hFile: raw_handle(file),
            pgKnownSubject: ptr::null_mut(),
        });
        Self::File { info, _path: path }
    }

    fn catalog(
        file: &File,
        member_path: &WidePath,
        catalog_path: &WidePath,
        member_tag: &WidePath,
        hash: &[u8],
        admin: &CatAdmin,
    ) -> Result<Self, S8Error> {
        let catalog_path = catalog_path.clone();
        let member_tag = member_tag.clone();
        let member_path = member_path.clone();
        let mut hash = hash.to_vec();
        let hash_len = u32::try_from(hash.len())
            .map_err(|_| S8Error::Platform("catalog hash too large".to_string()))?;
        let info = Box::new(WINTRUST_CATALOG_INFO {
            cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
            dwCatalogVersion: 0,
            pcwszCatalogFilePath: catalog_path.as_ptr(),
            pcwszMemberTag: member_tag.as_ptr(),
            pcwszMemberFilePath: member_path.as_ptr(),
            hMemberFile: raw_handle(file),
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: hash_len,
            pcCatalogContext: ptr::null_mut(),
            hCatAdmin: admin.handle,
        });
        Ok(Self::Catalog {
            info,
            _catalog_path: catalog_path,
            _member_tag: member_tag,
            _member_path: member_path,
            _hash: hash,
        })
    }
}

/// RAII owner of a `WinVerifyTrust` provider state. Dropping it always issues
/// `WTD_STATEACTION_CLOSE`, releasing the state on every exit path.
struct TrustSession<'f> {
    data: Box<WINTRUST_DATA>,
    _subject: SubjectBuffers,
    _file: PhantomData<&'f File>,
}

impl<'f> TrustSession<'f> {
    /// Runs `WTD_STATEACTION_VERIFY`; returns the session plus the HRESULT and
    /// the thread's last-error value captured immediately after the call.
    fn verify(
        file: &'f File,
        mut subject: SubjectBuffers,
        revocation_checks: u32,
    ) -> Result<(Self, i32, i32), S8Error> {
        // Subject interface packages may read through the handle's file pointer.
        let mut reader = file;
        reader.seek(SeekFrom::Start(0))?;

        let (union_choice, union) = match &mut subject {
            SubjectBuffers::File { info, .. } => (
                WTD_CHOICE_FILE,
                WINTRUST_DATA_0 {
                    pFile: &mut **info as *mut WINTRUST_FILE_INFO,
                },
            ),
            SubjectBuffers::Catalog { info, .. } => (
                WTD_CHOICE_CATALOG,
                WINTRUST_DATA_0 {
                    pCatalog: &mut **info as *mut WINTRUST_CATALOG_INFO,
                },
            ),
        };

        let mut session = Self {
            data: Box::new(WINTRUST_DATA {
                cbStruct: size_of::<WINTRUST_DATA>() as u32,
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: revocation_checks,
                dwUnionChoice: union_choice,
                Anonymous: union,
                dwStateAction: WTD_STATEACTION_VERIFY,
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4,
                ..Default::default()
            }),
            _subject: subject,
            _file: PhantomData,
        };

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let data_ptr: *mut WINTRUST_DATA = &mut *session.data;
        // SAFETY: `data_ptr` points to a fully initialised, heap-pinned
        // `WINTRUST_DATA` whose union member points to a heap-pinned subject
        // struct; every string, hash buffer and the file handle it references
        // is owned by `session` (or borrowed for `'f`) and therefore outlives
        // both this call and the matching CLOSE call in `Drop`. Moving the
        // owning `Box`/`Vec` values does not move their heap allocations.
        // `INVALID_HANDLE_VALUE` as HWND plus `WTD_UI_NONE` means no UI.
        let status = unsafe { WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, data_ptr.cast()) };
        let last_error = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        Ok((session, status, last_error))
    }
}

impl Drop for TrustSession<'_> {
    fn drop(&mut self) {
        self.data.dwStateAction = WTD_STATEACTION_CLOSE;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let data_ptr: *mut WINTRUST_DATA = &mut *self.data;
        // SAFETY: same `WINTRUST_DATA` (and still-alive referenced buffers) that
        // was passed to the VERIFY call; with `WTD_STATEACTION_CLOSE` the
        // provider only frees `hWVTStateData` (a null state is a no-op).
        unsafe {
            WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, data_ptr.cast());
        }
    }
}

struct SignerDetails {
    subject: String,
    microsoft_root: bool,
}

fn signer_details(session: &TrustSession<'_>) -> Option<SignerDetails> {
    let state = session.data.hWVTStateData;
    if state.is_null() {
        return None;
    }
    // SAFETY: `state` is the provider state produced by a successful VERIFY;
    // it stays valid until `session` is dropped (CLOSE), and `session` is
    // borrowed for this entire function.
    let prov = unsafe { WTHelperProvDataFromStateData(state) };
    if prov.is_null() {
        return None;
    }
    // SAFETY: `prov` is non-null provider data owned by the open state.
    let signer = unsafe { WTHelperGetProvSignerFromChain(prov, 0, 0, 0) };
    if signer.is_null() {
        return None;
    }
    // SAFETY: `signer` is a non-null `CRYPT_PROVIDER_SGNR` owned by the open state.
    let leaf = unsafe { WTHelperGetProvCertFromChain(signer, 0) };
    if leaf.is_null() {
        return None;
    }
    // SAFETY: `leaf` and `signer` are non-null, properly aligned structures
    // owned by the open state; we only copy out pointer-sized `Copy` fields.
    let (cert, chain) = unsafe { ((*leaf).pCert, (*signer).pChainContext) };

    let subject = certificate_display_name(cert)?;
    let microsoft_root = !chain.is_null() && chain_has_microsoft_root(chain);
    Some(SignerDetails {
        subject,
        microsoft_root,
    })
}

fn certificate_display_name(cert: *const CERT_CONTEXT) -> Option<String> {
    if cert.is_null() {
        return None;
    }
    // SAFETY: `cert` is a non-null certificate context owned by the open trust
    // state. Passing a null buffer with length 0 only queries the size.
    let needed = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null(),
            ptr::null_mut(),
            0,
        )
    };
    if needed <= 1 {
        return None;
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `buf` is a writable buffer of exactly `needed` UTF-16 units; the
    // API writes at most that many units including the terminating NUL.
    let written = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null(),
            buf.as_mut_ptr(),
            needed,
        )
    };
    if written <= 1 {
        return None;
    }
    buf.truncate(written as usize - 1);
    Some(String::from_utf16_lossy(&buf))
}

/// `true` if the signer chain terminates in a Microsoft product root
/// (Microsoft Root Certificate Authority 2010 / 2011 and legacy roots).
fn chain_has_microsoft_root(chain: *const CERT_CHAIN_CONTEXT) -> bool {
    [
        0,
        MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG,
    ]
    .into_iter()
    .any(|flags| {
        let para = CERT_CHAIN_POLICY_PARA {
            cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
            dwFlags: flags,
            pvExtraPolicyPara: ptr::null_mut(),
        };
        let mut status = CERT_CHAIN_POLICY_STATUS {
            cbSize: size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
            ..Default::default()
        };
        // SAFETY: `chain` is a non-null chain context owned by the open
        // trust state; `para` and `status` are initialised structs with
        // correct `cbSize` that live across the call.
        let ok = unsafe {
            CertVerifyCertificateChainPolicy(
                CERT_CHAIN_POLICY_MICROSOFT_ROOT,
                chain,
                &para,
                &mut status,
            )
        };
        ok != 0 && status.dwError == 0
    })
}

fn trust_from_session(session: &TrustSession<'_>) -> SignatureTrust {
    match signer_details(session) {
        Some(details)
            if details.microsoft_root && OS_VENDOR_SIGNERS.contains(&details.subject.as_str()) =>
        {
            SignatureTrust::TrustedOsVendor {
                subject: details.subject,
            }
        }
        Some(details) => SignatureTrust::TrustedThirdParty {
            subject: details.subject,
        },
        None => SignatureTrust::TrustedThirdParty {
            subject: UNKNOWN_SIGNER.to_string(),
        },
    }
}

fn describe_hresult(code: i32) -> String {
    let name = match code {
        TRUST_E_NOSIGNATURE => "TRUST_E_NOSIGNATURE",
        TRUST_E_BAD_DIGEST => "TRUST_E_BAD_DIGEST (file content does not match signature)",
        TRUST_E_CERT_SIGNATURE => "TRUST_E_CERT_SIGNATURE (certificate signature invalid)",
        TRUST_E_EXPLICIT_DISTRUST => {
            "TRUST_E_EXPLICIT_DISTRUST (certificate explicitly distrusted)"
        }
        TRUST_E_SUBJECT_NOT_TRUSTED => "TRUST_E_SUBJECT_NOT_TRUSTED",
        CERT_E_REVOKED => "CERT_E_REVOKED (certificate revoked)",
        CERT_E_UNTRUSTEDROOT => "CERT_E_UNTRUSTEDROOT (untrusted root certificate)",
        CERT_E_UNTRUSTEDTESTROOT => "CERT_E_UNTRUSTEDTESTROOT (test root certificate)",
        CERT_E_CHAINING => "CERT_E_CHAINING (certificate chain could not be built)",
        CERT_E_EXPIRED => "CERT_E_EXPIRED (certificate expired without valid timestamp)",
        CRYPT_E_SECURITY_SETTINGS => "CRYPT_E_SECURITY_SETTINGS (blocked by local policy)",
        _ => "WinVerifyTrust failure",
    };
    format!("{name} [0x{:08X}]", code as u32)
}

fn classify(session: &TrustSession<'_>, status: i32, last_error: i32) -> Outcome {
    match status {
        0 => Outcome::Trusted(trust_from_session(session)),
        // WinVerifyTrust reports several conditions as TRUST_E_NOSIGNATURE;
        // only these last-error values mean "there is no signature at all".
        // Anything else is a signature that exists but could not be parsed.
        TRUST_E_NOSIGNATURE => match last_error {
            TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
                Outcome::NoSignature
            }
            other => Outcome::Invalid(format!(
                "malformed signature: {}; detail {}",
                describe_hresult(status),
                describe_hresult(other)
            )),
        },
        TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => Outcome::NoSignature,
        // Expired legacy certificates (without timestamp) or untrusted/incomplete chains
        // are common on older legitimate drivers/tools during full-disk scans. Treat them as
        // `NoSignature` (Unsigned — no trusted shortcut, full scan still applies) rather than
        // `Invalid` (+55 tampered/revoked penalty reserved for BAD_DIGEST / REVOKED / DISTRUST).
        CERT_E_EXPIRED | CERT_E_UNTRUSTEDROOT | CERT_E_UNTRUSTEDTESTROOT | CERT_E_CHAINING => {
            Outcome::NoSignature
        }
        CRYPT_E_REVOCATION_OFFLINE | CRYPT_E_NO_REVOCATION_CHECK | CERT_E_REVOCATION_FAILURE => {
            Outcome::RevocationUnknown
        }
        other => Outcome::Invalid(describe_hresult(other)),
    }
}

/// Runs verification with full-chain revocation from the local cache; if the
/// revocation status is only *unknown* (offline, not cached) it re-runs
/// without revocation so offline machines do not mark every file as invalid.
fn verify_with_revocation_fallback(
    file: &File,
    mut build_subject: impl FnMut() -> Result<SubjectBuffers, S8Error>,
) -> Result<Outcome, S8Error> {
    for revocation in [WTD_REVOKE_WHOLECHAIN, WTD_REVOKE_NONE] {
        let (session, status, last_error) =
            TrustSession::verify(file, build_subject()?, revocation)?;
        match classify(&session, status, last_error) {
            Outcome::RevocationUnknown => continue,
            outcome => return Ok(outcome),
        }
    }
    Ok(Outcome::Invalid(
        "revocation status could not be determined".to_string(),
    ))
}

/// RAII `HCATADMIN`, released with `CryptCATAdminReleaseContext`.
struct CatAdmin {
    handle: isize,
}

impl CatAdmin {
    fn acquire(hash_algorithm: Option<&WidePath>) -> Option<Self> {
        let mut handle: isize = 0;
        let algorithm = hash_algorithm.map_or(ptr::null(), WidePath::as_ptr);
        // SAFETY: `handle` is a valid out-pointer; a null subsystem GUID selects
        // the default system catalog database; `algorithm` is null (SHA-1
        // default) or a NUL-terminated string alive across the call; a null
        // strong-signature policy is permitted.
        let ok = unsafe {
            CryptCATAdminAcquireContext2(&mut handle, ptr::null(), algorithm, ptr::null(), 0)
        };
        (ok != 0 && handle != 0).then_some(Self { handle })
    }

    fn calc_hash(&self, file: &File) -> Option<Vec<u8>> {
        let mut reader = file;
        let raw = raw_handle(file);

        reader.seek(SeekFrom::Start(0)).ok()?;
        let mut len: u32 = 0;
        // SAFETY: size query: null output buffer with `len == 0`; `raw` is a
        // live readable handle borrowed from `file`; `len` is a valid out-pointer.
        unsafe {
            CryptCATAdminCalcHashFromFileHandle2(self.handle, raw, &mut len, ptr::null_mut(), 0);
        }
        if len == 0 || len > MAX_CATALOG_HASH_LEN {
            len = MAX_CATALOG_HASH_LEN;
        }

        let mut hash = vec![0u8; len as usize];
        reader.seek(SeekFrom::Start(0)).ok()?;
        // SAFETY: `hash` is a writable buffer of exactly `len` bytes, `len` is
        // passed in/out so the API never writes past it, and `raw` is live.
        let ok = unsafe {
            CryptCATAdminCalcHashFromFileHandle2(self.handle, raw, &mut len, hash.as_mut_ptr(), 0)
        };
        if ok == 0 || len == 0 || len as usize > hash.len() {
            return None;
        }
        hash.truncate(len as usize);
        Some(hash)
    }

    fn find_catalog(&self, hash: &[u8]) -> Option<CatInfo<'_>> {
        let len = u32::try_from(hash.len()).ok()?;
        // SAFETY: `hash` is readable for `len` bytes; a null previous-context
        // pointer starts a fresh enumeration.
        let info = unsafe {
            CryptCATAdminEnumCatalogFromHash(self.handle, hash.as_ptr(), len, 0, ptr::null_mut())
        };
        (info != 0).then_some(CatInfo {
            admin: self,
            handle: info,
        })
    }
}

impl Drop for CatAdmin {
    fn drop(&mut self) {
        // SAFETY: `self.handle` is a valid catalog admin context acquired in
        // `acquire` and released exactly once here; every `CatInfo` borrowing
        // it has already been dropped (enforced by the borrow checker).
        unsafe {
            CryptCATAdminReleaseContext(self.handle, 0);
        }
    }
}

/// RAII `HCATINFO`, released with `CryptCATAdminReleaseCatalogContext`.
struct CatInfo<'a> {
    admin: &'a CatAdmin,
    handle: isize,
}

impl CatInfo<'_> {
    fn catalog_path(&self) -> Option<WidePath> {
        let mut info = CATALOG_INFO {
            cbStruct: size_of::<CATALOG_INFO>() as u32,
            wszCatalogFile: [0; 260],
        };
        // SAFETY: `self.handle` is a live catalog context and `info` is a
        // writable `CATALOG_INFO` with its `cbStruct` set.
        let ok = unsafe { CryptCATCatalogInfoFromContext(self.handle, &mut info, 0) };
        if ok == 0 {
            return None;
        }
        let end = info
            .wszCatalogFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(info.wszCatalogFile.len());
        let units = info.wszCatalogFile.get(..end)?;
        WidePath::from_units(units.iter().copied()).ok()
    }
}

impl Drop for CatInfo<'_> {
    fn drop(&mut self) {
        // SAFETY: `self.handle` was returned by `CryptCATAdminEnumCatalogFromHash`
        // for `self.admin`, which is still alive (borrowed), and is released once.
        unsafe {
            CryptCATAdminReleaseCatalogContext(self.admin.handle, self.handle, 0);
        }
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

/// Looks the file's hash up in the system catalog database and verifies the
/// matching catalog signature. Returns `Unsigned` when no catalog lists it.
fn verify_catalog(file: &File, path: &WidePath) -> Result<SignatureTrust, S8Error> {
    let sha256 = WidePath::from_os_str(OsStr::new("SHA256"))?;
    for algorithm in [Some(&sha256), None] {
        let Some(admin) = CatAdmin::acquire(algorithm) else {
            continue;
        };
        let Some(hash) = admin.calc_hash(file) else {
            continue;
        };
        let Some(catalog) = admin.find_catalog(&hash) else {
            continue;
        };
        let Some(catalog_path) = catalog.catalog_path() else {
            continue;
        };
        let member_tag = WidePath::from_units(hex_upper(&hash).encode_utf16())?;

        let outcome = verify_with_revocation_fallback(file, || {
            SubjectBuffers::catalog(file, path, &catalog_path, &member_tag, &hash, &admin)
        })?;
        return Ok(match outcome {
            Outcome::Trusted(trust) => trust,
            Outcome::NoSignature => SignatureTrust::Unsigned,
            Outcome::Invalid(reason) => SignatureTrust::InvalidOrRevoked {
                reason: format!("catalog signature: {reason}"),
            },
            Outcome::RevocationUnknown => SignatureTrust::InvalidOrRevoked {
                reason: "catalog signature: revocation status unknown".to_string(),
            },
        });
    }
    Ok(SignatureTrust::Unsigned)
}

/// Verifies the Authenticode signature of an already opened, reparse-checked
/// file: embedded signature first, then system catalogs.
pub(crate) fn verify_file_signature(
    file: &File,
    path: &WidePath,
) -> Result<SignatureTrust, S8Error> {
    let outcome = verify_with_revocation_fallback(file, || Ok(SubjectBuffers::file(file, path)))?;
    match outcome {
        Outcome::Trusted(trust) => Ok(trust),
        Outcome::Invalid(reason) => Ok(SignatureTrust::InvalidOrRevoked { reason }),
        Outcome::NoSignature | Outcome::RevocationUnknown => verify_catalog(file, path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_upper_matches_catalog_member_tag_format() {
        assert_eq!(hex_upper(&[0x00, 0xAB, 0x7F, 0xFF]), "00AB7FFF");
        assert_eq!(hex_upper(&[]), "");
    }

    #[test]
    fn hresult_descriptions_include_code() {
        let text = describe_hresult(TRUST_E_BAD_DIGEST);
        assert!(text.contains("TRUST_E_BAD_DIGEST"));
        assert!(text.contains("0x80096010"));
    }
}
