//! The SSPI calls of the Windows Kerberos package: credential, context, signatures.
//!
//! The only module of this crate with `unsafe` code (owner's exception for this module, as for
//! `private-file::win`). Each call gets pointers to buffers this module owns and that live past
//! the call; every handle SSPI returns is released exactly once (`Drop`); a buffer SSPI
//! allocates is copied and freed at once; no pointer SSPI returns is kept.
//!
//! Sources (Microsoft Learn): "AcquireCredentialsHandle (Kerberos)", "InitializeSecurityContext
//! (Kerberos)", "SSPI/Kerberos Interoperability with GSSAPI"; the structures and constants as
//! Microsoft's `windows-sys` bindings give them (`SEC_WINNT_AUTH_IDENTITY_W`, `SecBuffer`,
//! `SecBufferDesc`, `SEC_CHANNEL_BINDINGS`, `SecPkgContext_Sizes`).

#![allow(unsafe_code)]

use std::sync::Arc;

use windows_sys::Win32::Foundation::{FILETIME, SEC_E_OK, SEC_I_CONTINUE_NEEDED};
use windows_sys::Win32::Security::Authentication::Identity::{
    AcquireCredentialsHandleW, DeleteSecurityContext, FreeContextBuffer, FreeCredentialsHandle,
    InitializeSecurityContextW, MakeSignature, QueryContextAttributesW, SecBuffer, SecBufferDesc,
    SecPkgContext_Sizes, VerifySignature, ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_INTEGRITY,
    ISC_RET_INTEGRITY, SECBUFFER_CHANNEL_BINDINGS, SECBUFFER_DATA, SECBUFFER_TOKEN,
    SECBUFFER_VERSION, SECPKG_ATTR_SIZES, SECPKG_CRED_OUTBOUND, SECURITY_NATIVE_DREP,
    SEC_CHANNEL_BINDINGS,
};
use windows_sys::Win32::Security::Credentials::SecHandle;
use windows_sys::Win32::Storage::FileSystem::FileTimeToLocalFileTime;
use windows_sys::Win32::System::Rpc::{SEC_WINNT_AUTH_IDENTITY_UNICODE, SEC_WINNT_AUTH_IDENTITY_W};
use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use zeroize::Zeroizing;

/// UTF-16 with a closing NUL, as the wide SSPI functions take names.
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn len32(n: usize) -> Result<u32, String> {
    u32::try_from(n).map_err(|_| "buffer too large".to_string())
}

/// An SSPI status as text (never with a token or key in it).
fn status(code: i32) -> String {
    format!("SSPI status 0x{:08x}", code as u32)
}

/// A credential handle of the Kerberos package, for outbound contexts.
pub(crate) struct Credential(SecHandle);

// The handle is an opaque value SSPI hands out for this process; it may be used from any
// thread (the provider moves with the registrar).
// SAFETY: SecHandle holds two integers that SSPI treats as an opaque reference; no thread-local
// state is tied to it.
unsafe impl Send for Credential {}
// SAFETY: as for `Send`; this module only passes the handle by reference to SSPI calls, which
// do not change it.
unsafe impl Sync for Credential {}

impl Credential {
    /// The signed-in user's credential (`None`), or the one of `principal` and `password`.
    pub(crate) fn acquire(identity: Option<(&str, &str)>) -> Result<Self, String> {
        let package = wide("Kerberos");
        // UTF-16 copies without a closing NUL (the lengths count characters without it); the
        // password copy is wiped when dropped.
        let (mut user, mut password): (Vec<u16>, Zeroizing<Vec<u16>>) = match identity {
            Some((principal, secret)) => (
                principal.encode_utf16().collect(),
                Zeroizing::new(secret.encode_utf16().collect()),
            ),
            None => (Vec::new(), Zeroizing::new(Vec::new())),
        };
        let (user_len, password_len) = (len32(user.len())?, len32(password.len())?);
        let auth = identity.is_some().then(|| SEC_WINNT_AUTH_IDENTITY_W {
            User: user.as_mut_ptr(),
            UserLength: user_len,
            Domain: std::ptr::null_mut(),
            DomainLength: 0,
            Password: password.as_mut_ptr(),
            PasswordLength: password_len,
            Flags: SEC_WINNT_AUTH_IDENTITY_UNICODE,
        });
        let auth_ptr = auth
            .as_ref()
            .map_or(std::ptr::null(), |a| std::ptr::from_ref(a).cast());
        let mut handle = SecHandle {
            dwLower: 0,
            dwUpper: 0,
        };
        let mut expiry = 0i64;
        // SAFETY: `package` is NUL-terminated UTF-16; `auth_ptr` is null or points to `auth`,
        // whose `User` and `Password` point into `user` and `password` with the lengths given;
        // all of them live until after the call; `handle` and `expiry` are valid for writes.
        let code = unsafe {
            AcquireCredentialsHandleW(
                std::ptr::null(),
                package.as_ptr(),
                SECPKG_CRED_OUTBOUND,
                std::ptr::null(),
                auth_ptr,
                None,
                std::ptr::null(),
                &mut handle,
                &mut expiry,
            )
        };
        if code != SEC_E_OK {
            return Err(format!(
                "Kerberos refused the credentials ({})",
                status(code)
            ));
        }
        Ok(Credential(handle))
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful AcquireCredentialsHandleW and is released
        // only here, once.
        unsafe {
            FreeCredentialsHandle(&self.0);
        }
    }
}

/// An established security context and the size of its signatures.
pub(crate) struct Context {
    handle: SecHandle,
    max_signature: usize,
    /// When the context expires, as InitializeSecurityContextW reports it (100 ns since 1601).
    expiry: i64,
    /// Kept alive as long as the context (a context refers to its credential).
    _cred: Arc<Credential>,
}

// SAFETY: as for `Credential`: an opaque reference SSPI hands out, used through `&mut self`
// only, so never from two threads at once.
unsafe impl Send for Context {}

/// The bytes of a `SEC_CHANNEL_BINDINGS` with only the application data (address types
/// unused), followed by that data: the layout the structure's offsets describe.
fn channel_bindings(application_data: &[u8]) -> Result<Vec<u8>, String> {
    let header = std::mem::size_of::<SEC_CHANNEL_BINDINGS>();
    let fields = [
        0,
        0,
        0,
        0,
        0,
        0,
        len32(application_data.len())?,
        len32(header)?,
    ];
    let mut out: Vec<u8> = fields.iter().flat_map(|f: &u32| f.to_ne_bytes()).collect();
    if out.len() != header {
        return Err("unexpected channel bindings layout".into());
    }
    out.extend_from_slice(application_data);
    Ok(out)
}

/// The two buffers of a signature call: the signed data, then the signature token. They
/// point into `data` and `token`, which the caller keeps alive past the call.
fn data_and_token(data: &mut [u8], token: &mut [u8]) -> Result<[SecBuffer; 2], String> {
    Ok([
        SecBuffer {
            cbBuffer: len32(data.len())?,
            BufferType: SECBUFFER_DATA,
            pvBuffer: data.as_mut_ptr().cast(),
        },
        SecBuffer {
            cbBuffer: len32(token.len())?,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: token.as_mut_ptr().cast(),
        },
    ])
}

/// The descriptor of `buffers`, pointing to them.
fn describe(buffers: &mut [SecBuffer; 2]) -> SecBufferDesc {
    SecBufferDesc {
        ulVersion: SECBUFFER_VERSION,
        cBuffers: 2,
        pBuffers: buffers.as_mut_ptr(),
    }
}

impl Context {
    /// A context for the service principal `spn` and its first token; with `integrity` the
    /// context must offer signatures. More than one token is not part of the sign-in (§4.2).
    pub(crate) fn initialize(
        cred: Arc<Credential>,
        spn: &str,
        integrity: bool,
        channel_binding: Option<&[u8]>,
    ) -> Result<(Context, Vec<u8>), String> {
        let target = wide(spn);
        let mut bindings = channel_binding.map(channel_bindings).transpose()?;
        let mut bindings_buffer = match &mut bindings {
            Some(b) => Some(SecBuffer {
                cbBuffer: len32(b.len())?,
                BufferType: SECBUFFER_CHANNEL_BINDINGS,
                pvBuffer: b.as_mut_ptr().cast(),
            }),
            None => None,
        };
        let input = bindings_buffer.as_mut().map(|b| SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: b,
        });
        let input_ptr = input.as_ref().map_or(std::ptr::null(), std::ptr::from_ref);
        let mut output_buffer = SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: std::ptr::null_mut(),
        };
        let mut output = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut output_buffer,
        };
        let flags = ISC_REQ_ALLOCATE_MEMORY | if integrity { ISC_REQ_INTEGRITY } else { 0 };
        let mut handle = SecHandle {
            dwLower: 0,
            dwUpper: 0,
        };
        let mut attributes = 0u32;
        let mut expiry = 0i64;
        // SAFETY: the credential handle is valid while `cred` lives; `target` is NUL-terminated
        // UTF-16; `input_ptr` is null or points to `input`, whose one buffer, `bindings_buffer`,
        // points into `bindings` with its length; `output` points to `output_buffer`, which SSPI fills with
        // a buffer it allocates (ISC_REQ_ALLOCATE_MEMORY); all of them live until after the
        // call; `handle`, `attributes` and `expiry` are valid for writes.
        let code = unsafe {
            InitializeSecurityContextW(
                &cred.0,
                std::ptr::null(),
                target.as_ptr(),
                flags,
                0,
                SECURITY_NATIVE_DREP,
                input_ptr,
                0,
                &mut handle,
                &mut output,
                &mut attributes,
                &mut expiry,
            )
        };
        // The token SSPI allocated: copied, then freed, whatever the status.
        let mut token = Vec::new();
        if !output_buffer.pvBuffer.is_null() {
            let len = output_buffer.cbBuffer as usize;
            // SAFETY: on return SSPI's buffer holds `cbBuffer` bytes at `pvBuffer`; it is read
            // once here before it is freed below.
            let bytes =
                unsafe { std::slice::from_raw_parts(output_buffer.pvBuffer.cast::<u8>(), len) };
            token.extend_from_slice(bytes);
            // SAFETY: the buffer was allocated by SSPI for this call and is freed once.
            unsafe {
                FreeContextBuffer(output_buffer.pvBuffer);
            }
        }
        if code != SEC_E_OK && code != SEC_I_CONTINUE_NEEDED {
            return Err(status(code));
        }
        // From here the context handle is valid and released by `Drop`.
        let mut ctx = Context {
            handle,
            max_signature: 0,
            expiry,
            _cred: cred,
        };
        if code == SEC_I_CONTINUE_NEEDED {
            return Err("the Kerberos context needs more than one token".into());
        }
        if integrity && attributes & ISC_RET_INTEGRITY == 0 {
            return Err("the Kerberos context offers no integrity".into());
        }
        if token.is_empty() {
            return Err("Kerberos gave no token".into());
        }
        if integrity {
            ctx.max_signature = ctx.sizes()?.cbMaxSignature as usize;
        }
        Ok((ctx, token))
    }

    /// Seconds until the context expires (`None`: no usable time). The page gives the expiry
    /// in local time ("InitializeSecurityContext (Kerberos)", ptsExpiry); it is compared with
    /// the current local and the current UTC time and the shorter remainder is taken, so a
    /// context is never kept past its end, whichever clock the package used.
    pub(crate) fn seconds_left(&self) -> Option<u64> {
        let mut utc = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        // SAFETY: `utc` is a FILETIME valid for writes during the call.
        unsafe { GetSystemTimeAsFileTime(&mut utc) };
        let mut local = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        // SAFETY: both pointers are FILETIMEs of this frame that live past the call.
        let local_ok = unsafe { FileTimeToLocalFileTime(&utc, &mut local) } != 0;
        let ticks = |t: &FILETIME| (i64::from(t.dwHighDateTime) << 32) | i64::from(t.dwLowDateTime);
        let mut now = vec![ticks(&utc)];
        if local_ok {
            now.push(ticks(&local));
        }
        crate::seconds_left(self.expiry, &now)
    }

    fn sizes(&self) -> Result<SecPkgContext_Sizes, String> {
        let mut sizes = SecPkgContext_Sizes {
            cbMaxToken: 0,
            cbMaxSignature: 0,
            cbBlockSize: 0,
            cbSecurityTrailer: 0,
        };
        // SAFETY: the context handle is valid; `sizes` is the structure SECPKG_ATTR_SIZES
        // writes and lives until after the call.
        let code = unsafe {
            QueryContextAttributesW(
                &self.handle,
                SECPKG_ATTR_SIZES,
                std::ptr::from_mut(&mut sizes).cast(),
            )
        };
        if code != SEC_E_OK {
            return Err(status(code));
        }
        Ok(sizes)
    }

    /// The signature of `data` (GSS_GetMIC).
    pub(crate) fn make_signature(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        if self.max_signature == 0 {
            return Err("the context does not sign".into());
        }
        // SSPI takes mutable buffers; `data` is copied so the caller's stays as it is.
        let mut message = data.to_vec();
        let mut signature = vec![0u8; self.max_signature];
        let mut buffers = data_and_token(&mut message, &mut signature)?;
        let desc = describe(&mut buffers);
        // SAFETY: the context handle is valid; `desc` points to `buffers`, whose two buffers
        // point into `message` and `signature` with their lengths (`data_and_token`); all live
        // until after the call. The package keeps its own sequence numbers (sequence number 0).
        let code = unsafe { MakeSignature(&self.handle, 0, &desc, 0) };
        if code != SEC_E_OK {
            return Err(status(code));
        }
        let written = buffers.get(1).map_or(0, |b| b.cbBuffer as usize);
        signature.truncate(written);
        Ok(signature)
    }

    /// Whether `signature` is a valid signature of `data` (GSS_VerifyMIC).
    pub(crate) fn verify_signature(&mut self, data: &[u8], signature: &[u8]) -> bool {
        let mut message = data.to_vec();
        // The token too: SSPI may change it in place while checking.
        let mut token = signature.to_vec();
        let Ok(mut buffers) = data_and_token(&mut message, &mut token) else {
            return false;
        };
        let desc = describe(&mut buffers);
        let mut qop = 0u32;
        // SAFETY: as for MakeSignature; `qop` is valid for writes.
        let code = unsafe { VerifySignature(&self.handle, &desc, 0, &mut qop) };
        code == SEC_E_OK
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: the handle came from InitializeSecurityContextW with SEC_E_OK or
        // SEC_I_CONTINUE_NEEDED (a context exists then) and is released only here, once.
        unsafe {
            DeleteSecurityContext(&self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The channel bindings carry only the application data, right after the structure.
    #[test]
    fn channel_bindings_layout() {
        let b = channel_bindings(b"tls-server-end-point:ab").unwrap();
        let header = std::mem::size_of::<SEC_CHANNEL_BINDINGS>();
        assert_eq!(header, 32);
        assert_eq!(&b[header..], b"tls-server-end-point:ab");
        assert_eq!(&b[24..28], &23u32.to_ne_bytes());
        assert_eq!(&b[28..32], &32u32.to_ne_bytes());
        assert!(b[..24].iter().all(|x| *x == 0));
    }
}
