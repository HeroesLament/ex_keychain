use rustler::{Atom, Error, NifResult};
use security_framework::passwords::{
    delete_generic_password, get_generic_password, set_generic_password,
};

mod atoms {
    rustler::atoms! {
        ok,
        error,
        nif_not_loaded,
        // Protocols for internet passwords
        https,
        http,
        ftp,
        ftps,
        smb,
        afp,
        ldap,
        ldaps,
    }
}

// ── Helpers ──────────────────────────────────────────────────────────

fn sec_err_to_string(e: security_framework::base::Error) -> String {
    format!("{}", e)
}

// ── Generic Passwords ────────────────────────────────────────────────

#[rustler::nif(schedule = "DirtyIo")]
fn set(service: String, account: String, password: String, _opts: Vec<(Atom, rustler::Term)>) -> NifResult<Atom> {
    // set_generic_password does create-or-update
    set_generic_password(&service, &account, password.as_bytes())
        .map(|_| atoms::ok())
        .map_err(|e| Error::Term(Box::new(sec_err_to_string(e))))
}

#[rustler::nif(schedule = "DirtyIo")]
fn get(service: String, account: String) -> NifResult<(Atom, String)> {
    match get_generic_password(&service, &account) {
        Ok(bytes) => {
            let s = String::from_utf8(bytes)
                .map_err(|e| Error::Term(Box::new(format!("UTF-8 error: {}", e))))?;
            Ok((atoms::ok(), s))
        }
        Err(e) => Err(Error::Term(Box::new(sec_err_to_string(e)))),
    }
}

#[rustler::nif(schedule = "DirtyIo")]
fn delete(service: String, account: String) -> NifResult<Atom> {
    delete_generic_password(&service, &account)
        .map(|_| atoms::ok())
        .map_err(|e| Error::Term(Box::new(sec_err_to_string(e))))
}

#[rustler::nif(name = "exists?", schedule = "DirtyIo")]
fn exists(service: String, account: String) -> bool {
    get_generic_password(&service, &account).is_ok()
}

#[rustler::nif(schedule = "DirtyIo")]
fn update(service: String, account: String, new_password: String) -> NifResult<Atom> {
    // security-framework's set_generic_password is upsert,
    // but we should verify the item exists first for correct semantics.
    // For now, delegate to set which handles both create and update.
    set_generic_password(&service, &account, new_password.as_bytes())
        .map(|_| atoms::ok())
        .map_err(|e| Error::Term(Box::new(sec_err_to_string(e))))
}

#[rustler::nif(schedule = "DirtyIo")]
fn list(service: String) -> NifResult<Vec<String>> {
    use core_foundation::base::TCFType;
    use core_foundation::boolean::CFBoolean;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::string::CFString;
    use security_framework_sys::item::*;
    use security_framework_sys::keychain_item::SecItemCopyMatching;

    unsafe {
        let query = CFDictionary::from_CFType_pairs(&[
            (
                CFString::wrap_under_get_rule(kSecClass),
                CFString::wrap_under_get_rule(kSecClassGenericPassword).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrService),
                CFString::new(&service).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecMatchLimit),
                CFString::wrap_under_get_rule(kSecMatchLimitAll).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecReturnAttributes),
                CFBoolean::true_value().as_CFType(),
            ),
        ]);

        let mut result = std::ptr::null();
        let status = SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result);

        if status != 0 {
            // errSecItemNotFound or other error — return empty list
            return Ok(vec![]);
        }

        if result.is_null() {
            return Ok(vec![]);
        }

        // Result is a CFArray of CFDictionary
        let array = core_foundation::array::CFArray::<core_foundation::dictionary::CFDictionary>::wrap_under_create_rule(
            result as _,
        );

        let mut accounts = Vec::new();
        for i in 0..array.len() {
            if let Some(dict) = array.get(i) {
                let key = CFString::wrap_under_get_rule(kSecAttrAccount);
                if let Some(val) = dict.find(key.as_CFTypeRef()) {
                    let cf_str = CFString::wrap_under_get_rule(*val as _);
                    accounts.push(cf_str.to_string());
                }
            }
        }

        Ok(accounts)
    }
}

// ── Internet Passwords ───────────────────────────────────────────────
// TODO: Implement using SecItemAdd/SecItemCopyMatching with
// kSecClassInternetPassword, kSecAttrServer, kSecAttrProtocol, etc.
// The security-framework crate has helpers for some of these, but
// internet passwords need more manual CFDictionary work.

#[rustler::nif(schedule = "DirtyIo")]
fn set_internet(
    _server: String,
    _protocol: Atom,
    _account: String,
    _password: String,
    _opts: Vec<(Atom, rustler::Term)>,
) -> NifResult<Atom> {
    Err(Error::Term(Box::new(
        "internet passwords not yet implemented".to_string(),
    )))
}

#[rustler::nif(schedule = "DirtyIo")]
fn get_internet(
    _server: String,
    _protocol: Atom,
    _account: String,
) -> NifResult<(Atom, String)> {
    Err(Error::Term(Box::new(
        "internet passwords not yet implemented".to_string(),
    )))
}

#[rustler::nif(schedule = "DirtyIo")]
fn delete_internet(
    _server: String,
    _protocol: Atom,
    _account: String,
) -> NifResult<Atom> {
    Err(Error::Term(Box::new(
        "internet passwords not yet implemented".to_string(),
    )))
}

rustler::init!("Elixir.ExKeychain");
