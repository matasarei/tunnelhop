//! Adding and removing a bundle's servers — SPEC §3.5.
//!
//! A bundle is immutable: its id is the hash of its zip. An edit therefore builds a new zip
//! from the installed manifest and configs plus the change, and the caller imports that zip
//! like any other, so an edited bundle passes every check an imported one does. The rebuild is
//! deterministic: the same edit of the same bundle gives the same bytes, and so the same id.

use std::collections::HashSet;
use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;

use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, DateTime, ZipArchive, ZipWriter};

use crate::bundle::{self, BundleId, ImportError, MANIFEST_FILE, MAX_ZIP_BYTES};
use crate::manifest::{
    MAX_PROFILES, Manifest, Profile, Protocol, Rotation, SCHEMA_VERSION, SignIns,
};
use crate::tunnel_name::is_dos_device_name;

/// The largest config file an edit may add. Real ones are a few kilobytes.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_ID_CHARS: usize = 40;
/// What a bundle made from config files is called when the user gives no name.
pub const DEFAULT_BUNDLE_NAME: &str = "My servers";

/// One config file to add as a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewProfile {
    /// The display name; the file name without its extension when empty.
    pub name: String,
    /// The file's own name, such as `nl-free-12.conf`. Its extension gives the protocol and
    /// the rest gives the profile id; it is never used as a path.
    pub file_name: String,
    pub content: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edit {
    Add(Vec<NewProfile>),
    /// By profile id.
    Remove(Vec<String>),
}

/// The protocol a config file's extension stands for: `.conf` or `.ovpn`, in any case.
pub fn protocol_of(file_name: &str) -> Option<Protocol> {
    let (_, extension) = file_name.rsplit_once('.')?;
    if extension.eq_ignore_ascii_case("conf") {
        Some(Protocol::Wireguard)
    } else if extension.eq_ignore_ascii_case("ovpn") {
        Some(Protocol::Openvpn)
    } else {
        None
    }
}

/// A file name without its last extension.
fn stem(file_name: &str) -> &str {
    file_name
        .rsplit_once('.')
        .map_or(file_name, |(stem, _)| stem)
}

/// A profile id made from a config's file name: lowercase, every run of other characters one
/// `-`, at most 40 characters, and `-2`, `-3`, … appended until `is_free` accepts it.
pub fn profile_id_from(file_name: &str, is_free: impl Fn(&str) -> bool) -> String {
    let mut base = String::new();
    for c in stem(file_name).chars() {
        if c.is_ascii_alphanumeric() {
            base.push(c.to_ascii_lowercase());
        } else if !base.is_empty() && !base.ends_with('-') {
            base.push('-');
        }
    }
    let mut base = base.trim_end_matches('-').to_string();
    // The id becomes a file name: `nul.conf` would be the null device.
    if base.is_empty() || is_dos_device_name(&base) {
        base = format!("server-{base}").trim_end_matches('-').to_string();
    }
    base.truncate(MAX_ID_CHARS);
    let base = base.trim_end_matches('-');
    if is_free(base) {
        return base.to_string();
    }
    (2u32..)
        .map(|n| {
            let suffix = format!("-{n}");
            let kept = &base[..base.len().min(MAX_ID_CHARS - suffix.len())];
            format!("{}{suffix}", kept.trim_end_matches('-'))
        })
        .find(|id| is_free(id))
        .expect("some suffix is always free")
}

/// The zip of the installed bundle `id` with `edit` applied, for the caller to import.
///
/// Refuses what cannot become a bundle at all (an unknown extension, a profile that is not
/// there, removing every server); the import then judges the configs themselves.
pub fn rebuild(root: &Path, id: &BundleId, edit: &Edit) -> Result<Vec<u8>, Vec<ImportError>> {
    let (mut manifest, mut files) = installed(root, id)?;
    match edit {
        Edit::Add(new) => add(&mut manifest, &mut files, new)?,
        Edit::Remove(ids) => remove(&mut manifest, &mut files, ids)?,
    }
    pack(&manifest, files)
}

/// The zip of the installed bundle `id`, in the format an import takes (SPEC §3.1), for the
/// user to keep or move to another PC. `sign_ins` go into the manifest when given; with a
/// `password`, every entry is encrypted with AES-256.
///
/// Without either, a bundle made or edited here comes out as the very bytes it was installed
/// from, so importing it again finds it already there.
pub fn export(
    root: &Path,
    id: &BundleId,
    sign_ins: Option<SignIns>,
    password: Option<&str>,
) -> Result<Vec<u8>, Vec<ImportError>> {
    let (mut manifest, files) = installed(root, id)?;
    manifest.credentials = sign_ins.filter(|s| !s.is_empty());
    pack_with(&manifest, files, password)
}

/// A file name for an exported bundle: its name, with what Windows does not allow in a file
/// name replaced.
pub fn export_file_name(bundle_name: &str) -> String {
    let cleaned: String = bundle_name
        .chars()
        .map(|c| {
            if c.is_control() || r#"<>:"/\|?*"#.contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_end_matches(['.', ' ']);
    let stem = if cleaned.is_empty() || is_dos_device_name(cleaned) {
        "bundle"
    } else {
        cleaned
    };
    format!("{stem}.zip")
}

/// A bundle's files other than its manifest, by their path in the bundle.
type Files = Vec<(String, Vec<u8>)>;

/// The installed manifest and the configs its profiles name, as they are on disk.
fn installed(root: &Path, id: &BundleId) -> Result<(Manifest, Files), Vec<ImportError>> {
    let dir = root.join(id.as_str());
    let manifest = bundle::read_installed_manifest(&dir)?;
    let mut files: Files = Vec::new();
    for profile in &manifest.profiles {
        let content = fs::read(dir.join(&profile.file)).map_err(|e| {
            vec![ImportError::in_file(
                &profile.file,
                format!("installed config is unreadable: {e}"),
            )]
        })?;
        files.push((profile.file.clone(), content));
    }
    Ok((manifest, files))
}

/// The zip of a new bundle called `name` ("My servers" when empty) made of these config
/// files, for the caller to import: how a user whose provider hands out single files, not a
/// bundle, gets one. The same checks, ids and bytes as an added server gets.
pub fn create(name: &str, new: &[NewProfile]) -> Result<Vec<u8>, Vec<ImportError>> {
    let name = match name.trim() {
        "" => DEFAULT_BUNDLE_NAME,
        name => name,
    };
    let mut manifest = Manifest {
        schema_version: SCHEMA_VERSION.to_string(),
        bundle_name: name.to_string(),
        protocols: None,
        rotation: Rotation::default(),
        profiles: Vec::new(),
        credentials: None,
    };
    let mut files = Vec::new();
    add(&mut manifest, &mut files, new)?;
    pack(&manifest, files)
}

/// When `zip_bytes` is a zip of bare config files (no `manifest.json` anywhere, at least one
/// `.conf` or `.ovpn`), the bundle zip [`create`] makes of them; `None` for anything else, which is
/// the import's to judge. The files may sit in folders: only their own names are used.
pub fn from_config_zip(zip_bytes: &[u8]) -> Option<Result<Vec<u8>, Vec<ImportError>>> {
    from_config_zip_with(zip_bytes, None)
}

/// Whether an archive's entry names say "bare config files": no manifest anywhere, and at least
/// one config file. zip 9 reports a name it cannot decode as an error; such an entry is neither
/// a manifest nor a config file, so it is skipped here (`read_entries` then checks every entry
/// strictly).
fn looks_like_config_zip<'a>(
    names: impl Iterator<Item = zip::result::ZipResult<std::borrow::Cow<'a, str>>>,
) -> bool {
    let (mut manifest, mut config) = (false, false);
    for name in names.filter_map(Result::ok) {
        manifest |= base_name(&name).eq_ignore_ascii_case(MANIFEST_FILE);
        config |= protocol_of(base_name(&name)).is_some();
    }
    config && !manifest
}

/// [`from_config_zip`] of an archive whose entries may be encrypted with `password`.
pub fn from_config_zip_with(
    zip_bytes: &[u8],
    password: Option<&str>,
) -> Option<Result<Vec<u8>, Vec<ImportError>>> {
    if zip_bytes.len() > MAX_ZIP_BYTES {
        return None;
    }
    let archive = ZipArchive::new(Cursor::new(zip_bytes)).ok()?;
    // A manifest anywhere means a bundle was meant (zipped one folder too deep, say): the
    // import's own errors describe that better than "only config files" would.
    if !looks_like_config_zip(archive.file_names()) {
        return None;
    }
    Some(
        bundle::read_entries(zip_bytes, check_config_entry, password).and_then(|entries| {
            // In the archive's name order, which a `BTreeMap` already gives.
            let new: Vec<NewProfile> = entries
                .into_iter()
                .map(|(path, content)| NewProfile {
                    name: String::new(),
                    file_name: base_name(&path).to_string(),
                    content,
                })
                .collect();
            create(DEFAULT_BUNDLE_NAME, &new)
        }),
    )
}

/// An entry's own name, whichever separator the tool that made the zip wrote.
fn base_name(entry: &str) -> &str {
    entry.rsplit(['/', '\\']).next().unwrap_or(entry)
}

/// In a zip of bare configs every file is one; folders are only passed through.
fn check_config_entry(name: &str) -> Result<(), &'static str> {
    if name.ends_with(['/', '\\']) || protocol_of(base_name(name)).is_some() {
        Ok(())
    } else {
        Err("a zip without manifest.json may hold only .conf and .ovpn files")
    }
}

fn pack(manifest: &Manifest, files: Vec<(String, Vec<u8>)>) -> Result<Vec<u8>, Vec<ImportError>> {
    pack_with(manifest, files, None)
}

fn pack_with(
    manifest: &Manifest,
    mut files: Vec<(String, Vec<u8>)>,
    password: Option<&str>,
) -> Result<Vec<u8>, Vec<ImportError>> {
    let mut entries = vec![(
        MANIFEST_FILE.to_string(),
        serde_json::to_vec_pretty(manifest).expect("a manifest always serializes"),
    )];
    files.sort();
    entries.extend(files);
    write_zip(&entries, password).map_err(|e| {
        vec![ImportError::archive(format!(
            "could not build the bundle: {e}"
        ))]
    })
}

fn add(
    manifest: &mut Manifest,
    files: &mut Vec<(String, Vec<u8>)>,
    new: &[NewProfile],
) -> Result<(), Vec<ImportError>> {
    let mut errors = Vec::new();
    if new.is_empty() {
        errors.push(ImportError::archive("no config file was given"));
    }
    if manifest.profiles.len() + new.len() > MAX_PROFILES {
        errors.push(ImportError::archive(format!(
            "a bundle holds at most {MAX_PROFILES} servers"
        )));
    }
    for profile in new {
        let Some(protocol) = protocol_of(&profile.file_name) else {
            errors.push(ImportError::in_file(
                &profile.file_name,
                "only .conf (WireGuard) and .ovpn (OpenVPN) files can be added",
            ));
            continue;
        };
        if profile.content.len() > MAX_CONFIG_BYTES {
            errors.push(ImportError::in_file(
                &profile.file_name,
                "config file is larger than 1 MB",
            ));
            continue;
        }
        let extension = match protocol {
            Protocol::Wireguard => "conf",
            Protocol::Openvpn => "ovpn",
        };
        let path_of = |id: &str| format!("{}/{id}.{extension}", protocol.dir());
        // Free as an id, and as a file name whatever the case: Windows would fold them.
        let taken_ids: HashSet<&str> = manifest.profiles.iter().map(|p| p.id.as_str()).collect();
        let taken_files: HashSet<String> = files.iter().map(|(f, _)| f.to_lowercase()).collect();
        let id = profile_id_from(&profile.file_name, |id| {
            !taken_ids.contains(id) && !taken_files.contains(&path_of(id))
        });
        let file = path_of(&id);
        // The given name, else the file's, else (a file called just `.conf`) the id.
        let name = [profile.name.trim(), stem(&profile.file_name).trim(), &id]
            .into_iter()
            .find(|name| !name.is_empty())
            .expect("an id is never empty")
            .to_string();
        if let Some(listed) = &mut manifest.protocols
            && !listed.contains(&protocol)
        {
            listed.push(protocol);
        }
        files.push((file.clone(), profile.content.clone()));
        manifest.profiles.push(Profile {
            id,
            name,
            protocol,
            file,
        });
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn remove(
    manifest: &mut Manifest,
    files: &mut Vec<(String, Vec<u8>)>,
    ids: &[String],
) -> Result<(), Vec<ImportError>> {
    let mut errors = Vec::new();
    if ids.is_empty() {
        errors.push(ImportError::archive("no server was named"));
    }
    for id in ids {
        if !manifest.profiles.iter().any(|p| &p.id == id) {
            errors.push(ImportError::archive(format!(
                "the bundle has no server \"{id}\""
            )));
        }
    }
    let removed: HashSet<&String> = ids.iter().collect();
    if errors.is_empty() && manifest.profiles.iter().all(|p| removed.contains(&p.id)) {
        errors.push(ImportError::archive(
            "a bundle keeps at least one server: delete the bundle instead",
        ));
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    manifest.profiles.retain(|p| !removed.contains(&p.id));
    let kept: HashSet<&str> = manifest.profiles.iter().map(|p| p.file.as_str()).collect();
    files.retain(|(file, _)| kept.contains(file.as_str()));
    Ok(())
}

/// The entries in the order given, with fixed timestamps and compression: nothing in the
/// bytes depends on when or where the zip was written. Except with a `password`: AES draws a
/// random salt for every entry.
fn write_zip(
    entries: &[(String, Vec<u8>)],
    password: Option<&str>,
) -> zip::result::ZipResult<Vec<u8>> {
    let mut options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(DateTime::default())
        .unix_permissions(0o600);
    if let Some(password) = password {
        options = options.with_aes_encryption(AesMode::Aes256, password);
    }
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in entries {
        writer.start_file(name, options)?;
        writer.write_all(content)?;
    }
    Ok(writer.finish()?.into_inner())
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use zip::result::ZipError;

    use super::*;

    fn named(name: &str) -> zip::result::ZipResult<Cow<'_, str>> {
        Ok(Cow::Borrowed(name))
    }

    #[test]
    fn bare_config_names_are_a_config_zip() {
        assert!(looks_like_config_zip(
            [named("a.conf"), named("dir/b.OVPN")].into_iter()
        ));
        assert!(!looks_like_config_zip([named("readme.txt")].into_iter()));
        assert!(!looks_like_config_zip(std::iter::empty()));
    }

    #[test]
    fn a_manifest_anywhere_means_a_bundle_not_config_files() {
        assert!(!looks_like_config_zip(
            [named("a.conf"), named("deeper/Manifest.json")].into_iter()
        ));
    }

    #[test]
    fn an_undecodable_entry_name_is_skipped_not_counted() {
        // On its own it is neither a config file nor a manifest.
        assert!(!looks_like_config_zip(
            [Err(ZipError::FileNotFound)].into_iter()
        ));
        // Beside a config file it changes nothing.
        assert!(looks_like_config_zip(
            [Err(ZipError::FileNotFound), named("a.conf")].into_iter()
        ));
        // It does not hide a manifest that decodes.
        assert!(!looks_like_config_zip(
            [
                Err(ZipError::FileNotFound),
                named("a.conf"),
                named("manifest.json")
            ]
            .into_iter()
        ));
    }

    #[test]
    fn a_non_utf8_name_is_read_as_cp437_and_still_sniffed() {
        // "Cura\x87ao.conf": a legacy zip tool's name, not UTF-8. The name is patched into the
        // local and central headers after writing; the CRC covers the content only.
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.start_file("Curaxao.conf", options).unwrap();
        writer
            .write_all(b"[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\n")
            .unwrap();
        let mut bytes = writer.finish().unwrap().into_inner();
        let needle = b"Curaxao.conf";
        let mut patched = 0;
        for at in 0..bytes.len() - needle.len() {
            if &bytes[at..at + needle.len()] == needle {
                bytes[at + 4] = 0x87;
                patched += 1;
            }
        }
        assert_eq!(patched, 2, "local header and central directory");
        let archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        assert!(std::str::from_utf8(archive.file_names_raw().next().unwrap()).is_err());
        assert!(looks_like_config_zip(archive.file_names()));
    }
}
