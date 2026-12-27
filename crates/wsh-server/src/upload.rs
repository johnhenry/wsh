//! An upload (`Open { kind: File, command: "upload:<path>" }`): it takes the place of the target when it is complete, and not before (#458).
//!
//! The data goes to a temporary file beside the target, which is renamed over it after the last chunk. That is done for a new file, and for a
//! file that a rename keeps as it is: see [`plain`] and [`alike`]. Everything else is written as the data arrives, as it always was. Which of
//! the two it is, is decided before the first byte.
//!
//! The temporary file is never open to more accounts than the target: it is only for this account until it has the owner, group and attributes
//! of the target, and gets the mode last.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tracing::warn;

/// The names of the temporary files begin with this.
const TEMPORARY: &str = ".wsh-upload-";

pub struct Upload {
    file: tokio::fs::File,
    path: PathBuf,
    /// `None`: `file` is the target itself.
    beside: Option<Beside>,
}

/// The temporary file, and what it will replace. Dropping it removes the file.
struct Beside {
    temporary: PathBuf,
    target: PathBuf,
    /// The target was there at the start.
    replaces: bool,
}

impl Beside {
    fn remove(&self) -> io::Result<()> {
        match std::fs::remove_file(&self.temporary) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            removed => removed,
        }
    }
}

impl Drop for Beside {
    fn drop(&mut self) {
        if let Err(e) = self.remove() {
            warn!(path = ?self.temporary, error = %e, "the temporary file of an upload stays");
        }
    }
}

impl Upload {
    /// Fails where opening the target for writing would.
    pub async fn open(path: PathBuf) -> io::Result<Self> {
        blocking(move || {
            let (file, beside) = match start(&path) {
                Some((file, beside)) => (file, Some(beside)),
                None => (File::create(&path)?, None),
            };
            let file = tokio::fs::File::from_std(file);
            Ok(Self { file, path, beside })
        })
        .await
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub async fn write(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(offset)).await?;
        self.file.write_all(data).await
    }

    /// After the last chunk. An error leaves the target as it is, unless it was written directly.
    pub async fn finish(&mut self) -> io::Result<()> {
        self.file.flush().await?;
        let Some(beside) = self.beside.take() else {
            return Ok(());
        };
        let new = self.file.try_clone().await?.into_std().await;
        let (beside, done) = blocking(move || {
            let done = replace(&new, &beside);
            Ok((beside, done))
        })
        .await?;
        self.beside = Some(beside);
        done
    }

    /// After an error: the temporary file, if the system does not let it be removed.
    pub fn left_behind(&self) -> Option<&Path> {
        let beside = self.beside.as_ref()?;
        beside.remove().err().map(|_| beside.temporary.as_path())
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(io::Error::other)?
}

/// Create the temporary file. `None`: this target has to be written directly.
fn start(path: &Path) -> Option<(File, Beside)> {
    let old = plain(path);
    let target = match &old {
        // The file that a symlink names. (`/proc/self/fd/1` can name a file that has no such path.)
        Some((_, old)) => {
            let target = std::fs::canonicalize(path).ok()?;
            let found = std::fs::metadata(&target).ok()?;
            same_file(&found, old).then_some(target)?
        }
        // Not a symlink to nothing, or a path such as `new/`.
        None => {
            let nothing = std::fs::symlink_metadata(path).err()?;
            let new = nothing.kind() == io::ErrorKind::NotFound && ends_with_a_name(path);
            new.then(|| path.to_path_buf())?
        }
    };
    let directory = match target.parent() {
        Some(parent) if parent != Path::new("") => parent,
        _ => Path::new("."),
    };
    let temporary = directory.join(format!("{TEMPORARY}{:016x}", rand::random::<u64>()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(if old.is_some() { 0o600 } else { 0o666 })
        .open(&temporary)
        .ok()?;
    let beside = Beside {
        temporary,
        target,
        replaces: old.is_some(),
    };
    let goes = match &old {
        Some((old_file, old)) => {
            alike(&file, old_file, old).is_ok() && may_go(&beside.temporary, Some(&beside.target))
        }
        None => may_go(&beside.temporary, None),
    };
    if !goes {
        // So that nothing in it forbids to remove it.
        let _ = without_acl(&file);
        return None;
    }
    Some((file, beside))
}

/// The file at `path`, if it is one that a rename can replace: a regular file of this account that can be read and written, without another
/// name, a set-user-ID or set-group-ID (a write takes that away, or not), or a flag.
fn plain(path: &Path) -> Option<(File, Metadata)> {
    // Opening something else, such as a FIFO, could wait.
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let file = OpenOptions::new().read(true).write(true).open(path).ok()?;
    let old = file.metadata().ok()?;
    // SAFETY: it cannot fail.
    let me = unsafe { libc::geteuid() };
    let is_plain = old.is_file() && old.nlink() == 1 && old.uid() == me && old.mode() & 0o6000 == 0;
    #[cfg(target_os = "macos")]
    let is_plain = is_plain && std::os::macos::fs::MetadataExt::st_flags(&old) == 0;
    is_plain.then_some((file, old))
}

/// Not empty, and nothing after the name, such as in `new/` or `new/.`.
fn ends_with_a_name(path: &Path) -> bool {
    let whole = path.as_os_str().as_encoded_bytes();
    path.file_name()
        .is_some_and(|name| whole.ends_with(name.as_encoded_bytes()))
}

fn same_file(a: &Metadata, b: &Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

/// Put the complete upload in place of the target, or change nothing.
fn replace(new: &File, beside: &Beside) -> io::Result<()> {
    match std::fs::symlink_metadata(&beside.target) {
        // It was there, and is gone: the new one stays with what it has.
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        // Another upload, or somebody else, can have changed it since the start.
        found => {
            let changed = || io::Error::other("the target was changed during the upload");
            let (old_file, old) = plain(&beside.target)
                .filter(|(_, old)| found.is_ok_and(|found| same_file(&found, old)))
                .ok_or_else(changed)?;
            if !beside.replaces {
                new.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
            }
            alike(new, &old_file, &old)?;
            new.set_permissions(old.permissions())?;
        }
    }
    std::fs::rename(&beside.temporary, &beside.target)
}

/// Give `new`, which is only for this account, all that `old` has except the mode: the group, and the attributes. An error when that cannot be
/// done, or when one of them has an ACL.
fn alike(new: &File, old_file: &File, old: &Metadata) -> io::Result<()> {
    let mine = new.metadata()?;
    if mine.dev() != old.dev() {
        return Err(unlike());
    }
    if mine.gid() != old.gid() {
        std::os::unix::fs::fchown(new, None, Some(old.gid()))?;
    }
    same_attributes(new, old_file)
}

fn unlike() -> io::Error {
    io::Error::other("a rename would change more than the content")
}

#[cfg(target_os = "macos")]
mod acl {
    use std::ffi::{c_int, c_void};
    pub const EXTENDED: c_int = 0x100;
    extern "C" {
        pub fn acl_init(count: c_int) -> *mut c_void;
        pub fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
        pub fn acl_set_fd_np(fd: c_int, acl: *mut c_void, kind: c_int) -> c_int;
        pub fn acl_free(acl: *mut c_void) -> c_int;
    }
}

/// Take away the ACL that a new file got from its directory.
#[cfg(target_os = "macos")]
fn without_acl(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: the descriptor is open, and the empty list is freed once.
    let done = unsafe {
        let empty = acl::acl_init(0);
        if empty.is_null() {
            return Err(io::Error::last_os_error());
        }
        let done = acl::acl_set_fd_np(file.as_raw_fd(), empty, acl::EXTENDED);
        let error = io::Error::last_os_error();
        acl::acl_free(empty);
        (done, error)
    };
    match done {
        (0, _) => Ok(()),
        (_, error) => Err(error),
    }
}

#[cfg(not(target_os = "macos"))]
fn without_acl(_: &File) -> io::Result<()> {
    Ok(())
}

#[cfg(target_os = "macos")]
fn same_attributes(new: &File, old: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let has_acl = |file: &File| {
        // SAFETY: the descriptor is open; what is found is freed once.
        unsafe {
            let found = acl::acl_get_fd_np(file.as_raw_fd(), acl::EXTENDED);
            !found.is_null() && acl::acl_free(found) == 0
        }
    };
    // Also when the directory gave one to the new file: taking it off is too late for whoever has opened the file by then.
    if has_acl(old) || has_acl(new) {
        return Err(unlike());
    }
    // SAFETY: both descriptors are open; no state is passed.
    let done = unsafe {
        libc::fcopyfile(
            old.as_raw_fd(),
            new.as_raw_fd(),
            std::ptr::null_mut(),
            libc::COPYFILE_XATTR,
        )
    };
    if done < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether the system lets the temporary file be renamed, and `target` be replaced: an ACL can forbid it.
#[cfg(target_os = "macos")]
fn may_go(temporary: &Path, target: Option<&Path>) -> bool {
    use std::os::unix::ffi::OsStrExt;
    /// `_DELETE_OK` in <sys/unistd.h>.
    const DELETE: libc::c_int = 1 << 12;
    std::iter::once(temporary).chain(target).all(|path| {
        std::ffi::CString::new(path.as_os_str().as_bytes())
            // SAFETY: `path` ends with a zero.
            .is_ok_and(|path| unsafe { libc::access(path.as_ptr(), DELETE) } == 0)
    })
}

/// Whether `target` can be replaced: a file that is a mount point cannot, as in a container.
#[cfg(target_os = "linux")]
fn may_go(temporary: &Path, target: Option<&Path>) -> bool {
    use std::os::fd::AsRawFd;
    let mount = |path: &Path| {
        let file = File::open(path).ok()?;
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()));
        let info = info.ok()?;
        let id = info.lines().find_map(|line| line.strip_prefix("mnt_id:"));
        id.map(|id| id.trim().to_owned())
    };
    target.is_none_or(|target| mount(target) == mount(temporary))
}

/// ACLs and security labels are extended attributes here. A file that has others than a new one gets is written directly.
#[cfg(target_os = "linux")]
fn same_attributes(new: &File, old: &File) -> io::Result<()> {
    use std::collections::BTreeMap;
    use std::ffi::{CStr, CString};
    use std::os::fd::AsRawFd;

    /// Call `get` with a buffer that is large enough. No support for attributes is the same as none.
    fn read(get: impl Fn(*mut libc::c_void, usize) -> libc::ssize_t) -> io::Result<Vec<u8>> {
        // The largest list, and the largest value, that Linux has.
        let mut bytes = vec![0u8; 65536];
        let size = get(bytes.as_mut_ptr().cast(), bytes.len());
        match usize::try_from(size) {
            Ok(size) => bytes.truncate(size),
            Err(_) => match io::Error::last_os_error() {
                e if e.raw_os_error() == Some(libc::EOPNOTSUPP) => bytes.clear(),
                e => return Err(e),
            },
        }
        Ok(bytes)
    }
    fn all(file: &File) -> io::Result<BTreeMap<CString, Vec<u8>>> {
        let fd = file.as_raw_fd();
        // SAFETY: `p` is to `size` bytes, and `name` ends with a zero.
        read(|p, size| unsafe { libc::flistxattr(fd, p.cast(), size) })?
            .split_inclusive(|b| *b == 0)
            .filter_map(|name| CStr::from_bytes_with_nul(name).ok())
            .map(|name| {
                let value = read(|p, size| unsafe { libc::fgetxattr(fd, name.as_ptr(), p, size) })?;
                Ok((name.to_owned(), value))
            })
            .collect()
    }
    let (new, old) = (all(new)?, all(old)?);
    // With an ACL the mode is a part of it.
    let has_acl = |of: &BTreeMap<CString, Vec<u8>>| {
        of.keys().any(|name| {
            name.to_bytes().ends_with(b"acl_access") || name.to_bytes().ends_with(b"acl")
        })
    };
    if new != old || has_acl(&old) {
        return Err(unlike());
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn same_attributes(_: &File, _: &File) -> io::Result<()> {
    Err(unlike())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn may_go(_: &Path, _: Option<&Path>) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("wsh-up-{:016x}", rand::random::<u64>()));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
        fn file(&self, name: &str, content: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, content).unwrap();
            path
        }
        fn names(&self) -> Vec<String> {
            let mut names: Vec<_> = std::fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, PermissionsExt::from_mode(0o700));
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }
    fn inode(path: &Path) -> u64 {
        std::fs::metadata(path).unwrap().ino()
    }
    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    }
    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().mode() & 0o7777
    }
    async fn upload(path: &Path) -> io::Result<()> {
        let mut upload = Upload::open(path.to_path_buf()).await?;
        upload.write(4, b"new").await?;
        upload.write(0, b"all ").await?;
        upload.finish().await
    }
    /// The root user may do everything, so there is nothing to refuse.
    fn root() -> bool {
        // SAFETY: it cannot fail.
        unsafe { libc::geteuid() == 0 }
    }

    #[tokio::test]
    async fn one_that_is_cut_off_changes_nothing_and_leaves_nothing() {
        let dir = Dir::new();
        let old = dir.file("old", "what was there");
        for path in [&old, &dir.0.join("new")] {
            let mut upload = Upload::open(path.clone()).await.unwrap();
            upload.write(0, b"part").await.unwrap();
            assert_eq!(dir.names().len(), 2);
            drop(upload);
        }
        assert_eq!(read(&old), "what was there");
        assert_eq!(dir.names(), ["old"]);
    }

    #[tokio::test]
    async fn a_complete_one_is_in_place_with_the_mode_of_the_old_file() {
        let dir = Dir::new();
        let old = dir.file("old", "what was there, and longer");
        for with in [0o755, 0o600, 0o666] {
            set_mode(&old, with);
            let mut unfinished = Upload::open(old.clone()).await.unwrap();
            unfinished.write(0, b"x").await.unwrap();
            let temporary = &unfinished.beside.as_ref().unwrap().temporary;
            assert_eq!(mode(temporary), 0o600);
            upload(&old).await.unwrap();
            assert_eq!((read(&old).as_str(), mode(&old)), ("all new", with));
        }
        // A new file gets the mode that any new file gets.
        let new = dir.0.join("new");
        upload(&new).await.unwrap();
        assert_eq!(read(&new), "all new");
        assert_eq!(mode(&new), mode(&dir.file("other", "")));
        assert_eq!(dir.names(), ["new", "old", "other"]);
    }

    #[tokio::test]
    async fn symlinks_and_hard_links_stay() {
        let dir = Dir::new();
        let old = dir.file("old", "old");
        let link = dir.0.join("link");
        symlink("old", &link).unwrap();
        upload(&link).await.unwrap();
        assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("old"));
        assert_eq!(read(&old), "all new");

        let to_nothing = dir.0.join("to-nothing");
        symlink("made", &to_nothing).unwrap();
        upload(&to_nothing).await.unwrap();
        assert_eq!(read(&dir.0.join("made")), "all new");

        let twin = dir.0.join("twin");
        std::fs::write(&old, "old").unwrap();
        std::fs::hard_link(&old, &twin).unwrap();
        upload(&old).await.unwrap();
        assert_eq!(
            (read(&twin).as_str(), inode(&twin)),
            ("all new", inode(&old))
        );
        assert_eq!(dir.names(), ["link", "made", "old", "to-nothing", "twin"]);
    }

    #[tokio::test]
    async fn a_directory_that_takes_no_new_file_still_takes_a_write() {
        if root() {
            return;
        }
        let dir = Dir::new();
        let old = dir.file("old", "old");
        set_mode(&dir.0, 0o500);
        let before = inode(&old);
        upload(&old).await.unwrap();
        assert_eq!((read(&old).as_str(), inode(&old)), ("all new", before));
        assert!(Upload::open(dir.0.join("new")).await.is_err());

        // It is made so while the upload runs: the old file stays, and the caller hears what is left there.
        set_mode(&dir.0, 0o700);
        let mut upload = Upload::open(old.clone()).await.unwrap();
        upload.write(0, b"second").await.unwrap();
        set_mode(&dir.0, 0o500);
        assert!(upload.finish().await.is_err());
        assert_eq!((read(&old).as_str(), inode(&old)), ("all new", before));
        let left = upload.left_behind().unwrap().to_path_buf();
        assert_eq!(read(&left), "second");
        set_mode(&dir.0, 0o700);
        assert_eq!(upload.left_behind(), None);
        assert_eq!(dir.names(), ["old"]);
    }

    #[tokio::test]
    async fn what_cannot_be_written_is_refused_at_the_start() {
        let dir = Dir::new();
        for path in [
            dir.0.clone(),
            dir.0.join("no/such"),
            dir.0.join("new/"),
            dir.0.join("new/."),
            PathBuf::new(),
        ] {
            assert!(Upload::open(path).await.is_err());
        }
        let old = dir.file("old", "old");
        set_mode(&old, 0o444);
        assert_eq!(Upload::open(old.clone()).await.is_err(), !root());
        assert_eq!(read(&old), "old");
        assert_eq!(dir.names(), ["old"]);
    }

    #[tokio::test]
    async fn what_is_no_plain_file_is_written_as_it_is() {
        upload(Path::new("/dev/null")).await.unwrap();
        assert!(!std::fs::metadata("/dev/null").unwrap().is_file());
    }

    /// A tool of the system; `None` when it is not here or does not work here.
    fn run(program: &str, args: &[&str], path: &Path) -> Option<String> {
        let mut command = std::process::Command::new(program);
        let done = command.args(args).arg(path).output().ok()?;
        let ok = done.status.success();
        ok.then(|| String::from_utf8_lossy(&done.stdout).into_owned())
    }
    /// Mode, ACL and attributes, without the name, size and time.
    fn rights(path: &Path) -> String {
        if cfg!(target_os = "macos") {
            let all = run("ls", &["-leOn@"], path).unwrap();
            let (first, rest) = all.split_once('\n').unwrap();
            let first: Vec<_> = first.split_whitespace().take(5).collect();
            format!("{first:?} {rest}")
        } else {
            let attributes = run("getfattr", &["-d", "-m-", "--absolute-names"], path);
            let attributes = attributes.map(|a| a.lines().skip(1).collect::<String>());
            let acl = run("getfacl", &["-cpn"], path);
            format!("{:o} {attributes:?} {acl:?}", mode(path))
        }
    }

    /// Whatever the target and its directory have: the target keeps it, and what is beside it meanwhile is for nobody else.
    #[tokio::test]
    async fn rights_stay_and_the_temporary_file_never_has_more() {
        type Step = (&'static str, &'static [&'static str], bool);
        let steps: &[(&[Step], bool)] = if cfg!(target_os = "macos") {
            &[
                (&[("xattr", &["-w", "user.note", "kept"], false)], true),
                (
                    &[("chmod", &["+a", "everyone allow read,file_inherit"], true)],
                    false,
                ),
                (
                    &[("chmod", &["+a", "everyone deny delete,file_inherit"], true)],
                    false,
                ),
                (&[("chmod", &["+a", "everyone allow read"], false)], false),
                (&[("chmod", &["+a", "everyone deny delete"], false)], false),
                (&[("chflags", &["hidden"], false)], false),
            ]
        } else {
            &[
                (
                    &[("setfattr", &["-n", "user.note", "-v", "kept"], false)],
                    false,
                ),
                (&[("setfacl", &["-m", "u:1:r"], false)], false),
                (&[("setfacl", &["-m", "g::---,u:1:rw,m::rw"], false)], false),
                (&[("setfacl", &["-dm", "u:1:rw"], true)], false),
            ]
        };
        for (steps, renamed) in steps {
            let dir = Dir::new();
            let old = dir.file("old", "all old");
            set_mode(&old, 0o640);
            if !steps.iter().all(|(program, args, on_dir)| {
                run(program, args, if *on_dir { &dir.0 } else { &old }).is_some()
            }) {
                eprintln!("not checked: {steps:?}");
                continue;
            }
            let (rights_before, inode_before) = (rights(&old), inode(&old));
            let mut upload = Upload::open(old.clone()).await.unwrap();
            assert_eq!(upload.beside.is_some(), *renamed, "{steps:?}");
            if let Some(beside) = &upload.beside {
                assert_eq!(mode(&beside.temporary), 0o600);
                assert!(!rights(&beside.temporary).contains("everyone"), "{steps:?}");
                assert_eq!(read(&old), "all old");
            } else {
                assert_eq!(dir.names(), ["old"], "{steps:?}");
            }
            upload.write(0, b"all new").await.unwrap();
            upload.finish().await.unwrap();
            drop(upload);
            assert_eq!(read(&old), "all new");
            assert_eq!(rights(&old), rights_before, "{steps:?}");
            assert_eq!(inode(&old) != inode_before, *renamed, "{steps:?}");
            assert_eq!(dir.names(), ["old"], "{steps:?}");

            // A new file gets what any new file gets there.
            let (new, other) = (dir.0.join("new"), dir.file("other", "all new"));
            self::upload(&new).await.unwrap();
            assert_eq!(rights(&new), rights(&other), "{steps:?}");
            assert_eq!(dir.names(), ["new", "old", "other"], "{steps:?}");
        }
    }

    #[tokio::test]
    async fn a_target_that_is_changed_meanwhile() {
        let dir = Dir::new();
        let old = dir.file("old", "old");
        let start = || async {
            let mut upload = Upload::open(old.clone()).await.unwrap();
            upload.write(0, b"new").await.unwrap();
            upload
        };
        // Two at once: the last one to finish.
        let (mut one, mut two) = (start().await, start().await);
        two.write(0, b"two").await.unwrap();
        two.finish().await.unwrap();
        assert_eq!(read(&old), "two");
        set_mode(&old, 0o604);
        one.finish().await.unwrap();
        assert_eq!((read(&old).as_str(), mode(&old)), ("new", 0o604));

        // Gone: the new file is for this account only.
        let mut upload = start().await;
        std::fs::remove_file(&old).unwrap();
        upload.finish().await.unwrap();
        assert_eq!((read(&old).as_str(), mode(&old)), ("new", 0o600));

        // Something else is there now.
        let mut upload = start().await;
        std::fs::remove_file(&old).unwrap();
        let other = dir.file("other", "other");
        symlink("other", &old).unwrap();
        assert!(upload.finish().await.is_err());
        assert_eq!(upload.left_behind(), None);
        assert_eq!((read(&other).as_str(), dir.names().len()), ("other", 2));

        // Nothing was there, and now a file is that others may not read.
        std::fs::remove_file(&old).unwrap();
        let mut upload = start().await;
        dir.file("old", "secret");
        set_mode(&old, 0o600);
        upload.finish().await.unwrap();
        assert_eq!((read(&old).as_str(), mode(&old)), ("new", 0o600));
    }
}
