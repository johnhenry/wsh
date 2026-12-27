//! An upload (`Open { kind: File, command: "upload:<path>" }`): it takes the place of the target when it is complete, and not before (#458).
//!
//! The data goes to a temporary file beside the target, which is renamed over it after the last chunk. What a plain write would keep is kept: a
//! symlink stays and the file it names is replaced, and a file keeps its mode, owner, ACL and extended attributes. Where a rename cannot do
//! that, the complete data is copied into the target instead ([`replace`]).
//!
//! Two kinds of target are written as the data arrives, so a part of it can stay there: one that is no plain file (`/dev/null`), and
//! one in a directory where no file can be created.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use tokio::io::{AsyncSeekExt, AsyncWriteExt};

/// The names of the temporary files begin with this. One stays behind only when the server is killed.
const TEMPORARY: &str = ".wsh-upload-";

pub struct Upload {
    file: tokio::fs::File,
    path: PathBuf,
    /// `None`: `file` is the target itself.
    beside: Option<Beside>,
}

/// The temporary file, and what it will replace. Dropping it removes the file, unless it was renamed.
struct Beside {
    temporary: PathBuf,
    target: PathBuf,
}

impl Drop for Beside {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.temporary);
    }
}

impl Upload {
    /// Fails where opening the target for writing would.
    pub async fn open(path: PathBuf) -> io::Result<Self> {
        blocking(move || {
            let (file, beside) = match start(&path)? {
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

    /// After the last chunk.
    pub async fn finish(&mut self) -> io::Result<()> {
        self.file.flush().await?;
        let Some(beside) = self.beside.take() else {
            return Ok(());
        };
        let new = self.file.try_clone().await?.into_std().await;
        blocking(move || replace(new, &beside)).await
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
fn start(path: &Path) -> io::Result<Option<(File, Beside)>> {
    let (target, mode) = match std::fs::metadata(path) {
        Ok(old) if old.is_file() => {
            // A rename would also replace a file that this account may not write.
            OpenOptions::new().write(true).open(path)?;
            let Ok(target) = std::fs::canonicalize(path) else {
                return Ok(None);
            };
            // `/proc/self/fd/1` can name a file that has no such path.
            if !std::fs::metadata(&target).is_ok_and(|found| same_file(&found, &old)) {
                return Ok(None);
            }
            // Who may not read the old file does not get to read the new one before it is in place.
            (target, 0o600)
        }
        // A symlink to nothing, or a path such as `new/`: the write itself knows what to do or to say.
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                && std::fs::symlink_metadata(path).is_err()
                && ends_with_a_name(path) =>
        {
            (path.to_path_buf(), 0o666)
        }
        _ => return Ok(None),
    };
    let directory = match target.parent() {
        Some(parent) if parent != Path::new("") => parent,
        _ => Path::new("."),
    };
    let temporary = directory.join(format!("{TEMPORARY}{:016x}", rand::random::<u64>()));
    let created = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temporary);
    Ok(created
        .ok()
        .map(|file| (file, Beside { temporary, target })))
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

/// Put the complete upload in place of the target: by a rename, or by a copy into the target where a rename would change more than its content
/// (hard links, an owner this account cannot give) or is not possible (a mount point, somebody else's file in a sticky directory).
fn replace(mut new: File, beside: &Beside) -> io::Result<()> {
    if takes_after(&new, &beside.target).is_ok()
        && std::fs::rename(&beside.temporary, &beside.target).is_ok()
    {
        return Ok(());
    }
    let mut target = File::create(&beside.target)?;
    new.seek(SeekFrom::Start(0))?;
    io::copy(&mut new, &mut target)?;
    Ok(())
}

/// Give `new` the owner, mode, ACL and extended attributes of the file at `target`, if there is one.
fn takes_after(new: &File, target: &Path) -> io::Result<()> {
    let found = match std::fs::symlink_metadata(target) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        found => found?,
    };
    let unlike = || io::Error::other("a rename would change more than the content");
    if !found.is_file() {
        return Err(unlike());
    }
    let file = OpenOptions::new().read(true).write(true).open(target)?;
    let old = file.metadata()?;
    // A write takes set-user-ID and set-group-ID away, or not: that is for the system to decide.
    if !same_file(&found, &old) || old.nlink() != 1 || old.mode() & 0o6000 != 0 {
        return Err(unlike());
    }
    let mine = new.metadata()?;
    if (mine.uid(), mine.gid()) != (old.uid(), old.gid()) {
        std::os::unix::fs::fchown(new, Some(old.uid()), Some(old.gid()))?;
    }
    new.set_permissions(old.permissions())?;
    copy_attributes(&file, new)
}

#[cfg(target_os = "macos")]
fn copy_attributes(from: &File, to: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: both descriptors are open; no state is passed.
    let done = unsafe {
        libc::fcopyfile(
            from.as_raw_fd(),
            to.as_raw_fd(),
            std::ptr::null_mut(),
            libc::COPYFILE_ACL | libc::COPYFILE_XATTR,
        )
    };
    if done < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// An ACL is an extended attribute here.
#[cfg(target_os = "linux")]
fn copy_attributes(from: &File, to: &File) -> io::Result<()> {
    use std::ffi::{CStr, CString};
    use std::os::fd::AsRawFd;

    /// Call `get` with a buffer that is large enough. No support for attributes is the same as none.
    fn read(get: impl Fn(*mut libc::c_void, usize) -> libc::ssize_t) -> io::Result<Vec<u8>> {
        loop {
            let size = get(std::ptr::null_mut(), 0);
            let mut bytes = vec![0u8; usize::try_from(size).unwrap_or(0)];
            let read = match size {
                1.. => get(bytes.as_mut_ptr().cast(), bytes.len()),
                other => other,
            };
            if let Ok(read) = usize::try_from(read) {
                bytes.truncate(read);
                return Ok(bytes);
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EOPNOTSUPP) => return Ok(Vec::new()),
                Some(libc::ERANGE) => {} // it grew in between
                _ => return Err(error),
            }
        }
    }
    fn names(file: &File) -> io::Result<Vec<CString>> {
        // SAFETY: the pointer is to `size` bytes, or null with a size of 0.
        let list = read(|p, size| unsafe { libc::flistxattr(file.as_raw_fd(), p.cast(), size) })?;
        Ok(list
            .split_inclusive(|b| *b == 0)
            .filter_map(|name| CStr::from_bytes_with_nul(name).ok().map(CStr::to_owned))
            // The capabilities of a program: a write takes them away.
            .filter(|name| name.to_bytes() != b"security.capability")
            .collect())
    }
    fn value(file: &File, name: &CStr) -> io::Result<Vec<u8>> {
        // SAFETY: as above; `name` ends with a zero.
        read(|p, size| unsafe { libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), p, size) })
    }
    let done = |result: libc::c_int| match result {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    };

    let (wanted, given) = (names(from)?, names(to)?);
    for name in &wanted {
        let value_of_old = value(from, name)?;
        if given.contains(name) && value(to, name)? == value_of_old {
            continue;
        }
        // SAFETY: the pointer is to as many bytes as it says.
        done(unsafe {
            libc::fsetxattr(
                to.as_raw_fd(),
                name.as_ptr(),
                value_of_old.as_ptr().cast(),
                value_of_old.len(),
                0,
            )
        })?;
    }
    // Such as the default ACL of the directory.
    for name in given.iter().filter(|name| !wanted.contains(name)) {
        // SAFETY: `name` ends with a zero.
        done(unsafe { libc::fremovexattr(to.as_raw_fd(), name.as_ptr()) })?;
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn copy_attributes(_from: &File, _to: &File) -> io::Result<()> {
    Ok(())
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

        // It is made so while the upload runs: the data is copied, and nothing is lost.
        set_mode(&dir.0, 0o700);
        let mut upload = Upload::open(old.clone()).await.unwrap();
        upload.write(0, b"second").await.unwrap();
        set_mode(&dir.0, 0o500);
        upload.finish().await.unwrap();
        assert_eq!((read(&old).as_str(), inode(&old)), ("second", before));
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

    /// Set and read with the tools of the system.
    #[tokio::test]
    async fn extended_attributes_and_acls_stay() {
        let run = |program: &str, args: &[&str], path: &Path| {
            let done = std::process::Command::new(program)
                .args(args)
                .arg(path)
                .output()
                .ok()?;
            done.status
                .success()
                .then(|| String::from_utf8_lossy(&done.stdout).into_owned())
        };
        let (set, get): (&[(&str, &[&str])], (&str, &[&str])) = if cfg!(target_os = "macos") {
            (
                &[
                    ("xattr", &["-w", "user.note", "kept"]),
                    ("chmod", &["+a", "everyone allow readattr"]),
                ],
                ("ls", &["-le@"]),
            )
        } else {
            (
                &[
                    ("setfattr", &["-n", "user.note", "-v", "kept"]),
                    ("setfacl", &["-m", "u:1:r"]),
                ],
                ("getfacl", &["-cp"]),
            )
        };
        let dir = Dir::new();
        let old = dir.file("old", "all old");
        for (program, args) in set {
            if run(program, args, &old).is_none() {
                eprintln!("not checked: {program} does not work here");
                return;
            }
        }
        let before = (run(get.0, get.1, &old).unwrap(), inode(&old));
        upload(&old).await.unwrap();
        assert_eq!(read(&old), "all new");
        assert_ne!(inode(&old), before.1, "it was copied, not renamed");
        let lines = |s: &str| s.lines().skip(1).map(String::from).collect::<Vec<_>>();
        assert_eq!(lines(&run(get.0, get.1, &old).unwrap()), lines(&before.0));
        if cfg!(target_os = "linux") {
            let note = run("getfattr", &["--only-values", "-n", "user.note"], &old);
            assert_eq!(note.as_deref(), Some("kept"));
        }
    }
}
