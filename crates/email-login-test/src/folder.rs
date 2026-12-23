// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The folder the program keeps its accounts and its mailbox in.

use crate::{MAILBOX, STATE};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

/// A folder only the person at this computer can read, where the system
/// has such a thing.
pub(crate) struct Folder {
    path: PathBuf,
    /// What this program last read from or wrote to the state file.
    state: Option<Vec<u8>>,
}

fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    options
}

fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

impl Folder {
    /// Opens the folder at `path`, making it when it is not there.
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
                let what = "the folder is open to other users of this computer; chmod 700 it";
                return Err(io::Error::new(ErrorKind::PermissionDenied, what));
            }
        }
        Ok(Folder {
            path: path.to_path_buf(),
            state: read(&path.join(STATE))?,
        })
    }

    /// The saved state, if there is one.
    pub(crate) fn state(&self) -> Option<&[u8]> {
        self.state.as_deref()
    }

    /// Replaces the saved state: after a crash the file holds either the
    /// old one or the new one, whole.
    ///
    /// # Errors
    ///
    /// When it cannot be written, or when the file is no longer what this
    /// program left there: a second program uses the folder, or a person
    /// emptied it.
    pub(crate) fn save(&mut self, state: Vec<u8>) -> io::Result<()> {
        let path = self.path.join(STATE);
        if read(&path)? != self.state {
            return Err(io::Error::other(
                "the accounts file was changed by something else",
            ));
        }
        let fresh = self.path.join(format!("{STATE}.new"));
        match fs::remove_file(&fresh) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut file = private(OpenOptions::new().write(true).create_new(true)).open(&fresh)?;
        file.write_all(&state)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&fresh, &path)?;
        #[cfg(unix)]
        File::open(&self.path)?.sync_all()?;
        self.state = Some(state);
        Ok(())
    }

    /// Adds `text` to the mailbox.
    pub(crate) fn mail(&self, text: &str) -> io::Result<()> {
        let mut options = OpenOptions::new();
        let path = self.path.join(MAILBOX);
        let mut file: File = private(options.append(true).create(true)).open(path)?;
        file.write_all(text.as_bytes())
    }
}
