//! A disk that can fail and lose power, at any operation.

use std::{
    collections::BTreeMap,
    fmt, io,
    sync::{Arc, Mutex, MutexGuard},
};

use band::effects::Directory;

/// Where one host keeps its files. Copies share the same disk.
#[derive(Clone, Default)]
pub struct Disk(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    /// What was ever written. Safe once the write is done.
    contents: Vec<Vec<u8>>,

    /// Which of the contents each file has now.
    names: BTreeMap<String, usize>,

    /// The same as it was at the last flush, and all that was done to it since.
    flushed: BTreeMap<String, usize>,

    unflushed: Vec<Change>,
    /// Who holds the lock.
    holder: Option<u64>,

    locked: u64,
    works: Works,
    /// Whether the directory itself would be there after a power cut.
    is_named: bool,
}

/// How much longer a disk works.
#[derive(Clone, Copy, Default)]
enum Works {
    #[default]
    Always,
    /// For this many more operations. The next one fails halfway.
    For(usize),

    Never,
}

/// What becomes of an operation.
#[derive(PartialEq, Eq)]
enum Fate {
    Done,
    Halfway,
}

enum Change {
    Name(String, usize),
    Rename(String, String),
}

impl Change {
    fn apply(&self, names: &mut BTreeMap<String, usize>) {
        match self {
            Self::Name(file, contents) => {
                names.insert(file.clone(), *contents);
            }
            Self::Rename(from, to) => {
                let contents = names.remove(from).expect("it was there to rename");
                names.insert(to.clone(), contents);
            }
        }
    }
}

impl State {
    fn change(&mut self, change: Change) {
        change.apply(&mut self.names);
        self.unflushed.push(change);
    }
}

impl Disk {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("no panic")
    }

    /// Starts an operation, unless the disk has stopped working.
    fn start(&self) -> io::Result<(MutexGuard<'_, State>, Fate)> {
        let mut state = self.state();
        let (works, fate) = match state.works {
            Works::Always => (Works::Always, Fate::Done),
            Works::For(0) => (Works::Never, Fate::Halfway),
            Works::For(left) => (Works::For(left - 1), Fate::Done),
            Works::Never => return Err(gone()),
        };
        state.works = works;
        Ok((state, fate))
    }

    /// Does an operation of which there is no half.
    fn operate(&self) -> io::Result<MutexGuard<'_, State>> {
        match self.start()? {
            (state, Fate::Done) => Ok(state),
            (_, Fate::Halfway) => Err(gone()),
        }
    }

    /// Lets only this many more operations work.
    pub fn fail_after(&self, operations: usize) {
        self.state().works = Works::For(operations);
    }

    /// Ends whatever process used the disk. The next one finds the files as
    /// they were left, though not all of that would survive a power cut.
    pub fn crash(&self) {
        let mut state = self.state();
        state.holder = None;
        state.works = Works::Always;
    }

    /// How many changes a power cut could undo.
    pub fn at_risk(&self) -> usize {
        self.state().unflushed.len()
    }

    /// Crashes, and undoes the last changes that were not flushed.
    pub fn lose_power(&self, undone: usize) {
        self.crash();
        let state = &mut *self.state();
        let kept = state.unflushed.len() - undone;
        let mut names = state.flushed.clone();
        state.unflushed[..kept]
            .iter()
            .for_each(|change| change.apply(&mut names));

        if !state.is_named {
            names.clear();
        }

        state.unflushed.clear();
        state.names.clone_from(&names);
        state.flushed = names;
    }
}

fn gone() -> io::Error {
    io::Error::other("the disk is gone")
}

impl fmt::Display for Disk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("disk")
    }
}

pub struct Lock {
    disk: Disk,
    number: u64,
}

impl Drop for Lock {
    fn drop(&mut self) {
        let mut state = self.disk.state();

        // After a crash, someone else may hold it by now.
        if state.holder == Some(self.number) {
            state.holder = None;
        }
    }
}

impl Directory for Disk {
    type Lock = Lock;

    fn create(&self) -> io::Result<()> {
        self.operate().map(drop)
    }

    fn flush_own_name(&self) -> io::Result<()> {
        self.operate()?.is_named = true;
        Ok(())
    }

    fn lock(&self) -> io::Result<Option<Lock>> {
        let mut state = self.operate()?;

        if state.holder.is_some() {
            return Ok(None);
        }

        state.locked += 1;
        state.holder = Some(state.locked);

        Ok(Some(Lock {
            disk: self.clone(),
            number: state.locked,
        }))
    }

    fn exists(&self, file: &str) -> io::Result<bool> {
        Ok(self.operate()?.names.contains_key(file))
    }

    fn read(&self, file: &str) -> io::Result<Vec<u8>> {
        let state = self.operate()?;
        let contents = state.names.get(file).ok_or(io::ErrorKind::NotFound)?;
        Ok(state.contents[*contents].clone())
    }

    fn write(&self, file: &str, bytes: &[u8]) -> io::Result<()> {
        let (mut state, fate) = self.start()?;
        let written = match fate {
            Fate::Done => bytes,
            Fate::Halfway => &bytes[..bytes.len() / 2],
        };

        if let Some(&contents) = state.names.get(file) {
            state.contents[contents] = written.to_vec();
        } else {
            let contents = state.contents.len();
            state.contents.push(written.to_vec());
            state.change(Change::Name(file.to_owned(), contents));
        }

        match fate {
            Fate::Done => Ok(()),
            Fate::Halfway => Err(gone()),
        }
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let mut state = self.operate()?;

        if !state.names.contains_key(from) {
            return Err(io::ErrorKind::NotFound.into());
        }

        state.change(Change::Rename(from.to_owned(), to.to_owned()));
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        let state = &mut *self.operate()?;
        state.flushed.clone_from(&state.names);
        state.unflushed.clear();
        Ok(())
    }
}
