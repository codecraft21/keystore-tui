use std::{
    fs, io,
    path::{Path, PathBuf},
};

use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent},
    layout::{Constraint, Layout, Margin},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Clear, List, ListItem, ListState, Paragraph, Wrap},
};

struct Entry {
    path: PathBuf,
    is_directory: bool,
    /// The name as listed, without a directory's trailing `/`: `..` for
    /// the parent. Made once, so drawing and filtering do not allocate it.
    name: String,
}

impl Entry {
    fn new(path: PathBuf, is_directory: bool, is_parent: bool) -> Self {
        let name = if is_parent {
            "..".into()
        } else {
            path.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        };
        Self {
            path,
            is_directory,
            name,
        }
    }

    /// Whether the name starts with the lowercase `prefix`, ignoring case.
    /// ASCII names, the usual case, are compared without allocating.
    fn starts_with_lowercase(&self, prefix: &str) -> bool {
        if self.name.is_ascii() {
            prefix.is_ascii()
                && self
                    .name
                    .as_bytes()
                    .get(..prefix.len())
                    .is_some_and(|start| start.eq_ignore_ascii_case(prefix.as_bytes()))
        } else {
            self.name.to_lowercase().starts_with(prefix)
        }
    }
}

/// What a directory entry is, following a symbolic link to its target;
/// `None` when that cannot be found. Only a link needs another file system
/// call: most platforms report the type with the directory listing.
fn file_type(entry: &fs::DirEntry) -> Option<fs::FileType> {
    let file_type = entry.file_type().ok()?;
    if file_type.is_symlink() {
        fs::metadata(entry.path())
            .ok()
            .map(|metadata| metadata.file_type())
    } else {
        Some(file_type)
    }
}

/// Whether the browser lists a file of this name without listing every file.
fn is_supported(path: &Path) -> bool {
    path.extension().is_some_and(|extension| {
        // Private key files are listed for the key pair import.
        ["jks", "jceks", "p12", "pfx", "key", "p8"]
            .iter()
            .any(|ext| extension.eq_ignore_ascii_case(ext))
    }) || path.file_name().is_some_and(|name| {
        ["cacerts", "jssecacerts"]
            .iter()
            .any(|supported| name.eq_ignore_ascii_case(supported))
    }) || crate::certificate_file::has_extension(path)
}

pub(crate) struct FilePicker {
    directory: PathBuf,
    entries: Vec<Entry>,
    has_files: bool,
    /// Typed name prefix; entries not starting with it are hidden.
    filter: String,
    /// Indices into `entries` that are listed; `selection` indexes this.
    visible: Vec<usize>,
    selection: ListState,
    error: Option<String>,
    /// Whether every file is listed, whatever its name: a secret key file
    /// has no extension of its own.
    all_files: bool,
}

impl FilePicker {
    pub(crate) fn new(directory: &Path) -> io::Result<Self> {
        Self::list(directory, false)
    }

    /// The same directory, listing every file in it.
    pub(crate) fn with_all_files(&self) -> io::Result<Self> {
        Self::list(&self.directory, true)
    }

    fn list(directory: &Path, all_files: bool) -> io::Result<Self> {
        let directory = crate::canonical_path::canonicalize(directory)?;
        let mut entries = Vec::new();
        let mut has_files = false;
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            // Entries whose type cannot be found, such as broken links, are not listed.
            let Some(file_type) = file_type(&entry) else {
                continue;
            };
            let path = entry.path();
            let is_directory = file_type.is_dir();
            if is_directory || (file_type.is_file() && (all_files || is_supported(&path))) {
                has_files |= !is_directory;
                entries.push(Entry::new(path, is_directory, false));
            }
        }
        entries.sort_by(|a, b| {
            b.is_directory
                .cmp(&a.is_directory)
                .then_with(|| a.path.file_name().cmp(&b.path.file_name()))
        });
        // Select the first file or folder rather than `../`; with nothing
        // else listed, select `../` (or nothing at the filesystem root).
        let first = usize::from(directory.parent().is_some() && !entries.is_empty());
        if let Some(parent) = directory.parent() {
            entries.insert(0, Entry::new(parent.to_path_buf(), true, true));
        }

        let selection = ListState::default().with_selected((!entries.is_empty()).then_some(first));
        Ok(Self {
            directory,
            visible: (0..entries.len()).collect(),
            entries,
            has_files,
            filter: String::new(),
            selection,
            error: None,
            all_files,
        })
    }

    pub(crate) fn handle_key(&mut self, key: KeyEvent) -> Option<PathBuf> {
        let result = match key.code {
            KeyCode::Char(c) if crate::is_text_input(key.modifiers) => {
                self.filter.push(c);
                self.refilter();
                return None;
            }
            KeyCode::Backspace => {
                if self.filter.pop().is_some() {
                    self.refilter();
                }
                return None;
            }
            KeyCode::Up => {
                self.move_selection(-1);
                return None;
            }
            KeyCode::Down => {
                self.move_selection(1);
                return None;
            }
            KeyCode::Home => {
                self.selection
                    .select((!self.visible.is_empty()).then_some(0));
                return None;
            }
            KeyCode::End => {
                self.selection.select(self.visible.len().checked_sub(1));
                return None;
            }
            KeyCode::Enter | KeyCode::Right => self.open_selected(key.code == KeyCode::Enter),
            KeyCode::Left => self.open_parent(),
            _ => return None,
        };

        match result {
            Ok(path) => {
                self.error = None;
                path
            }
            Err(error) => {
                self.error = Some(format!("Could not open selection: {error}"));
                None
            }
        }
    }

    /// Clears the name filter, returning `false` if it was already empty.
    pub(crate) fn clear_filter(&mut self) -> bool {
        if self.filter.is_empty() {
            return false;
        }
        self.filter.clear();
        self.refilter();
        true
    }

    /// Lists the entries whose name starts with the filter, ignoring case.
    /// `../` is listed only while the filter is empty. The selected entry
    /// stays selected if still listed; otherwise the first entry other than
    /// `../` is, as when a directory opens.
    fn refilter(&mut self) {
        let previous = self
            .selection
            .selected()
            .and_then(|i| self.visible.get(i))
            .copied();
        let prefix = self.filter.to_lowercase();
        let parent = self.directory.parent();
        self.visible = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                prefix.is_empty()
                    || (Some(entry.path.as_path()) != parent
                        && entry.starts_with_lowercase(&prefix))
            })
            .map(|(index, _)| index)
            .collect();
        let is_parent = |&index: &usize| Some(self.entries[index].path.as_path()) == parent;
        let kept = previous.and_then(|previous| self.visible.iter().position(|&i| i == previous));
        let first = self.visible.iter().position(|i| !is_parent(i));
        self.selection
            .select(kept.or(first).or((!self.visible.is_empty()).then_some(0)));
    }

    fn move_selection(&mut self, offset: isize) {
        if let Some(selected) = self.selection.selected() {
            let next = if offset < 0 {
                selected.checked_sub(1).unwrap_or(self.visible.len() - 1)
            } else {
                (selected + 1) % self.visible.len()
            };
            self.selection.select(Some(next));
        }
    }

    fn open_selected(&mut self, allow_file: bool) -> io::Result<Option<PathBuf>> {
        let Some(entry) = self
            .selection
            .selected()
            .and_then(|i| self.visible.get(i))
            .and_then(|&i| self.entries.get(i))
        else {
            return Ok(None);
        };

        if entry.is_directory {
            *self = Self::list(&entry.path, self.all_files)?;
        } else if allow_file {
            let path = crate::canonical_path::canonicalize(&entry.path)?;
            if !fs::metadata(&path)?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "The selected entry is no longer a file.",
                ));
            }
            return Ok(Some(path));
        }

        Ok(None)
    }

    fn open_parent(&mut self) -> io::Result<Option<PathBuf>> {
        if let Some(parent) = self.directory.parent() {
            *self = Self::list(parent, self.all_files)?;
        }
        Ok(None)
    }

    pub(crate) fn draw(&mut self, frame: &mut Frame) {
        self.draw_titled(frame, " Open keystore or certificate file ");
    }

    /// Draws the browser under another title, when it picks a file for
    /// something other than opening it.
    pub(crate) fn draw_titled(&mut self, frame: &mut Frame, title: &str) {
        let area = frame.area().inner(Margin {
            horizontal: 2,
            vertical: 1,
        });
        let block = Block::bordered().title(title);
        let inner = block.inner(area);
        frame.render_widget(Clear, area);
        frame.render_widget(block, area);

        // The path takes up to two lines; the filter, when typed, one more.
        let heading_height = if self.filter.is_empty() { 2 } else { 3 };
        let [directory, entries, status, help] = Layout::vertical([
            Constraint::Length(heading_height),
            Constraint::Min(1),
            Constraint::Length(2),
            Constraint::Length(2),
        ])
        .areas(inner);
        let mut heading = vec![Line::from(self.directory.to_string_lossy())];
        if !self.filter.is_empty() {
            heading.push(Line::from(vec![
                Span::raw("Filter: "),
                Span::styled(self.filter.as_str(), Style::default().fg(Color::Yellow)),
            ]));
        }
        frame.render_widget(
            Paragraph::new(heading).wrap(Wrap { trim: false }),
            directory,
        );

        let items = self.visible.iter().map(|&index| {
            let entry = &self.entries[index];
            let suffix = if entry.is_directory { "/" } else { "" };
            ListItem::new(Line::from(vec![
                Span::raw(entry.name.as_str()),
                Span::raw(suffix),
            ]))
        });
        frame.render_stateful_widget(
            List::new(items).highlight_symbol("> ").highlight_style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            entries,
            &mut self.selection,
        );

        let no_match;
        let (message, color) = if let Some(error) = &self.error {
            (error.as_str(), Color::Red)
        } else if !self.filter.is_empty() && self.visible.is_empty() {
            no_match = format!("No entries start with \"{}\".", self.filter);
            (no_match.as_str(), Color::Gray)
        } else if !self.has_files {
            (
                "No keystore (.jks, .jceks, .p12, .pfx, cacerts, jssecacerts) or certificate (.pem, .crt, .cer, .der, .p7b, .p7c, .csr, .p10, .crl) files in this directory.",
                Color::Gray,
            )
        } else {
            ("", Color::Reset)
        };
        frame.render_widget(
            Paragraph::new(message)
                .style(Style::default().fg(color))
                .wrap(Wrap { trim: false }),
            status,
        );
        frame.render_widget(
            Paragraph::new(
                "Type to filter | Up/Down Move | Enter Open | Left Parent\nBackspace Delete | Esc Clear filter / Cancel | Ctrl+C Quit",
            )
            .wrap(Wrap { trim: false }),
            help,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::KeyModifiers;

    fn press(picker: &mut FilePicker, code: KeyCode) -> Option<PathBuf> {
        picker.handle_key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    fn type_text(picker: &mut FilePicker, text: &str) {
        for c in text.chars() {
            assert_eq!(press(picker, KeyCode::Char(c)), None);
        }
    }

    /// A picker over `/base` listing `../` and the given names, unfiltered.
    /// `listed` and `selected` give entries by name, as `../` for the parent.
    fn picker(names: &[&str]) -> FilePicker {
        let directory = PathBuf::from("/base");
        let mut entries = vec![Entry::new(PathBuf::from("/"), true, true)];
        entries.extend(names.iter().map(|name| {
            Entry::new(
                directory.join(name.trim_end_matches('/')),
                name.ends_with('/'),
                false,
            )
        }));
        let has_files = entries.iter().any(|entry| !entry.is_directory);
        FilePicker {
            directory,
            visible: (0..entries.len()).collect(),
            entries,
            has_files,
            filter: String::new(),
            selection: ListState::default().with_selected(Some(1)),
            error: None,
            all_files: false,
        }
    }

    fn listed(picker: &FilePicker) -> Vec<String> {
        picker
            .visible
            .iter()
            .map(|&i| {
                let path = &picker.entries[i].path;
                match path.strip_prefix(&picker.directory) {
                    Ok(name) => name.to_string_lossy().into_owned(),
                    Err(_) => "../".to_owned(),
                }
            })
            .collect()
    }

    fn selected(picker: &FilePicker) -> Option<String> {
        picker
            .selection
            .selected()
            .map(|i| listed(picker)[i].clone())
    }

    #[test]
    fn navigation_with_no_entries_keeps_selection_empty() {
        let mut picker = FilePicker {
            directory: PathBuf::new(),
            entries: Vec::new(),
            has_files: false,
            filter: String::new(),
            visible: Vec::new(),
            selection: ListState::default(),
            error: None,
            all_files: false,
        };
        for key in [KeyCode::Up, KeyCode::Down, KeyCode::Home, KeyCode::End] {
            assert_eq!(press(&mut picker, key), None);
            assert_eq!(picker.selection.selected(), None);
        }
    }

    #[test]
    fn typing_lists_case_insensitive_prefix_matches_without_the_parent() {
        let mut picker = picker(&["Keys/", "alpha.jks", "keystore.JKS", "my-key.p12"]);
        type_text(&mut picker, "kE");
        assert_eq!(listed(&picker), ["Keys", "keystore.JKS"]);
        assert_eq!(selected(&picker).as_deref(), Some("Keys"));

        // Selection wraps within the matches only.
        press(&mut picker, KeyCode::Up);
        assert_eq!(selected(&picker).as_deref(), Some("keystore.JKS"));
        press(&mut picker, KeyCode::Down);
        assert_eq!(selected(&picker).as_deref(), Some("Keys"));
        press(&mut picker, KeyCode::End);
        assert_eq!(selected(&picker).as_deref(), Some("keystore.JKS"));
    }

    #[test]
    fn shortcut_letters_are_typed_into_the_filter() {
        let mut picker = picker(&["jks/", "kq.pem", "q.pem"]);
        type_text(&mut picker, "q");
        assert_eq!(listed(&picker), ["q.pem"]);
        assert!(picker.clear_filter());
        type_text(&mut picker, "kq");
        assert_eq!(listed(&picker), ["kq.pem"]);
        assert!(picker.clear_filter());
        type_text(&mut picker, "j");
        assert_eq!(listed(&picker), ["jks"]);
    }

    #[test]
    fn control_and_alt_characters_are_not_typed() {
        let mut picker = picker(&["a.pem"]);
        for modifiers in [KeyModifiers::CONTROL, KeyModifiers::ALT] {
            picker.handle_key(KeyEvent::new(KeyCode::Char('o'), modifiers));
            assert!(picker.filter.is_empty());
        }
        picker.handle_key(KeyEvent::new(
            KeyCode::Char('@'),
            KeyModifiers::CONTROL | KeyModifiers::ALT,
        ));
        assert_eq!(picker.filter, if cfg!(windows) { "@" } else { "" });
        picker.clear_filter();
        picker.handle_key(KeyEvent::new(KeyCode::Char('A'), KeyModifiers::SHIFT));
        assert_eq!(picker.filter, "A");
    }

    #[test]
    fn backspace_edits_the_filter_and_never_leaves_the_directory() {
        let mut picker = picker(&["ab.pem", "ac.pem", "b.pem"]);
        type_text(&mut picker, "ab");
        assert_eq!(listed(&picker), ["ab.pem"]);
        press(&mut picker, KeyCode::Backspace);
        assert_eq!(listed(&picker), ["ab.pem", "ac.pem"]);
        press(&mut picker, KeyCode::Down);
        assert_eq!(selected(&picker).as_deref(), Some("ac.pem"));
        press(&mut picker, KeyCode::Backspace);
        assert_eq!(listed(&picker).len(), 4);
        // The selected entry stays selected as the list widens.
        assert_eq!(selected(&picker).as_deref(), Some("ac.pem"));
        press(&mut picker, KeyCode::Backspace);
        assert_eq!(picker.directory, PathBuf::from("/base"));
        assert_eq!(listed(&picker).len(), 4);
    }

    #[test]
    fn no_matches_clears_the_selection_and_enter_does_nothing() {
        let mut picker = picker(&["a.pem"]);
        type_text(&mut picker, "z");
        assert!(listed(&picker).is_empty());
        assert_eq!(picker.selection.selected(), None);
        for key in [KeyCode::Up, KeyCode::Down, KeyCode::Enter, KeyCode::Right] {
            assert_eq!(press(&mut picker, key), None);
        }
        assert_eq!(picker.directory, PathBuf::from("/base"));
        assert!(picker.error.is_none());
    }

    #[test]
    fn non_ascii_names_are_filtered_ignoring_case() {
        let mut picker = picker(&["Ärger.pem", "ärmel.jks", "arm.pem"]);
        type_text(&mut picker, "äR");
        assert_eq!(listed(&picker), ["Ärger.pem", "ärmel.jks"]);
        assert!(picker.clear_filter());
        type_text(&mut picker, "AR");
        assert_eq!(listed(&picker), ["arm.pem"]);
    }

    #[test]
    fn listing_shows_directories_and_supported_files_and_follows_links() {
        use crate::test_support::TestDirectory;
        let directory = TestDirectory::new();
        let path = directory.path();
        fs::create_dir(path.join("folder")).unwrap();
        fs::write(path.join("store.jks"), b"").unwrap();
        fs::write(path.join("notes.txt"), b"").unwrap();
        fs::create_dir(path.join("folder.pem")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(path.join("folder"), path.join("linked-folder")).unwrap();
            symlink(path.join("store.jks"), path.join("linked.p12")).unwrap();
            symlink(path.join("missing.jks"), path.join("broken.jks")).unwrap();
            symlink(path.join("folder"), path.join("folder-link.jks")).unwrap();
        }
        let picker = FilePicker::new(path).unwrap();
        let expected: &[&str] = if cfg!(unix) {
            &[
                "../",
                "folder",
                "folder-link.jks",
                "folder.pem",
                "linked-folder",
                "linked.p12",
                "store.jks",
            ]
        } else {
            &["../", "folder", "folder.pem", "store.jks"]
        };
        assert_eq!(listed(&picker), expected);
        let directories: Vec<_> = picker
            .entries
            .iter()
            .map(|entry| entry.is_directory)
            .collect();
        let files = if cfg!(unix) { 2 } else { 1 };
        assert_eq!(directories.iter().filter(|&&is| !is).count(), files);
        assert_eq!(picker.entries[0].name, "..");

        let all = picker.with_all_files().unwrap();
        assert!(listed(&all).contains(&"notes.txt".to_owned()));
        assert!(!listed(&all).contains(&"broken.jks".to_owned()));

        let text = {
            let mut picker = picker;
            let mut terminal =
                ratatui::Terminal::new(ratatui::backend::TestBackend::new(60, 20)).unwrap();
            terminal.draw(|frame| picker.draw(frame)).unwrap();
            terminal
                .backend()
                .buffer()
                .content
                .iter()
                .map(|cell| cell.symbol())
                .collect::<String>()
        };
        for shown in ["../", "folder/", "folder.pem/", "store.jks "] {
            assert!(text.contains(shown), "{shown} in {text}");
        }
    }

    #[test]
    fn clear_filter_reports_whether_there_was_a_filter() {
        let mut picker = picker(&["a.pem", "b.pem"]);
        assert!(!picker.clear_filter());
        type_text(&mut picker, "b");
        assert!(picker.clear_filter());
        assert!(picker.filter.is_empty());
        assert_eq!(listed(&picker).len(), 3);
        assert_eq!(selected(&picker).as_deref(), Some("b.pem"));
        type_text(&mut picker, "z");
        assert!(picker.clear_filter());
        // With nothing previously selected, the first entry after `../` is.
        assert_eq!(selected(&picker).as_deref(), Some("a.pem"));
        assert!(!picker.clear_filter());
    }
}
