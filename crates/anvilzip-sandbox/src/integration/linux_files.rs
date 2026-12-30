//! Contents of the files that put `AnvilZip` into Linux desktops. The packages and the portable
//! build's own setup both come from here.

use super::{BROWSE_ONLY_EXTENSIONS, CONTEXT_MENU_ITEMS, ContextMenuItemSpec, FORMAT_ASSOC_GROUPS};

/// File name of the application entry, which `mimeapps.list` refers to.
pub(super) const DESKTOP_ID: &str = "anvilzip.desktop";

/// Containers that are listed under "Open with" and get the archive menu entries only.
const BROWSE_ONLY_MIME: &[&str] = &[
    "application/vnd.ms-cab-compressed",
    "application/x-cd-image",
];

/// MIME types of a format group. A group without a type the desktop knows cannot be associated.
#[must_use]
pub fn mime_types(group_id: &str) -> &'static [&'static str] {
    match group_id {
        "zip" => &["application/zip"],
        "7z" => &["application/x-7z-compressed"],
        "rar" => &["application/vnd.rar", "application/x-rar"],
        "tar_zst" => &["application/zstd", "application/x-zstd-compressed-tar"],
        "tar_gz" => &["application/gzip", "application/x-compressed-tar"],
        "tar_xz" => &["application/x-xz", "application/x-xz-compressed-tar"],
        "tar_bz2" => &[
            "application/x-bzip",
            "application/x-bzip2",
            "application/x-bzip-compressed-tar",
            "application/x-bzip2-compressed-tar",
        ],
        "tar" => &["application/x-tar"],
        "jar" => &["application/java-archive", "application/x-java-archive"],
        "apk" => &["application/vnd.android.package-archive"],
        "xpi" => &["application/x-xpinstall"],
        "cbz" => &["application/vnd.comicbook+zip", "application/x-cbz"],
        "cbr" => &["application/vnd.comicbook-rar", "application/x-cbr"],
        "cb7" => &["application/x-cb7"],
        _ => &[],
    }
}

/// A file below an installation prefix such as `/usr` or `~/.local`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxFile {
    pub relative_path: String,
    pub contents: String,
    pub executable: bool,
}

fn file(relative_path: impl Into<String>, contents: String, executable: bool) -> LinuxFile {
    LinuxFile {
        relative_path: relative_path.into(),
        contents,
        executable,
    }
}

/// `exec` as one argument of an `Exec=` line.
fn exec_arg(exec: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+".contains(c);
    if exec.chars().all(plain) {
        return exec.to_owned();
    }
    let mut quoted = String::from("\"");
    for c in exec.chars() {
        match c {
            // Escaped for the quoted argument, then the backslash again for the key's string.
            '"' | '`' | '$' => quoted.push_str("\\\\"),
            '\\' => quoted.push_str("\\\\\\"),
            '%' => quoted.push('%'),
            _ => {}
        }
        quoted.push(c);
    }
    quoted.push('"');
    quoted
}

fn mime_list<'a>(types: impl Iterator<Item = &'a str>) -> String {
    types.fold(String::new(), |mut list, mime| {
        list.push_str(mime);
        list.push(';');
        list
    })
}

/// Types the archive menu entries appear on.
fn archive_mime_types() -> impl Iterator<Item = &'static str> {
    FORMAT_ASSOC_GROUPS
        .iter()
        .flat_map(|g| mime_types(g.id))
        .chain(BROWSE_ONLY_MIME)
        .copied()
}

pub(super) fn desktop_entry(exec: &str) -> LinuxFile {
    // Containers such as `.jar` are left out, so installing does not offer `AnvilZip` for them.
    let types = FORMAT_ASSOC_GROUPS
        .iter()
        .filter(|g| !g.extra)
        .flat_map(|g| mime_types(g.id))
        .chain(&BROWSE_ONLY_MIME[..1])
        .copied();
    let contents = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=AnvilZip\n\
         GenericName=Archive Manager\n\
         Comment=Security-first archive manager\n\
         Exec={} %F\n\
         Icon=anvilzip\n\
         Terminal=false\n\
         Categories=Utility;Archiving;Compression;\n\
         MimeType={}\n\
         StartupWMClass=anvilzip\n",
        exec_arg(exec),
        mime_list(types),
    );
    file(format!("share/applications/{DESKTOP_ID}"), contents, false)
}

/// `Extract to...` takes one archive; the other commands take the whole selection.
fn takes_one(item: &ContextMenuItemSpec) -> bool {
    item.flag == "--extract-to"
}

fn dolphin_menu(name: &str, mime: &str, exec: &str, items: &[&ContextMenuItemSpec]) -> LinuxFile {
    let actions = items.iter().fold(String::new(), |mut list, item| {
        list.push_str(item.id);
        list.push(';');
        list
    });
    let mut contents = format!(
        "[Desktop Entry]\n\
         Type=Service\n\
         MimeType={mime}\n\
         Actions={actions}\n\
         X-KDE-Submenu=AnvilZip\n"
    );
    for item in items {
        let files = if takes_one(item) { "%f" } else { "%F" };
        let section = format!(
            "\n[Desktop Action {}]\nName={}\nIcon=anvilzip\nExec={} {} {files}\n",
            item.id,
            item.label,
            exec_arg(exec),
            item.flag,
        );
        contents.push_str(&section);
    }
    // KDE refuses a user's own service menu that is not executable.
    file(format!("share/kio/servicemenus/{name}"), contents, true)
}

fn dolphin_menus(exec: &str, items: &[&ContextMenuItemSpec]) -> Vec<LinuxFile> {
    let (archive, any): (Vec<_>, Vec<_>) = items.iter().copied().partition(|i| i.archive_only);
    let mut menus = Vec::new();
    if !archive.is_empty() {
        let types = mime_list(archive_mime_types());
        menus.push(dolphin_menu(
            "anvilzip-archives.desktop",
            &types,
            exec,
            &archive,
        ));
    }
    if !any.is_empty() {
        // `all/all` includes folders.
        menus.push(dolphin_menu(
            "anvilzip-files.desktop",
            "all/all;",
            exec,
            &any,
        ));
    }
    menus
}

pub(super) fn nemo_action_path(item_id: &str) -> String {
    format!("share/nemo/actions/anvilzip-{item_id}.nemo_action")
}

fn nemo_action(exec: &str, item: &ContextMenuItemSpec) -> LinuxFile {
    let selection = if takes_one(item) { "s" } else { "notnone" };
    let shown_on = if item.archive_only {
        format!("Mimetypes={}", mime_list(archive_mime_types()))
    } else {
        "Extensions=any;".to_owned()
    };
    // `Quote=single` is the form Nemo keeps intact for names with spaces and quotes.
    let contents = format!(
        "[Nemo Action]\n\
         Name={} (AnvilZip)\n\
         Exec={} {} %F\n\
         Icon-Name=anvilzip\n\
         Selection={selection}\n\
         Quote=single\n\
         {shown_on}\n",
        item.label,
        exec_arg(exec),
        item.flag,
    );
    file(nemo_action_path(item.id), contents, false)
}

fn python_string(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

fn python_bool(value: bool) -> &'static str {
    if value { "True" } else { "False" }
}

/// GNOME Files has no static menu format, so this is an extension for `nautilus-python`.
fn nautilus_extension(exec: &str, items: &[&ContextMenuItemSpec]) -> LinuxFile {
    let suffixes: Vec<String> = FORMAT_ASSOC_GROUPS
        .iter()
        .flat_map(|g| g.extensions)
        .chain(BROWSE_ONLY_EXTENSIONS)
        .map(|ext| python_string(ext))
        .collect();
    let rows: Vec<String> = items
        .iter()
        .map(|item| {
            format!(
                "    ({}, {}, {}, {}, {}, {}),\n",
                python_string(item.id),
                python_string(item.label),
                python_string(item.flag),
                python_bool(item.for_dirs),
                python_bool(item.archive_only),
                python_bool(takes_one(item)),
            )
        })
        .collect();
    let rows = rows.concat();
    let contents = format!(
        r#"import subprocess

from gi.repository import GObject, Nautilus

PROGRAM = {program}
ARCHIVE_SUFFIXES = ({suffixes},)
# id, label, flag, shown for folders, archives only, one file only
ITEMS = [
{rows}]


class AnvilZipMenu(GObject.GObject, Nautilus.MenuProvider):
    # Older versions of the API pass the window before the files.
    def get_file_items(self, *args):
        files = args[-1]
        paths = [f.get_location().get_path() for f in files]
        if not paths or any(path is None for path in paths):
            return []
        folders = any(f.is_directory() for f in files)
        archives = not folders and all(
            path.lower().endswith(ARCHIVE_SUFFIXES) for path in paths
        )
        menu = Nautilus.Menu()
        for item_id, label, flag, for_folders, archive_only, one_file in ITEMS:
            if (folders and not for_folders) or (archive_only and not archives):
                continue
            if one_file and len(paths) != 1:
                continue
            item = Nautilus.MenuItem(name="AnvilZip::" + item_id, label=label)
            item.connect("activate", self.run, flag, paths)
            menu.append_item(item)
        top = Nautilus.MenuItem(name="AnvilZip::menu", label="AnvilZip")
        top.set_submenu(menu)
        return [top]

    def run(self, _item, flag, paths):
        subprocess.Popen([PROGRAM, flag, *paths], start_new_session=True)
"#,
        program = python_string(exec),
        suffixes = suffixes.join(", "),
    );
    file(
        "share/nautilus-python/extensions/anvilzip.py",
        contents,
        false,
    )
}

/// Menu entries of Dolphin, Nemo and GNOME Files for the items in `item_ids`.
pub(super) fn menu_files(exec: &str, item_ids: impl Fn(&str) -> bool) -> Vec<LinuxFile> {
    let items: Vec<&ContextMenuItemSpec> = CONTEXT_MENU_ITEMS
        .iter()
        .filter(|item| item_ids(item.id))
        .collect();
    if items.is_empty() {
        return Vec::new();
    }
    let mut files = dolphin_menus(exec, &items);
    files.extend(items.iter().map(|item| nemo_action(exec, item)));
    files.push(nautilus_extension(exec, &items));
    files
}

/// Wrapper of Thunar's archive plugin, which calls it as `<action> <folder> <files>...`. The
/// plugin uses it once `AnvilZip` is the default for the selected archives.
fn thunar_wrapper(exec: &str) -> LinuxFile {
    let program = exec.replace('\'', r"'\''");
    let contents = format!(
        "#!/bin/sh\n\
         action=$1\n\
         shift 2\n\
         case $action in\n\
         create) exec '{program}' --add \"$@\" ;;\n\
         extract-here) exec '{program}' --extract-here \"$@\" ;;\n\
         extract-to)\n\
         \x20   if [ $# -eq 1 ]; then exec '{program}' --extract-to \"$1\"; fi\n\
         \x20   exec '{program}' --extract-to-subdir \"$@\" ;;\n\
         esac\n\
         exit 1\n"
    );
    file("libexec/thunar-archive-plugin/anvilzip.tap", contents, true)
}

/// Everything a system package installs, apart from the programs and the icon.
#[must_use]
pub fn package_files(exec: &str) -> Vec<LinuxFile> {
    let mut files = vec![desktop_entry(exec), thunar_wrapper(exec)];
    files.extend(menu_files(exec, |id| {
        CONTEXT_MENU_ITEMS
            .iter()
            .any(|item| item.id == id && item.default_enabled)
    }));
    files
}
