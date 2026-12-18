#!/usr/bin/env python3
"""Add or remove the code-guard hooks in a Claude Code settings file, keeping everything else in it.

  merge-settings.py install SETTINGS SNIPPET [DEST] [--root DIR] [--perl PERL] [--dry-run]
  merge-settings.py uninstall SETTINGS [--dry-run]
  merge-settings.py render SNIPPET [DEST] [--root DIR] [--perl PERL]
  merge-settings.py inuse DEST [SETTINGS ...]
  merge-settings.py count DEST SETTINGS

SNIPPET (settings.snippet.json) is a template: its hook commands hold the placeholders @GUARD_DIR@ (the
guard folder), @ROOT@ (the folder the guard acts in) and @PERL@ (the perl that runs the guard). DEST is
the guard folder (default ~/.claude/code-guard) and --root the other (default ~/Code); both are made
absolute first, and may hold only letters A-Z and a-z, digits, spaces, . _ - + , ( ) @ ~ and /: the hook
commands hold each path in single quotes, which carry these as they are, and anything else (a quote, $, a
backslash, a letter outside A-Z) is refused and named. --perl is the absolute path, of the same characters,
of a file named perl or perl5.34 and the like (default /usr/bin/perl; install.sh gives the perl it found).
render prints the snippet with the three filled in, by plain text substitution in one pass, and
writes nothing; --os windows, darwin or linux makes that check of the root for the hooks of that system
(by default the one it runs on), to see or test it. Each mode that renders first checks the options in the
code-guard commands: a name code-guard does not know, or a word that is no --NAME VALUE, stops it.

On Windows (install.sh run from Git Bash) the guard folder and the root are given as C:/x/y, and Python
on Windows resolves them. The hook commands then hold the guard folder as Git Bash writes it, /c/x/y (the
hooks run in Git Bash and its perl opens the launcher), and the root as Claude Code sends it, D:/x/y
with / for each backslash. The check that runs when the launcher is missing compares the session's folder
with the root as the guard's path key does (path_key below): @KEY@ is the shell filter that puts the
folder it reads into that form, and @ROOT_KEY@ the root's key. On Windows that takes \\ and /, D:, /d and
/cygdrive/d alike, in any letter case; on macOS any letter case; on Linux the case counts. When the keys differ it
asks the disk, as the launcher does: the session's folder, or a folder above it with every link resolved, is the root's
own folder (test -ef), and a link on the way that does not resolve counts as under the root. With no tr or sed on
PATH there is no key: the folders are looked up on disk as written, a drive path's backslashes (doubled, as JSON
writes them, or single) taken as /; with no cat the hook input can't be read, and CLAUDE_PROJECT_DIR alone decides.

install first removes any code-guard hooks already there (so a reinstall never runs the guard twice
for one call), then appends the snippet's hook groups with the guard folder set to DEST, the root
folder set to DIR and the perl set to PERL. Before writing, it copies SETTINGS to
SETTINGS.code-guard-backup-YYYYmmdd-HHMMSS (a -N suffix is added rather than overwrite an older
backup). A symlinked SETTINGS is followed: the file it points to is changed and the link is kept.
Before anything, dry run included, install checks that SETTINGS can be written that way: a file (or none yet) that
is not read-only, in a folder (or, when that is not there yet, the nearest folder above it) that takes new files;
when it can't, it stops and says why. A write that fails all the same (a full disk) takes away the backup and the
temporary file it made, and leaves SETTINGS as it was. --dry-run prints the result and writes nothing. Unless it
is a dry run, install also adds SETTINGS to DEST/settings-files, the list of settings files it put hooks into.

uninstall takes out the code-guard hooks: those that run a code-guard.pl launcher (PERL .../code-guard.pl
MODE), never one that only mentions it. When there is none to take out, or no SETTINGS, it writes nothing.

inuse names the settings files, among SETTINGS and those in DEST/settings-files, whose hooks still run the
guard in DEST, and exits 1 if there is one: uninstall.sh --purge then keeps the guard folder, because without
it those hooks find no launcher and the pre-tool ones block every call they gate.

count prints how many hook commands of SETTINGS run the guard in DEST (0 when there is no such file), and writes
nothing: uninstall.sh --purge asks it before it takes the hooks out, and keeps the guard folder when the file it works on
held none, since the hooks that run the guard there may then be in a file it does not know of."""
import json, os, posixpath, re, shlex, shutil, sys, time

PLACEHOLDER_DEST = '@GUARD_DIR@'
PLACEHOLDER_ROOT = '@ROOT@'
PLACEHOLDER_PERL = '@PERL@'
PLACEHOLDER_KEY = '@KEY@'
PLACEHOLDER_ROOT_KEY = '@ROOT_KEY@'
DEFAULT_DEST = '~/.claude/code-guard'
DEFAULT_ROOT = '~/Code'
DEFAULT_PERL = '/usr/bin/perl'
# The characters a path in the hook commands may hold. Each path stands there in single quotes, which carry all of these as they are; a quote,
# a backslash or a control character would end the quotes or the JSON of the hook's answer, and $, `, ; and the like are refused with them,
# as is a letter outside A-Z: the check for a missing launcher folds the letter case of A-Z only
PATH_CHARS = 'A-Za-z0-9 ._+,()@~/-'
PATH_SAYS = 'letters A-Z and a-z, digits, spaces, . _ - + , ( ) @ ~ and /'
SAFE_PATH = re.compile(r'^/[%s]+$' % PATH_CHARS)
PERL_PATH = re.compile(r'^/(?:[%s]+/)*perl[A-Za-z0-9._-]*$' % PATH_CHARS.replace('/', ''))   # the same characters, and a file named perl... (GUARD_RUN finds the commands by it)
DRIVE_PATH = re.compile(r'^[A-Za-z]:[/\\]')   # a path on a Windows drive: C:/x or C:\x
SAFE_WIN_PATH = re.compile(r'^[A-Z]:/[%s][%s]*$' % (PATH_CHARS.replace('/', ''), PATH_CHARS))   # one as the hook commands hold it: C:/x, not the drive itself
# Every option code-guard reads (code-guard-main.pl holds the same list as %OPT_KNOWN, and the self-test compares the two).
KNOWN_OPTIONS = ('root', 'state', 'guard-dir', 'ttl-hours', 'state-minutes', 'allow-refresh', 'local-mcp', 'main-stop', 'max-out-kb', 'wf-many',
                 'held-grants', 'held-minutes', 'clones', 'git', 'rule1-secs', 'probe-secs', 'clone-birth', 'presence', 'probe-lib')
# PERL ".../code-guard.pl" MODE OPTIONS, up to the end of that command: the perl bare or in quotes ('/usr/bin/perl', as the hook commands hold
# it, or /usr/bin/perl, as those of an older install do), the launcher's path bare, in quotes or in parts, and the options up to a ; outside quotes
GUARD_RUN = re.compile(r'''\bperl[\w.-]*['"]?\s+(?:"[^"]*"|'[^']*'|[^"'\s;])*?(?:code-guard\.pl|"[^"]*code-guard\.pl"|'[^']*code-guard\.pl')\s+([A-Za-z]+)((?:"[^"]*"|'[^']*'|[^"';])*)''')


def option_problems(text):
    """The words in the code-guard commands of a rendered snippet that are not --NAME VALUE with a NAME code-guard knows
    (a misspelt name, --name=value, a stray word, a name with no value). The launcher would ignore them without a word."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    hooks = data.get('hooks') if isinstance(data, dict) else None
    bad = []
    for groups in (hooks.values() if isinstance(hooks, dict) else []):
        for group in (groups if isinstance(groups, list) else []):
            for hook in ((group.get('hooks') or []) if isinstance(group, dict) else []):
                command = str(hook.get('command', '')) if isinstance(hook, dict) else ''
                for m in GUARD_RUN.finditer(command):
                    try:
                        words = shlex.split(m.group(2))
                    except ValueError:
                        bad.append(m.group(2).strip())
                        continue
                    i = 0
                    while i < len(words):
                        w = words[i]
                        if re.fullmatch(r'--[A-Za-z0-9_-]+', w):
                            if w[2:].replace('_', '-') not in KNOWN_OPTIONS:
                                bad.append(w)
                            elif i + 1 >= len(words):
                                bad.append(w + ' (no value)')
                            i += 2
                        else:
                            bad.append(w)
                            i += 1
    return sorted(set(bad))


def load(path):
    """The settings file as an object ({} when it is missing or empty). A UTF-8 byte-order mark at its start, which Windows
    editors write, is read past; a file that can't be read as JSON stops the run with the reason, before anything is written."""
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding='utf-8-sig') as f:
            text = f.read()
        data = json.loads(text) if text.strip() else {}
    except (OSError, ValueError) as e:   # unreadable, not UTF-8, or not JSON (UnicodeDecodeError and JSONDecodeError are ValueErrors)
        sys.exit('%s cannot be read as JSON (%s); not changing it' % (path, e))
    if not isinstance(data, dict):
        sys.exit('%s is not a JSON object; not changing it' % path)
    return data


def real_path(p):
    """p with ~ expanded, made absolute and its symbolic links resolved. Python on Windows gives C:\\x, written here C:/x with a
    capital drive letter; a Windows path given where Python is not on Windows is only tidied (. and .. taken out)."""
    p = os.path.expanduser(p)
    if os.name == 'nt':
        p = os.path.realpath(p).replace('\\', '/')
    elif DRIVE_PATH.match(p):
        p = p[:2] + posixpath.normpath(p[2:].replace('\\', '/'))
    else:
        return os.path.realpath(p)
    return p[0].upper() + p[1:] if DRIVE_PATH.match(p) else p


def guard_form(dest):
    """The guard folder DEST as the hook commands hold it after G=: as Git Bash writes it on Windows (/c/x/y), else its real path."""
    d = real_path(dest)
    return '/' + d[0].lower() + d[2:] if (os.name == 'nt' or DRIVE_PATH.match(d)) else d


GUARD_SET = re.compile(r'''(?:^|[\s;&|])G=(?:'([^']*)'|"([^"]*)"|([^;\s'"]+));''')   # G='FOLDER'; as the hook commands set the guard folder (G=FOLDER; in an older install's)
GUARD_AT = re.compile(r'''"([^"]*?)[/\\]code-guard\.pl"|'([^']*?)[/\\]code-guard\.pl'|(?:^|[\s"'=])([^\s"'=;]+)[/\\]code-guard\.pl\b''')   # FOLDER/code-guard.pl, in quotes or bare


def folders(regex, text):
    """The folder each match of REGEX (GUARD_SET or GUARD_AT) names in TEXT: the one group of its alternatives that took part."""
    return [next(g for g in m.groups() if g is not None) for m in regex.finditer(text)]


def guard_key(dest):
    """The system whose path rule applies to the guard folder DEST, and the path key of DEST under it."""
    system = 'windows' if (os.name == 'nt' or DRIVE_PATH.match(real_path(dest))) else host_os()
    return system, path_key(guard_form(dest), system)


def runs_guard_in(hook, system, key):
    """Whether the hook runs the guard in the folder whose path key is KEY: G=FOLDER; ..., or FOLDER/code-guard.pl, with FOLDER in
    any spelling of it that path_key takes as the same (other separators, and other letter case where the case does not count)."""
    if not isinstance(hook, dict):
        return False
    words = [str(hook.get('command', ''))] + [str(a) for a in (hook.get('args') or [])]
    return any(path_key(f, system) == key for w in words for f in folders(GUARD_SET, w) + folders(GUARD_AT, w))


def guard_hooks(st, system, key):
    """How many hooks of the settings object st run the guard in the folder whose path key is KEY."""
    hooks = st.get('hooks')
    if not isinstance(hooks, dict):
        return 0
    return sum(1 for groups in hooks.values() if isinstance(groups, list)
               for g in groups if isinstance(g, dict) and isinstance(g.get('hooks'), list)
               for h in g['hooks'] if runs_guard_in(h, system, key))


RECORD = 'settings-files'   # in the guard folder: the settings files install put hooks into, one path a line


def recorded(dest):
    try:
        with open(os.path.join(real_path(dest), RECORD), encoding='utf-8') as f:
            return [line.rstrip('\r\n') for line in f if line.strip()]
    except OSError:
        return []


def note_settings(dest, settings):
    """Add SETTINGS to the guard folder's list of the settings files that hold its hooks (uninstall.sh --purge reads it)."""
    folder = real_path(dest)
    system = guard_key(dest)[0]
    if os.path.isdir(folder) and path_key(settings, system) not in [path_key(r, system) for r in recorded(dest)]:
        with open(os.path.join(folder, RECORD), 'a', encoding='utf-8') as f:
            f.write(settings + '\n')


def host_os():
    """The system as the guard's cg_os names it: windows (Python on Windows, and the msys and cygwin Pythons of Git Bash), darwin, or linux."""
    if os.name == 'nt' or sys.platform.startswith(('msys', 'cygwin')):
        return 'windows'
    return 'darwin' if sys.platform == 'darwin' else 'linux'


def path_key(p, osname):
    r"""cg_path_key of code-guard-main.pl in Python, for comparing two paths only: never a path to open. Lexical: repeated and trailing
    separators go (/ and d:/ keep theirs), . and .. resolve (.. stops at the root), a relative path stays relative, and the letter case
    folds on darwin and windows, never on linux. On windows only, \ separates too, and D:\x, D:/x, /d/x, /cygdrive/d/x, \\?\D:\x and
    \\.\D:\x all give d:/x, D:x gives d:x, and \\server\share\x gives //server/share/x. None for no path."""
    if not isinstance(p, str) or not p:
        return None
    pre, unc, root = '', False, False
    if osname == 'windows':
        p = p.replace('\\', '/')
        m = re.match(r'//[?.]/unc/', p, re.I)
        if m:
            p = '//' + p[m.end():]
        else:
            p = re.sub(r'\A//[?.]/(?=[A-Za-z]:)', '', p)
        m = re.match(r'([A-Za-z]):', p)
        if m:
            pre, p = m.group(1) + ':', p[2:]
        else:
            m = re.match(r'/(?:cygdrive/)?([A-Za-z])(?=/|\Z)', p)
            if m:
                pre, p, root = m.group(1) + ':', p[m.end():], True
            elif re.match(r'//[^/]', p):
                unc = True
    if p.startswith('/'):
        root = True
    n = []
    for c in re.split(r'/+', p):
        if c in ('', '.'):
            continue
        if c == '..':
            if len(n) > (2 if unc else 0) and n[-1] != '..':
                n.pop()
            elif not root:
                n.append('..')
            continue
        n.append(c)
    k = '/'.join(n)
    k = '//' + k if unc else pre + '/' + k if root else (pre + k) or '.'
    return k if osname == 'linux' else k.casefold()


# The check that runs when the launcher is missing compares the session's folder with the root as path_key does: this filter turns the
# text it reads (CLAUDE_PROJECT_DIR, then the hook input up to tool_input) into that form, the root's key fills @ROOT_KEY@, and . and ..
# are the one part of the rule left out (Claude Code gives the folder made absolute, with neither). The template runs it with LC_ALL=C, so
# that tr and sed take every byte as it is and fold only A-Z (the root holds no other letter); they come from PATH, as cat does.
KEY_FILTERS = {
    'linux': "tr -s /",
    'darwin': "tr -s / | tr A-Z a-z",
    'windows': r"""tr '\\' / | tr -s / | sed -e 's#/[?.]/\([A-Za-z]:\)#\1#g' -e 's#^/cygdrive/\([A-Za-z]\)/#\1:/#' -e 's#"/cygdrive/\([A-Za-z]\)/#"\1:/#g' """
               r"""-e 's#^/\([A-Za-z]\)/#\1:/#' -e 's#"/\([A-Za-z]\)/#"\1:/#g' | tr A-Z a-z""",
}


def render(text, dest, root, perl=DEFAULT_PERL, system=None):
    """The snippet text with the guard folder, the root and the perl filled in: plain text substitution, nothing else in it changes.
    SYSTEM (windows, darwin or linux) is the one whose path rule the check for a missing launcher follows; by default windows when
    Python is on Windows or a path is on a drive, else the system it runs on."""
    dest = real_path(dest)
    root = real_path(root)
    win = os.name == 'nt' or bool(DRIVE_PATH.match(dest) or DRIVE_PATH.match(root))
    for name, p in (('DEST', dest), ('--root', root)):
        odd = ' '.join(sorted(set(ascii(c) for c in (p[2:] if DRIVE_PATH.match(p) else p) if not re.match('[%s]' % PATH_CHARS, c))))
        if odd:   # each named as Python writes it, so that one no terminal shows is named too
            sys.exit('%s %r has characters the hook commands cannot carry: %s (a path may hold %s; the hook commands hold it in '
                     'single quotes)' % (name, p, odd, PATH_SAYS))
        if win and not SAFE_WIN_PATH.match(p):
            sys.exit('%s %r is not a folder on a drive: on Windows the guard folder and the root are both paths such as C:/x/y' % (name, p))
        if not win and not SAFE_PATH.match(p):
            sys.exit('%s %r is not a folder below / (a path such as /x/y)' % (name, p))
    if not PERL_PATH.match(perl):
        sys.exit('--perl %r must be the absolute path of a file named perl (or perl5.34 and the like) whose path holds only %s: it goes '
                 'into the hook commands in single quotes' % (perl, PATH_SAYS))
    for ph in (PLACEHOLDER_DEST, PLACEHOLDER_ROOT, PLACEHOLDER_PERL, PLACEHOLDER_KEY, PLACEHOLDER_ROOT_KEY):
        if ph not in text:
            sys.exit('the snippet has no %s placeholder: it must be the template that ships with code-guard, not a copy with the paths already filled in' % ph)
    system = system or ('windows' if win else host_os())
    key = path_key(root, system)   # the root as the check for a missing launcher compares it
    values = {PLACEHOLDER_DEST: guard_form(dest) if win else dest,   # on Windows the guard folder as Git Bash writes it, the root as Claude Code sends it (with /)
              PLACEHOLDER_ROOT: root, PLACEHOLDER_PERL: perl, PLACEHOLDER_KEY: KEY_FILTERS[system], PLACEHOLDER_ROOT_KEY: key.rstrip('/')}
    # in one pass, so that a placeholder's name inside a value (a folder called @PERL@) is never filled in; into the text of a JSON string,
    # with a backslash or a quote escaped
    out = re.sub('|'.join(re.escape(ph) for ph in values), lambda m: json.dumps(values[m.group(0)])[1:-1], text)
    bad = option_problems(out)
    if bad:
        sys.exit('the code-guard commands in the snippet have words code-guard does not take as options: %s. Each option is --NAME VALUE, '
                 'with a NAME listed in INSTALL.md under Options; nothing was written' % ', '.join(repr(b) for b in bad))
    return out


def read_snippet(path):
    """The snippet's text. A UTF-8 byte-order mark at its start, which Windows editors write, is read past, as in a settings file;
    a snippet that can't be read, or is not JSON, stops the run with its name and the reason, before anything is written."""
    try:
        with open(path, encoding='utf-8-sig', newline='') as f:
            text = f.read()
        json.loads(text)
    except (OSError, ValueError) as e:   # unreadable, not UTF-8, or not JSON (UnicodeDecodeError and JSONDecodeError are ValueErrors)
        sys.exit('the snippet %s cannot be read as JSON (%s); nothing was changed' % (path, e))
    return text


def backup_name(path):
    base = '%s.code-guard-backup-%s' % (path, time.strftime('%Y%m%d-%H%M%S'))
    for k in range(1000):
        name = base if k == 0 else '%s-%d' % (base, k)
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        os.close(fd)
        return name
    sys.exit('could not pick a free backup name next to %s' % path)


def write_problem(path):
    """Why the settings file PATH could not be written as save() writes it (a backup and a new file beside it, then a rename onto it),
    or None. An install asks before anything is changed: a file that is there must be a file and not read-only (on Windows a rename onto
    a read-only file fails; elsewhere it would go through, but the file was set read-only on purpose), and its folder, or when that is not
    there yet the nearest folder above it that is (install.sh makes ~/.claude), must take new files. On Windows os.access sees the
    read-only attribute of a file, not the permissions of a folder."""
    if os.path.lexists(path) and not os.path.isfile(path):
        return 'it is there and is not a file'
    if os.path.isfile(path) and not os.access(path, os.W_OK):
        return 'it is read-only'
    folder = os.path.dirname(path)
    while not os.path.lexists(folder) and os.path.dirname(folder) != folder:
        folder = os.path.dirname(folder)
    if not os.path.isdir(folder) or not os.access(folder, os.W_OK | os.X_OK):
        return 'no new file can be made in %s' % folder
    return None


def save(path, data, dry):
    out = json.dumps(data, indent=2, ensure_ascii=False) + '\n'
    if dry:
        sys.stdout.write(out)
        return None
    backup = None
    tmp = '%s.code-guard-tmp-%d' % (path, os.getpid())
    try:
        if os.path.exists(path):
            backup = backup_name(path)
            shutil.copy2(path, backup)
        with open(tmp, 'w', encoding='utf-8', newline='\n') as f:   # LF on every OS: Python on Windows would write CRLF
            f.write(out)
        if os.path.exists(path):
            shutil.copymode(path, tmp)
        else:
            os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException as e:   # a full disk, a file set read-only or held open meanwhile, Ctrl-C: the backup and the new file it made go,
        for p in (tmp, backup):  # and the settings file stays as it was (the rename is the last step, and it is whole or not at all)
            try:
                if p and os.path.lexists(p):
                    os.remove(p)
            except OSError:
                pass
        if isinstance(e, OSError):
            sys.exit('could not write %s (%s); it was left as it was' % (path, e))
        raise
    return backup


def is_guard(hook):
    """Whether the hook runs a code-guard launcher: PERL .../code-guard.pl MODE in its command, or an args list that starts with
    .../code-guard.pl. A hook that only mentions code-guard.pl is not one."""
    if not isinstance(hook, dict):
        return False
    if GUARD_RUN.search(str(hook.get('command', ''))):
        return True
    args = hook.get('args')
    return isinstance(args, list) and bool(args) and str(args[0]).endswith('code-guard.pl')


def strip(st):
    hooks = st.get('hooks')
    if not isinstance(hooks, dict):
        return 0
    removed = 0
    for event in list(hooks):
        groups = hooks[event]
        if not isinstance(groups, list):
            continue
        keep = []
        for g in groups:
            hs = g.get('hooks', []) if isinstance(g, dict) else []
            kept = [h for h in hs if not is_guard(h)]
            removed += len(hs) - len(kept)
            if kept or not hs:
                keep.append(dict(g, hooks=kept) if len(kept) != len(hs) else g)
        if keep or not groups:   # an event list that was empty before stays; one this removal emptied goes
            hooks[event] = keep
        else:
            del hooks[event]
    if removed and not hooks:   # and so does a hooks object it emptied (an empty one from before the install is not told apart: Claude Code reads both the same)
        del st['hooks']
    return removed


def take(argv, name, default):
    """The value after the option NAME in argv, both taken out of it; default when NAME is not there."""
    if name not in argv:
        return default
    i = argv.index(name)
    if i + 1 >= len(argv):
        sys.exit(__doc__)
    value = argv[i + 1]
    del argv[i:i + 2]
    return value


def main():
    argv = sys.argv[1:]
    dry = '--dry-run' in argv
    argv = [a for a in argv if a != '--dry-run']
    root = take(argv, '--root', DEFAULT_ROOT)
    osname = take(argv, '--os', None)   # render only: the system whose hooks it renders
    perl = take(argv, '--perl', DEFAULT_PERL)
    sizes = {'install': (3, 4), 'uninstall': (2, 2), 'render': (2, 3), 'inuse': (2, 99), 'count': (3, 3)}   # the mode and its arguments
    if not argv or argv[0] not in sizes or not sizes[argv[0]][0] <= len(argv) <= sizes[argv[0]][1]:
        sys.exit(__doc__)
    mode = argv[0]
    if osname is not None and (mode != 'render' or osname not in KEY_FILTERS):   # --os SYSTEM is for render only
        sys.exit(__doc__)
    if mode == 'render':
        out = render(read_snippet(argv[1]), argv[2] if len(argv) > 2 else DEFAULT_DEST, root, perl, osname)
        sys.stdout.buffer.write(out.encode('utf-8'))
        return
    if mode == 'inuse':
        form = guard_form(argv[1])
        system, key = guard_key(argv[1])
        busy, seen = [], set()
        for p in argv[2:] + recorded(argv[1]):
            path = os.path.realpath(os.path.expanduser(p))
            if path_key(path, system) in seen or not os.path.isfile(path):
                continue
            seen.add(path_key(path, system))
            n = guard_hooks(load(path), system, key)
            if n:
                busy.append('%s (%d hook command(s))' % (path, n))
        if busy:
            sys.exit('these settings files still run the guard in %s: %s' % (form, '; '.join(busy)))
        print('no settings file code-guard knows of runs the guard in %s' % form)
        return
    if mode == 'count':   # writes nothing: how many hook commands of SETTINGS run the guard in DEST
        system, key = guard_key(argv[1])
        path = os.path.realpath(os.path.expanduser(argv[2]))
        print(guard_hooks(load(path), system, key) if os.path.isfile(path) else 0)
        return
    settings = os.path.realpath(os.path.expanduser(argv[1]))
    if mode == 'install':   # before anything is changed, the dry run that install.sh makes first included
        problem = write_problem(settings)
        if problem:
            sys.exit('the hooks cannot be written into %s: %s' % (settings, problem))
    st = load(settings)
    removed = strip(st)
    if mode == 'uninstall' and not removed:   # nothing to take out: the file stays as it was, and none is made where there was none
        print('%s%s: %s' % ('(dry run) ' if dry else '', settings, 'no code-guard hooks in it, so it was not changed'
                                if os.path.exists(settings) else 'there is no such file, and none was made'))
        return
    added = 0
    if mode == 'install':
        dest = argv[3] if len(argv) > 3 else DEFAULT_DEST
        snip = json.loads(render(read_snippet(argv[2]), dest, root, perl))
        hooks = st.setdefault('hooks', {})
        if not isinstance(hooks, dict):
            sys.exit('"hooks" in %s is not an object; not changing it' % settings)
        for event, groups in snip['hooks'].items():
            hooks.setdefault(event, []).extend(groups)
            added += len(groups)
    if st.get('disableAllHooks') is True:
        print('note: %s sets "disableAllHooks": true, so no hooks from it run until that is removed' % settings)
    backup = save(settings, st, dry)
    if mode == 'install' and not dry:
        note_settings(dest, settings)
    print('%s%s: removed %d code-guard hook(s), added %d hook group(s)%s' % (
        '(dry run) ' if dry else '', settings, removed, added, ('; backup: ' + backup) if backup else ''))
    if mode == 'install':
        print('the hooks run the guard in %s with %s and act in sessions under %s' % (real_path(dest), perl, real_path(root)))
    if not dry and mode == 'uninstall':
        print('Restart running Claude Code sessions: a hook removed from settings is not guaranteed to leave a running session.')


if __name__ == '__main__':
    main()
